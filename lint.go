// Package main implements alertlint, a static linter for alerting rules.
//
// The ruleset is derived from ~/.claude/rules/alert-cause-derived-not-hardcoded.md.
// It is deliberately semantic rather than syntactic: promtool and cloudflare/pint
// already cover syntax, metric existence and rule hygiene. Nothing checks whether
// an alert's prose asserts a cause the process cannot see.
//
// No model at inference. Regexes and a YAML walk, nothing else.
package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type Finding struct {
	File string
	Line int
	Rule string
	Msg  string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", f.File, f.Line, f.Rule, f.Msg)
}

// alertRule is the subset of a Prometheus alerting rule the checks need,
// carrying the source line of each field so findings can cite file:line.
type alertRule struct {
	Name      string
	NameLine  int
	Expr      string
	ExprLine  int
	For       string
	Annots    map[string]string
	AnnotLine map[string]int
}

// ---------------------------------------------------------------------------
// parsing
// ---------------------------------------------------------------------------

// parseAlertRules walks any YAML document and collects every mapping that has an
// "alert" key. This deliberately ignores the groups/rules nesting so it works on
// a Prometheus rule file, a Grafana provisioning file, or a rule fragment
// embedded in a Helm values file.
func parseAlertRules(src []byte) ([]alertRule, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	var out []alertRule
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil {
			return
		}
		if n.Kind == yaml.MappingNode {
			if r, ok := asAlertRule(n); ok {
				out = append(out, r)
				// An alert rule cannot contain another alert rule.
				return
			}
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(&doc)
	return out, nil
}

func asAlertRule(n *yaml.Node) (alertRule, bool) {
	r := alertRule{Annots: map[string]string{}, AnnotLine: map[string]int{}}
	found := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		switch k.Value {
		case "alert":
			r.Name, r.NameLine, found = v.Value, v.Line, true
		case "expr":
			r.Expr, r.ExprLine = v.Value, v.Line
		case "for":
			r.For = v.Value
		case "annotations":
			if v.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(v.Content); j += 2 {
					ak, av := v.Content[j], v.Content[j+1]
					r.Annots[ak.Value] = av.Value
					r.AnnotLine[ak.Value] = av.Line
				}
			}
		}
	}
	return r, found
}

// ---------------------------------------------------------------------------
// checks
// ---------------------------------------------------------------------------

var (
	// Clause 1: the sentence asserts WHY, not WHAT was observed.
	causeRe = regexp.MustCompile(`(?i)\b(because|caused by|due to|this (?:means|indicates|happens when)|is (?:likely|probably|usually)|as a result of|the reason)\b`)

	// Clause 2: the sentence tells someone what to DO. Strictly worse than a
	// stale cause: a stale cause misleads, a stale remedy acts.
	remedyRe = regexp.MustCompile(`(?i)(^|[.;]\s*|\b(?:please|you should|just)\s+)(restart|reboot|re-?run|redeploy|roll ?back|scale (?:up|down)|delete|drop|truncate|kill|ssh|failover|fail over|clear)\b`)

	// A field the emitter interpolates at print time is derived, not hard-coded.
	templateRe = regexp.MustCompile(`\{\{|\$\{|%\(|%s|%d`)

	// Clause 3: a bare zero cannot distinguish "nothing happened" from
	// "nothing CAN be recorded".
	bareZeroRe = regexp.MustCompile(`(?:==\s*0(?:\.0+)?\b|<\s*1\b|\babsent\s*\()`)

	// Clause 4: a count gated against the literal 0 rather than a trailing baseline.
	zeroThresholdRe = regexp.MustCompile(`(?:>\s*0(?:\.0+)?\b|!=\s*0(?:\.0+)?\b|>=\s*1\b)`)

	// Aggregations over a window: the shapes clause 4 is about.
	aggRe = regexp.MustCompile(`\b(?:increase|rate|irate|sum|count|count_over_time|sum_over_time|delta|idelta)\s*\(`)

	// Terms that make a zero interpretable: they prove the writer was alive.
	livenessRe = regexp.MustCompile(`(?i)\b(?:up|absent_over_time|last_success|_last_run|_heartbeat|heartbeat_|changes|timestamp|time\(\))`)

	// Terms that make a threshold relative rather than absolute.
	baselineRe = regexp.MustCompile(`(?i)(?:avg_over_time|quantile_over_time|stddev_over_time|holt_winters|predict_linear|offset\s+\d|\bavg\s*\(|\bquantile\s*\()`)
)

// checkAnnotations implements clauses 1 and 2.
func checkAnnotations(file string, r alertRule) []Finding {
	var out []Finding
	keys := make([]string, 0, len(r.Annots))
	for k := range r.Annots {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		v := r.Annots[k]
		if templateRe.MatchString(v) {
			// Derived at print time. Whether the derivation is CORRECT is not
			// statically decidable, and this linter does not guess.
			continue
		}
		if m := remedyRe.FindString(v); m != "" {
			out = append(out, Finding{file, r.AnnotLine[k], "remedy-hardcoded",
				fmt.Sprintf("alert %q: annotation %q tells the responder to %q, and nothing in this rule can notice if that stopped being the right action. A stale cause misleads; a stale remedy ACTS. Derive it at print time or delete it.",
					r.Name, k, strings.TrimSpace(m))})
			continue
		}
		if m := causeRe.FindString(v); m != "" {
			out = append(out, Finding{file, r.AnnotLine[k], "cause-hardcoded",
				fmt.Sprintf("alert %q: annotation %q asserts a cause (%q) that is fixed in the text. Ask what would have to change for this sentence to be false, and whether anything in this alert would notice. Name the OBSERVATION, or interpolate the cause from a label.",
					r.Name, k, strings.TrimSpace(m))})
		}
	}
	return out
}

// checkBareZero implements clause 3.
func checkBareZero(file string, r alertRule) []Finding {
	if !bareZeroRe.MatchString(r.Expr) || livenessRe.MatchString(r.Expr) {
		return nil
	}
	return []Finding{{file, r.ExprLine, "bare-zero",
		fmt.Sprintf("alert %q: expression tests for zero/absence with no writer-liveness term. A bare zero cannot distinguish \"nothing happened\" from \"nothing CAN be recorded\" -- a dead exporter reads identically to a healthy quiet system. Add an `up`/`absent_over_time`/last-success term derived at evaluation time.",
			r.Name)}}
}

// checkZeroThreshold implements clause 4.
func checkZeroThreshold(file string, r alertRule) []Finding {
	if !aggRe.MatchString(r.Expr) || !zeroThresholdRe.MatchString(r.Expr) {
		return nil
	}
	if baselineRe.MatchString(r.Expr) {
		return nil
	}
	return []Finding{{file, r.ExprLine, "zero-threshold",
		fmt.Sprintf("alert %q: an aggregate is gated against the literal 0. A small non-zero count is indistinguishable from normal noise without a reference. Compare against a TRAILING BASELINE derived at check time (avg_over_time, an `offset`, a quantile) and carry that baseline into the message.",
			r.Name)}}
}

// ---------------------------------------------------------------------------
// clause 6: shared failure domain
// ---------------------------------------------------------------------------

// hostRe pulls hostnames out of both receiver URLs and PromQL label values.
var hostRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,}|localhost)\b`)

// checkSharedFailureDomain implements clause 6 across two files: it flags a
// notification receiver whose host also appears inside an alert expression,
// which means the alert path and the watched path share a dependency and the
// watcher goes green exactly when it dies.
//
// ponytail: hostname overlap only. It cannot see a shared TLS trust store, a
// shared resolver, a shared interpreter or a shared scheduler -- the failure
// modes that actually took out the measured 2026-08-15 incident. Nothing
// detects a shared failure domain in general; naming the common dependency
// stays a human job. Upgrade path if a buyer asks: resolve receiver hosts and
// scrape targets to IPs and compare subnets, and read Kubernetes
// namespace/node placement when a manifest is supplied.
func checkSharedFailureDomain(alertFile string, rules []alertRule, amFile string, amSrc []byte) []Finding {
	if len(amSrc) == 0 {
		return nil
	}
	recvHosts := map[string]int{} // host -> line in the alertmanager config
	var doc yaml.Node
	if err := yaml.Unmarshal(amSrc, &doc); err != nil {
		return nil
	}
	var walk func(*yaml.Node, bool)
	walk = func(n *yaml.Node, inRecv bool) {
		if n == nil {
			return
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Value == "receivers" {
					walk(v, true)
					continue
				}
				if inRecv && strings.HasSuffix(k.Value, "url") && v.Kind == yaml.ScalarNode {
					if h := hostRe.FindString(v.Value); h != "" {
						recvHosts[strings.ToLower(h)] = v.Line
					}
				}
				walk(v, inRecv)
			}
			return
		}
		for _, c := range n.Content {
			walk(c, inRecv)
		}
	}
	walk(&doc, false)
	if len(recvHosts) == 0 {
		return nil
	}

	var out []Finding
	seen := map[string]bool{}
	for _, r := range rules {
		for _, h := range hostRe.FindAllString(r.Expr, -1) {
			h = strings.ToLower(h)
			line, ok := recvHosts[h]
			if !ok || seen[r.Name+h] {
				continue
			}
			seen[r.Name+h] = true
			out = append(out, Finding{alertFile, r.ExprLine, "shared-failure-domain",
				fmt.Sprintf("alert %q watches %q, and %s:%d sends notifications through the same host. Name one failure that takes out BOTH -- if you can, the alert path is not independent and this watcher goes green the moment it dies. Route this alert through a different domain, and emit a positive liveness line derived from work actually completed.",
					r.Name, h, amFile, line)})
		}
	}
	return out
}

// ---------------------------------------------------------------------------

// lintRules runs every single-file check.
func lintRules(file string, src []byte) ([]Finding, []alertRule, error) {
	rules, err := parseAlertRules(src)
	if err != nil {
		return nil, nil, err
	}
	var out []Finding
	for _, r := range rules {
		out = append(out, checkAnnotations(file, r)...)
		out = append(out, checkBareZero(file, r)...)
		out = append(out, checkZeroThreshold(file, r)...)
	}
	return out, rules, nil
}

// looksLikeAlertmanager reports whether src is an Alertmanager configuration
// rather than a rule file. Both are YAML with no distinguishing extension.
func looksLikeAlertmanager(src []byte) bool {
	var m struct {
		Route     *yaml.Node `yaml:"route"`
		Receivers []struct{} `yaml:"receivers"`
	}
	if err := yaml.Unmarshal(src, &m); err != nil {
		return false
	}
	return m.Route != nil || len(m.Receivers) > 0
}
