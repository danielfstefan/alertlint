package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const usage = `alertlint - static linter for alerting rules that assert what they cannot see.

usage: alertlint [flags] <path>...

Paths may be files or directories; directories are walked for *.yml and *.yaml.
Prometheus/Grafana rule files and Alertmanager configs are told apart by content.

checks:
  cause-hardcoded         an annotation asserts WHY, fixed in the text, with no
                          interpolation - so nothing can notice it went stale
  remedy-hardcoded        an annotation tells the responder what to DO. Worse: a
                          stale cause misleads, a stale remedy acts
  bare-zero               a test for zero/absence with no writer-liveness term, so
                          a dead exporter reads exactly like a healthy quiet system
  zero-threshold          an aggregate gated against the literal 0 instead of a
                          trailing baseline
  shared-failure-domain   a receiver host that also appears in a watched expression,
                          so the alert path dies with the thing it watches

exit codes: 0 clean, 1 findings, 2 usage or read error.

flags:
`

func main() {
	var (
		amPath = flag.String("alertmanager", "", "path to an Alertmanager config, enabling the shared-failure-domain check")
		quiet  = flag.Bool("quiet", false, "print findings only, no summary")
	)
	flag.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	files, err := collect(flag.Args())
	if err != nil {
		fmt.Fprintln(os.Stderr, "alertlint:", err)
		os.Exit(2)
	}

	var amSrc []byte
	amFile := *amPath
	if amFile != "" {
		if amSrc, err = os.ReadFile(amFile); err != nil {
			fmt.Fprintln(os.Stderr, "alertlint:", err)
			os.Exit(2)
		}
	}

	var findings []Finding
	scanned := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "alertlint:", err)
			os.Exit(2)
		}
		// An Alertmanager config is never a rule file, so it never counts
		// toward the scanned denominator. If none was given by flag, the first
		// one found becomes the receiver source.
		if looksLikeAlertmanager(src) {
			if amSrc == nil {
				amSrc, amFile = src, f
			}
			continue
		}
		fs, rules, err := lintRules(f, src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "alertlint: %s: %v\n", f, err)
			os.Exit(2)
		}
		scanned++
		findings = append(findings, fs...)
		findings = append(findings, checkSharedFailureDomain(f, rules, amFile, amSrc)...)
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	for _, f := range findings {
		fmt.Println(f)
	}

	// A denominator of zero is not a clean bill of health, and the exit code is
	// the only part of this that CI reads. Printing the 0 while exiting 0 let a
	// green build mean "no rule files were found" -- this tool's own bare-zero
	// check, in its own summary. --quiet must not suppress it either.
	if scanned == 0 {
		fmt.Fprintf(os.Stderr, "alertlint: no rule files found in %s\n", strings.Join(flag.Args(), " "))
		os.Exit(2)
	}

	if !*quiet {
		// The count of files scanned is the denominator: "0 findings" from 0
		// files scanned is not a clean bill of health, and must not read as one.
		fmt.Fprintf(os.Stderr, "\n%d finding(s) in %d rule file(s) scanned", len(findings), scanned)
		if amSrc == nil {
			fmt.Fprint(os.Stderr, "; shared-failure-domain NOT run (no Alertmanager config given)")
		}
		fmt.Fprintln(os.Stderr)
	}
	if len(findings) > 0 {
		os.Exit(1)
	}
}

func collect(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		st, err := os.Stat(a)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, a)
			continue
		}
		err = filepath.WalkDir(a, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if e := strings.ToLower(filepath.Ext(p)); e == ".yml" || e == ".yaml" {
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}
