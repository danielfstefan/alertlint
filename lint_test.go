package main

import (
	"os"
	"testing"
)

func load(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rulesOf(t *testing.T, name string) ([]Finding, []alertRule) {
	t.Helper()
	f, r, err := lintRules("testdata/"+name, load(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return f, r
}

func has(fs []Finding, rule string) *Finding {
	for i := range fs {
		if fs[i].Rule == rule {
			return &fs[i]
		}
	}
	return nil
}

func count(fs []Finding, rule string) int {
	n := 0
	for _, f := range fs {
		if f.Rule == rule {
			n++
		}
	}
	return n
}

func TestParseFindsEveryAlert(t *testing.T) {
	_, rules := rulesOf(t, "dirty.rules.yml")
	if len(rules) != 3 {
		t.Fatalf("parsed %d alerts, want 3", len(rules))
	}
	if rules[0].Name != "IngestStalled" || rules[0].ExprLine == 0 {
		t.Fatalf("bad first rule: %+v", rules[0])
	}
}

func TestDirtyFiresEveryCheck(t *testing.T) {
	fs, _ := rulesOf(t, "dirty.rules.yml")

	for _, rule := range []string{"cause-hardcoded", "remedy-hardcoded", "bare-zero", "zero-threshold"} {
		f := has(fs, rule)
		if f == nil {
			t.Errorf("%s did not fire on dirty fixture", rule)
			continue
		}
		if f.Line == 0 {
			t.Errorf("%s reported line 0; findings must cite file:line", rule)
		}
	}

	// The remedy line ("Restart the ingest deployment") must be reported as a
	// remedy, never merely as a cause: a stale remedy ACTS.
	if f := has(fs, "remedy-hardcoded"); f != nil && f.Line != 10 {
		t.Errorf("remedy-hardcoded cited line %d, want 10 (the runbook annotation)", f.Line)
	}

	// ProbeFailing's summary interpolates {{ $labels.instance }}, so it is
	// derived at print time and must NOT be flagged as a hard-coded cause.
	if n := count(fs, "cause-hardcoded"); n != 1 {
		t.Errorf("cause-hardcoded fired %d times, want exactly 1 (templated text is derived, not hard-coded)", n)
	}
}

func TestCleanFiresNothing(t *testing.T) {
	fs, _ := rulesOf(t, "clean.rules.yml")
	if len(fs) != 0 {
		t.Fatalf("clean fixture produced %d finding(s): %v", len(fs), fs)
	}
}

func TestSharedFailureDomain(t *testing.T) {
	_, rules := rulesOf(t, "dirty.rules.yml")
	am := load(t, "alertmanager.yml")

	fs := checkSharedFailureDomain("testdata/dirty.rules.yml", rules, "testdata/alertmanager.yml", am)
	if len(fs) != 1 {
		t.Fatalf("got %d shared-failure-domain finding(s), want 1: %v", len(fs), fs)
	}
	// ProbeFailing watches hooks.example.com, which is also the webhook host.
	if fs[0].Line != 19 {
		t.Errorf("cited line %d, want 19 (the ProbeFailing expr)", fs[0].Line)
	}

	// With no Alertmanager config the check must stay silent rather than guess.
	if fs := checkSharedFailureDomain("x", rules, "", nil); fs != nil {
		t.Errorf("check ran without a receiver source: %v", fs)
	}
}

func TestAlertmanagerDetection(t *testing.T) {
	if !looksLikeAlertmanager(load(t, "alertmanager.yml")) {
		t.Error("alertmanager.yml not detected as a config")
	}
	if looksLikeAlertmanager(load(t, "dirty.rules.yml")) {
		t.Error("a rule file was mistaken for an Alertmanager config")
	}
}
