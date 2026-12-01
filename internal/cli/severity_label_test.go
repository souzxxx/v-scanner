/*
©AngelaMos | 2026
severity_label_test.go

Tests for the severity column rendered by severityLabel in output.go

The checks strip ANSI escapes, so they hold whether or not colors are
enabled in the test process (go test output is usually not a terminal).

Tests:
  TestSeverityLabelPlainText - every severity renders as the same fixed-width badge text
  TestSeverityLabelUnknown   - lowercase or unknown severities are uppercased and padded
*/

package cli

import (
	"regexp"
	"testing"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string {
	return ansiRe.ReplaceAllString(s, "")
}

func TestSeverityLabelPlainText(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"CRITICAL": " CRITICAL ",
		"HIGH":     " HIGH     ",
		"MODERATE": " MODERATE ",
		"LOW":      " LOW      ",
	}
	for sev, want := range cases {
		got := stripANSI(severityLabel(sev))
		if got != want {
			t.Errorf("severityLabel(%q) = %q, want %q", sev, got, want)
		}
		if len(got) != 10 {
			t.Errorf("severityLabel(%q) width = %d, want 10", sev, len(got))
		}
	}
}

func TestSeverityLabelUnknown(t *testing.T) {
	t.Parallel()

	if got := stripANSI(severityLabel("critical")); got != " CRITICAL " {
		t.Errorf("lowercase input: got %q", got)
	}
	if got := stripANSI(severityLabel("")); got != "          " {
		t.Errorf("empty severity: got %q", got)
	}
}
