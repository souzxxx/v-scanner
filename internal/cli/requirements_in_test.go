/*
©AngelaMos | 2026
requirements_in_test.go

Tests for pip-tools requirements.in support in update.go

Tests:
  TestIsRequirementsIn            - .in detection is case-insensitive and ignores .txt/.toml
  TestParseDepsRequirementsIn     - .in files go through the requirements parser (options and comments skipped)
  TestUpdateDepsFileRequirementsIn - updating a .in rewrites the spec and keeps comments and -c lines
  TestPipCompileHint              - the hint names the .in file that must be recompiled
*/

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleIn = `# top-level deps
-c constraints.txt
requests>=2.28.0  # HTTP client
Flask>=2.0.0
`

func writeTempIn(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "requirements.in")
	if err := os.WriteFile(path, []byte(sampleIn), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return path
}

func TestIsRequirementsIn(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"requirements.in":        true,
		"dev.in":                 true,
		"REQUIREMENTS.IN":        true,
		"dir/requirements.in":    true,
		"requirements.txt":       false,
		"pyproject.toml":         false,
		"requirements.in.backup": false,
	}
	for path, want := range cases {
		if got := isRequirementsIn(path); got != want {
			t.Errorf("isRequirementsIn(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestParseDepsRequirementsIn(t *testing.T) {
	t.Parallel()

	deps, err := parseDeps(writeTempIn(t))
	if err != nil {
		t.Fatalf("parseDeps: %v", err)
	}
	if len(deps) != 2 {
		t.Fatalf("expected 2 deps, got %d: %+v", len(deps), deps)
	}

	names := map[string]bool{}
	for _, d := range deps {
		names[strings.ToLower(d.Name)] = true
	}
	if !names["requests"] || !names["flask"] {
		t.Errorf("expected requests and flask, got %+v", deps)
	}
}

func TestUpdateDepsFileRequirementsIn(t *testing.T) {
	t.Parallel()

	path := writeTempIn(t)
	if err := updateDepsFile(
		path, map[string]string{"requests": ">=2.32.5"},
	); err != nil {
		t.Fatalf("updateDepsFile: %v", err)
	}

	data, err := os.ReadFile(path) //nolint:gosec // test temp file
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	got := string(data)

	for _, want := range []string{
		"# top-level deps",
		"-c constraints.txt",
		"requests>=2.32.5  # HTTP client",
		"Flask>=2.0.0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("updated file missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "requests>=2.28.0") {
		t.Errorf("old spec still present:\n%s", got)
	}
}

func TestPipCompileHint(t *testing.T) {
	t.Parallel()

	got := pipCompileHint(filepath.Join("deps", "dev.in"))
	if !strings.Contains(got, "pip-compile dev.in") {
		t.Errorf("hint should name the .in file, got %q", got)
	}
}
