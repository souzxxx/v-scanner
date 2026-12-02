/*
©AngelaMos | 2026
color_test.go

Tests for severity badges and NO_COLOR / --no-color handling in color.go

These tests change the package-level color.NoColor switch, so none of them
run in parallel and each one restores the original value when it finishes.

Tests:
  TestCriticalBadgeUsesRedBackground - CRITICAL badge emits the ANSI red background code (41)
  TestHighBadgeUsesBackground        - HIGH badge emits a background code (103)
  TestApplyColorModeNoColorEnv       - NO_COLOR=1 disables every escape sequence
  TestApplyColorModeFlag             - --no-color disables colors even without NO_COLOR
  TestApplyColorModeEmptyNoColor     - an empty NO_COLOR value leaves colors on
*/

package ui

import (
	"strings"
	"testing"

	"github.com/fatih/color"
)

// withColorsOn forces colors on for one test and restores the previous
// value afterwards
func withColorsOn(t *testing.T) {
	t.Helper()
	prev := color.NoColor
	color.NoColor = false
	t.Cleanup(func() { color.NoColor = prev })
}

func TestCriticalBadgeUsesRedBackground(t *testing.T) {
	withColorsOn(t)

	got := CriticalBadge(" CRITICAL ")
	if !strings.Contains(got, "\x1b[") {
		t.Fatalf("expected ANSI escape, got %q", got)
	}
	if !strings.Contains(got, ";41;") && !strings.Contains(got, "[41;") {
		t.Errorf("expected red background code 41 in %q", got)
	}
	if !strings.Contains(got, " CRITICAL ") {
		t.Errorf("label text missing from %q", got)
	}
}

func TestHighBadgeUsesBackground(t *testing.T) {
	withColorsOn(t)

	got := HighBadge(" HIGH ")
	if !strings.Contains(got, "103") {
		t.Errorf("expected hi-yellow background code 103 in %q", got)
	}
}

func TestApplyColorModeNoColorEnv(t *testing.T) {
	withColorsOn(t)
	t.Setenv("NO_COLOR", "1")

	ApplyColorMode(false)

	if ColorEnabled() {
		t.Fatal("NO_COLOR=1 should disable colors")
	}
	if got := CriticalBadge(" CRITICAL "); got != " CRITICAL " {
		t.Errorf("expected plain text with NO_COLOR, got %q", got)
	}
}

func TestApplyColorModeFlag(t *testing.T) {
	withColorsOn(t)
	t.Setenv("NO_COLOR", "")

	ApplyColorMode(true)

	if ColorEnabled() {
		t.Fatal("--no-color should disable colors")
	}
	if got := Red("x"); got != "x" {
		t.Errorf("expected plain text with --no-color, got %q", got)
	}
}

func TestApplyColorModeEmptyNoColor(t *testing.T) {
	withColorsOn(t)
	t.Setenv("NO_COLOR", "")

	ApplyColorMode(false)

	if !ColorEnabled() {
		t.Error("an empty NO_COLOR must not disable colors")
	}
}
