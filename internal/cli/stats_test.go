/*
©AngelaMos | 2026
stats_test.go

Tests for `angela cache stats` rendering and helpers in stats.go

Tests:
  TestFormatBytes          - bytes, KB and MB with one decimal
  TestHumanAge             - two most significant units, singular/plural, "just now"
  TestRenderStatsReport    - report lists entries, size, oldest/newest and hit rate
  TestRenderStatsEmpty     - empty cache prints a friendly message instead of ages
  TestRenderStatsLowHitTip - hit rate under 50% suggests a longer TTL
  TestBuildStatsJSON       - JSON shape carries counts, ages and hit rate
*/

package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/angela/internal/pypi"
)

func TestFormatBytes(t *testing.T) {
	t.Parallel()

	cases := map[int64]string{
		0:               "0 B",
		512:             "512 B",
		1536:            "1.5 KB",
		1258291:         "1.2 MB",
		3 * 1024 * 1024: "3.0 MB",
	}
	for in, want := range cases {
		if got := formatBytes(in); got != want {
			t.Errorf("formatBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestHumanAge(t *testing.T) {
	t.Parallel()

	cases := map[time.Duration]string{
		10 * time.Second:              "just now",
		time.Minute:                   "1 minute",
		5 * time.Minute:               "5 minutes",
		time.Hour + 30*time.Minute:    "1 hour 30 minutes",
		7 * 24 * time.Hour:            "7 days",
		52*time.Hour + 10*time.Minute: "2 days 4 hours",
		24*time.Hour + 1*time.Hour:    "1 day 1 hour",
		-5 * time.Minute:              "just now",
	}
	for in, want := range cases {
		if got := humanAge(in); got != want {
			t.Errorf("humanAge(%v) = %q, want %q", in, got, want)
		}
	}
}

func sampleStats(now time.Time) pypi.CacheStats {
	return pypi.CacheStats{
		Dir: "/tmp/cache",
		Entries: []pypi.CacheEntryInfo{
			{Name: "requests", Size: 1024, CachedAt: now.Add(-7 * 24 * time.Hour)},
			{Name: "flask", Size: 512, CachedAt: now.Add(-5 * time.Minute)},
		},
		TotalSize: 1536,
		Counters: pypi.CacheCounters{
			Hits: 8, Revalidated: 1, Misses: 1,
			Since: now.Add(-48 * time.Hour),
		},
	}
}

func TestRenderStatsReport(t *testing.T) {
	t.Parallel()

	now := time.Now()
	var buf bytes.Buffer
	renderStats(&buf, sampleStats(now), now)
	out := stripANSI(buf.String())

	for _, want := range []string{
		"Cache Statistics",
		"Total entries:",
		"2",
		"1.5 KB",
		"7 days ago (requests.json)",
		"5 minutes ago (flask.json)",
		"90% of 10 lookups",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "TTL may be too short") {
		t.Errorf("90%% hit rate should not show the TTL tip:\n%s", out)
	}
}

func TestRenderStatsEmpty(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	renderStats(&buf, pypi.CacheStats{}, time.Now())
	out := stripANSI(buf.String())

	if !strings.Contains(out, "cache is empty") {
		t.Errorf("expected empty-cache message:\n%s", out)
	}
	if !strings.Contains(out, "no lookups recorded yet") {
		t.Errorf("expected no-lookups message:\n%s", out)
	}
}

func TestRenderStatsLowHitTip(t *testing.T) {
	t.Parallel()

	now := time.Now()
	stats := sampleStats(now)
	stats.Counters = pypi.CacheCounters{Hits: 2, Misses: 10}

	var buf bytes.Buffer
	renderStats(&buf, stats, now)
	out := stripANSI(buf.String())

	if !strings.Contains(out, "TTL may be too short") {
		t.Errorf("expected low hit rate tip:\n%s", out)
	}
}

func TestBuildStatsJSON(t *testing.T) {
	t.Parallel()

	now := time.Now()
	got := buildStatsJSON(sampleStats(now), now)

	if got.TotalEntries != 2 || got.SizeBytes != 1536 {
		t.Errorf("entries/size = %d/%d", got.TotalEntries, got.SizeBytes)
	}
	if got.Oldest == nil || got.Oldest.Name != "requests" {
		t.Errorf("oldest = %+v", got.Oldest)
	}
	if got.Newest == nil || got.Newest.Name != "flask" {
		t.Errorf("newest = %+v", got.Newest)
	}
	if got.HitRate != 0.9 {
		t.Errorf("hit rate = %v, want 0.9", got.HitRate)
	}
	if got.CountingSince == nil {
		t.Error("counting_since should be set")
	}

	empty := buildStatsJSON(pypi.CacheStats{}, now)
	if empty.Oldest != nil || empty.Newest != nil || empty.CountingSince != nil {
		t.Errorf("empty cache should have null oldest/newest/since: %+v", empty)
	}
}
