/*
©AngelaMos | 2026
cache_stats_test.go

Tests for hit/miss counters and directory statistics in cache_stats.go

All tests run without network access: fresh entries are written to a
temp cache first, so FetchAllVersions answers every lookup from disk.

Tests:
  TestCacheStatsEmptyDir          - an empty or missing cache reports zero entries
  TestCacheStatsEntries           - sizes, oldest/newest and average age come from the entries
  TestCacheStatsSkipsInternalFiles - _stats.json and tmp-* files are not counted as entries
  TestFlushCountersAccumulates    - counters add up across flushes and survive a new Cache
  TestFlushCountersNoopWhenIdle   - no lookups means no _stats.json is written
  TestFetchAllVersionsCountsHits  - fresh cache entries are counted as hits and flushed
  TestCacheCountersHitRate        - hit rate includes revalidations and handles zero lookups
  TestClearResetsCounters         - cache clear also removes the counters file
*/

package pypi

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestCache(t *testing.T) *Cache {
	t.Helper()
	c, err := NewCache(t.TempDir(), time.Hour)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	return c
}

func seed(t *testing.T, c *Cache, name string, at time.Time) {
	t.Helper()
	if err := c.Set(name, &CacheEntry{
		ETag:     `"x"`,
		Versions: []string{"1.0.0", "2.0.0"},
		CachedAt: at,
	}); err != nil {
		t.Fatalf("Set %s: %v", name, err)
	}
}

func TestCacheStatsEmptyDir(t *testing.T) {
	t.Parallel()

	c := newTestCache(t)
	stats, err := c.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if len(stats.Entries) != 0 || stats.TotalSize != 0 {
		t.Errorf("expected empty stats, got %+v", stats)
	}
	if _, ok := stats.Oldest(); ok {
		t.Error("Oldest should report false on an empty cache")
	}

	missing := &Cache{dir: filepath.Join(t.TempDir(), "nope"), ttl: time.Hour}
	if _, err := missing.Stats(); err != nil {
		t.Errorf("missing dir should not be an error: %v", err)
	}
}

func TestCacheStatsEntries(t *testing.T) {
	t.Parallel()

	c := newTestCache(t)
	now := time.Now()
	seed(t, c, "requests", now.Add(-7*24*time.Hour))
	seed(t, c, "flask", now.Add(-5*time.Minute))
	seed(t, c, "django", now.Add(-2*time.Hour))

	stats, err := c.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if len(stats.Entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(stats.Entries))
	}

	var sum int64
	for _, e := range stats.Entries {
		if e.Size <= 0 {
			t.Errorf("entry %s has size %d", e.Name, e.Size)
		}
		sum += e.Size
	}
	if stats.TotalSize != sum {
		t.Errorf("TotalSize = %d, want %d", stats.TotalSize, sum)
	}

	if oldest, _ := stats.Oldest(); oldest.Name != "requests" {
		t.Errorf("oldest = %s, want requests", oldest.Name)
	}
	if newest, _ := stats.Newest(); newest.Name != "flask" {
		t.Errorf("newest = %s, want flask", newest.Name)
	}

	avg := stats.AverageAge(now)
	want := (7*24*time.Hour + 5*time.Minute + 2*time.Hour) / 3
	if diff := avg - want; diff > time.Second || diff < -time.Second {
		t.Errorf("AverageAge = %v, want ~%v", avg, want)
	}
}

func TestCacheStatsSkipsInternalFiles(t *testing.T) {
	t.Parallel()

	c := newTestCache(t)
	seed(t, c, "requests", time.Now())
	c.recordMiss()
	if err := c.FlushCounters(); err != nil {
		t.Fatalf("FlushCounters: %v", err)
	}
	//nolint:gosec // test temp file
	if err := os.WriteFile(
		filepath.Join(c.dir, "tmp-123.json"), []byte("{"), 0o600,
	); err != nil {
		t.Fatal(err)
	}

	stats, err := c.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if len(stats.Entries) != 1 || stats.Entries[0].Name != "requests" {
		t.Errorf("expected only requests, got %+v", stats.Entries)
	}
}

func TestFlushCountersAccumulates(t *testing.T) {
	t.Parallel()

	c := newTestCache(t)
	c.recordHit()
	c.recordHit()
	c.recordMiss()
	if err := c.FlushCounters(); err != nil {
		t.Fatalf("first flush: %v", err)
	}

	again, err := NewCache(c.dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	again.recordHit()
	again.recordRevalidated()
	if err = again.FlushCounters(); err != nil {
		t.Fatalf("second flush: %v", err)
	}

	stats, err := again.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	got := stats.Counters
	if got.Hits != 3 || got.Revalidated != 1 || got.Misses != 1 {
		t.Errorf("counters = %+v, want hits=3 revalidated=1 misses=1", got)
	}
	if got.Since.IsZero() {
		t.Error("Since should be set on first flush")
	}
}

func TestFlushCountersNoopWhenIdle(t *testing.T) {
	t.Parallel()

	c := newTestCache(t)
	if err := c.FlushCounters(); err != nil {
		t.Fatalf("FlushCounters: %v", err)
	}
	statsPath := filepath.Join(c.dir, statsFileName)
	if _, err := os.Stat(statsPath); !os.IsNotExist(err) {
		t.Errorf("expected no stats file, stat err = %v", err)
	}
}

func TestFetchAllVersionsCountsHits(t *testing.T) {
	t.Parallel()

	client, err := NewClient(t.TempDir())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	seed(t, client.cache, "requests", time.Now())
	seed(t, client.cache, "flask", time.Now())

	results := client.FetchAllVersions(
		context.Background(), []string{"requests", "Flask"},
	)
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("fetch %s: %v", r.Name, r.Err)
		}
	}

	stats, err := client.CacheStats()
	if err != nil {
		t.Fatalf("CacheStats: %v", err)
	}
	if stats.Counters.Hits != 2 || stats.Counters.Misses != 0 {
		t.Errorf("counters = %+v, want 2 hits and 0 misses", stats.Counters)
	}
}

func TestCacheCountersHitRate(t *testing.T) {
	t.Parallel()

	if rate := (CacheCounters{}).HitRate(); rate != 0 {
		t.Errorf("zero lookups: rate = %v, want 0", rate)
	}
	c := CacheCounters{Hits: 6, Revalidated: 2, Misses: 2}
	if rate := c.HitRate(); rate != 0.8 {
		t.Errorf("rate = %v, want 0.8", rate)
	}
	if c.Lookups() != 10 {
		t.Errorf("lookups = %d, want 10", c.Lookups())
	}
}

func TestClearResetsCounters(t *testing.T) {
	t.Parallel()

	c := newTestCache(t)
	seed(t, c, "requests", time.Now())
	c.recordHit()
	if err := c.FlushCounters(); err != nil {
		t.Fatal(err)
	}
	if err := c.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}

	stats, err := c.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if len(stats.Entries) != 0 || stats.Counters.Lookups() != 0 {
		t.Errorf("expected everything cleared, got %+v", stats)
	}
}
