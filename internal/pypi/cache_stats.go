/*
©AngelaMos | 2026
cache_stats.go

Hit/miss counters and on-disk statistics for the PyPI response cache

Each CLI run is a new process, so hit/miss counters cannot live only in
memory. The Client counts lookups while it works and FetchAllVersions
flushes the totals into _stats.json inside the cache directory at the end
of every bulk fetch. The leading underscore can never collide with a
package entry: PEP 503 normalization turns "_" into "-", so no normalized
package name starts with "_". Clear removes every .json file, which also
resets the counters together with the entries they describe.

Three outcomes are counted for every lookup:
  hit         - a fresh entry answered without any network request
                (also a stale entry served because PyPI was unreachable)
  revalidated - a stale entry confirmed by PyPI with 304 Not Modified
  miss        - nothing usable on disk, full response downloaded

Key exports:
  CacheCounters  - persisted hit / revalidated / miss totals
  CacheEntryInfo - name, size and age of one cached package
  CacheStats     - everything `angela cache stats` prints
  Cache.Stats    - scans the cache directory and loads the counters
  Cache.FlushCounters - adds in-memory counts to _stats.json

Connects to:
  cache.go  - extends Cache with counters
  client.go - FetchVersions records outcomes, FetchAllVersions flushes them
  cli/stats.go - renders CacheStats
*/

package pypi

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const statsFileName = "_stats.json"

// CacheCounters holds lookup outcomes accumulated across runs
type CacheCounters struct {
	Hits        int64     `json:"hits"`
	Revalidated int64     `json:"revalidated"`
	Misses      int64     `json:"misses"`
	Since       time.Time `json:"since"`
}

// Lookups returns the total number of recorded cache lookups
func (c CacheCounters) Lookups() int64 {
	return c.Hits + c.Revalidated + c.Misses
}

// HitRate returns the share of lookups answered without a full download
// (fresh hits plus 304 revalidations), between 0 and 1
func (c CacheCounters) HitRate() float64 {
	total := c.Lookups()
	if total == 0 {
		return 0
	}
	return float64(c.Hits+c.Revalidated) / float64(total)
}

// CacheEntryInfo describes one cached package response on disk
type CacheEntryInfo struct {
	Name     string
	Size     int64
	CachedAt time.Time
}

// CacheStats is a snapshot of the cache directory and its counters
type CacheStats struct {
	Dir       string
	Entries   []CacheEntryInfo
	TotalSize int64
	Counters  CacheCounters
}

// Oldest returns the entry with the earliest CachedAt
func (s CacheStats) Oldest() (CacheEntryInfo, bool) {
	if len(s.Entries) == 0 {
		return CacheEntryInfo{}, false
	}
	oldest := s.Entries[0]
	for _, e := range s.Entries[1:] {
		if e.CachedAt.Before(oldest.CachedAt) {
			oldest = e
		}
	}
	return oldest, true
}

// Newest returns the entry with the latest CachedAt
func (s CacheStats) Newest() (CacheEntryInfo, bool) {
	if len(s.Entries) == 0 {
		return CacheEntryInfo{}, false
	}
	newest := s.Entries[0]
	for _, e := range s.Entries[1:] {
		if e.CachedAt.After(newest.CachedAt) {
			newest = e
		}
	}
	return newest, true
}

// AverageAge returns the mean age of all entries relative to now
func (s CacheStats) AverageAge(now time.Time) time.Duration {
	if len(s.Entries) == 0 {
		return 0
	}
	var total time.Duration
	for _, e := range s.Entries {
		total += now.Sub(e.CachedAt)
	}
	return total / time.Duration(len(s.Entries))
}

func (c *Cache) recordHit()         { c.hits.Add(1) }
func (c *Cache) recordRevalidated() { c.revalidated.Add(1) }
func (c *Cache) recordMiss()        { c.misses.Add(1) }

// FlushCounters adds the counts gathered by this process to _stats.json
// and resets the in-memory counters. Nothing is written when no lookup
// happened, so read-only commands never touch the file.
func (c *Cache) FlushCounters() error {
	hits := c.hits.Swap(0)
	reval := c.revalidated.Swap(0)
	misses := c.misses.Swap(0)
	if hits+reval+misses == 0 {
		return nil
	}

	counters, err := c.loadCounters()
	if err != nil {
		counters = CacheCounters{}
	}
	if counters.Since.IsZero() {
		counters.Since = time.Now()
	}
	counters.Hits += hits
	counters.Revalidated += reval
	counters.Misses += misses

	data, err := json.Marshal(counters)
	if err != nil {
		return err
	}
	return c.writeAtomic(statsFileName, data)
}

// Stats lists every cached package with its size and age and loads the
// persisted hit/miss counters
func (c *Cache) Stats() (CacheStats, error) {
	stats := CacheStats{Dir: c.dir}

	dirEntries, err := os.ReadDir(c.dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return stats, nil
		}
		return stats, err
	}

	for _, de := range dirEntries {
		name := de.Name()
		if de.IsDir() || !isEntryFile(name) {
			continue
		}

		info, err := de.Info()
		if err != nil {
			continue
		}

		cachedAt := info.ModTime()
		if entry, ok := c.Get(strings.TrimSuffix(name, ".json")); ok &&
			!entry.CachedAt.IsZero() {
			cachedAt = entry.CachedAt
		}

		stats.Entries = append(stats.Entries, CacheEntryInfo{
			Name:     strings.TrimSuffix(name, ".json"),
			Size:     info.Size(),
			CachedAt: cachedAt,
		})
		stats.TotalSize += info.Size()
	}

	if counters, err := c.loadCounters(); err == nil {
		stats.Counters = counters
	}
	return stats, nil
}

// isEntryFile reports whether a file in the cache dir is a package entry,
// skipping the counters file and temp files left by an interrupted write
func isEntryFile(name string) bool {
	return filepath.Ext(name) == ".json" &&
		!strings.HasPrefix(name, "_") &&
		!strings.HasPrefix(name, "tmp-")
}

func (c *Cache) loadCounters() (CacheCounters, error) {
	var counters CacheCounters
	path := filepath.Join(c.dir, statsFileName)
	data, err := os.ReadFile(path) //nolint:gosec // fixed name in cache dir
	if err != nil {
		return counters, err
	}
	err = json.Unmarshal(data, &counters)
	return counters, err
}

func (c *Cache) writeAtomic(name string, data []byte) error {
	tmp, err := os.CreateTemp(c.dir, "tmp-*.json")
	if err != nil {
		return err
	}
	if _, writeErr := tmp.Write(data); writeErr != nil {
		_ = tmp.Close()           //nolint:errcheck
		_ = os.Remove(tmp.Name()) //nolint:errcheck,gosec
		return writeErr
	}
	_ = tmp.Close()                                          //nolint:errcheck
	return os.Rename(tmp.Name(), filepath.Join(c.dir, name)) //nolint:gosec
}
