/*
©AngelaMos | 2026
stats.go

`angela cache stats` (alias `angela stats`): cache health at a glance (Desafio 2)

Shows how many package responses are cached, how much disk they use, the
oldest and newest entries, their average age, and the hit / revalidated /
miss counters recorded by previous runs. A hit rate under 50% after
several runs suggests the TTL is too short for how often angela is used.

Key exports (package-internal):
  newStatsCmd  - the cobra command, registered under `cache` and on root
  renderStats  - builds the human-readable report
  statsJSON    - the --json / --json-compact shape
  formatBytes  - 1536 -> "1.5 KB"
  humanAge     - 52h -> "2 days 4 hours"

Connects to:
  update.go          - newCacheCmd and newRootCmd add the command
  pypi/cache_stats.go - Client.CacheStats provides the data
  json_output.go     - shares the --json flags and the stdout writer
  ui                 - colors and symbols
*/

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/CarterPerez-dev/angela/internal/pypi"
	"github.com/CarterPerez-dev/angela/internal/ui"
	"github.com/spf13/cobra"
)

// lowHitRate is the threshold under which the report suggests a longer TTL
const lowHitRate = 0.5

func newStatsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "stats",
		Short: "Show cache statistics (entries, size, age, hit rate)",
		Long: `stats summarizes the local PyPI response cache in ~/.angela/cache:
number of cached packages, disk usage, oldest and newest entries, average
age, and how lookups were answered across previous runs:

  hits         fresh entry used, no network request
  revalidated  stale entry confirmed by PyPI (304 Not Modified)
  misses       nothing usable cached, full response downloaded

"angela cache clear" deletes the entries and resets the counters.`,
		Example: `  angela cache stats
  angela stats --json | jq .hit_rate`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runStats(defaultCacheDir())
		},
	}
	addJSONFlags(cmd)
	return cmd
}

func runStats(cacheDir string) error {
	client, err := pypi.NewClient(cacheDir)
	if err != nil {
		return err
	}
	stats, err := client.CacheStats()
	if err != nil {
		return fmt.Errorf("read cache: %w", err)
	}

	if jsonMode() {
		return printStatsJSON(stdout, stats, time.Now())
	}
	_, err = fmt.Fprint(stdout, renderStats(stats, time.Now()))
	return err
}

type statsEntryJSON struct {
	Name       string    `json:"name"`
	CachedAt   time.Time `json:"cached_at"`
	AgeSeconds int64     `json:"age_seconds"`
}

type statsJSON struct {
	CacheDir          string          `json:"cache_dir"`
	TotalEntries      int             `json:"total_entries"`
	SizeBytes         int64           `json:"size_bytes"`
	Oldest            *statsEntryJSON `json:"oldest"`
	Newest            *statsEntryJSON `json:"newest"`
	AverageAgeSeconds int64           `json:"average_age_seconds"`
	Hits              int64           `json:"hits"`
	Revalidated       int64           `json:"revalidated"`
	Misses            int64           `json:"misses"`
	HitRate           float64         `json:"hit_rate"`
	CountingSince     *time.Time      `json:"counting_since"`
}

func buildStatsJSON(stats pypi.CacheStats, now time.Time) statsJSON {
	out := statsJSON{
		CacheDir:          stats.Dir,
		TotalEntries:      len(stats.Entries),
		SizeBytes:         stats.TotalSize,
		AverageAgeSeconds: int64(stats.AverageAge(now).Seconds()),
		Hits:              stats.Counters.Hits,
		Revalidated:       stats.Counters.Revalidated,
		Misses:            stats.Counters.Misses,
		HitRate:           stats.Counters.HitRate(),
	}
	toJSON := func(e pypi.CacheEntryInfo) *statsEntryJSON {
		return &statsEntryJSON{
			Name:       e.Name,
			CachedAt:   e.CachedAt,
			AgeSeconds: int64(now.Sub(e.CachedAt).Seconds()),
		}
	}
	if e, ok := stats.Oldest(); ok {
		out.Oldest = toJSON(e)
	}
	if e, ok := stats.Newest(); ok {
		out.Newest = toJSON(e)
	}
	if !stats.Counters.Since.IsZero() {
		since := stats.Counters.Since
		out.CountingSince = &since
	}
	return out
}

func printStatsJSON(w io.Writer, stats pypi.CacheStats, now time.Time) error {
	payload := buildStatsJSON(stats, now)
	var (
		data []byte
		err  error
	)
	if jsonCompact {
		data, err = json.Marshal(payload)
	} else {
		data, err = json.MarshalIndent(payload, "", "  ")
	}
	if err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}

// renderStats builds the human-readable report
func renderStats(stats pypi.CacheStats, now time.Time) string {
	var b strings.Builder
	printf := func(format string, a ...any) {
		b.WriteString(fmt.Sprintf(format, a...))
	}
	row := func(label, value string) {
		printf("  %s %s\n", ui.HiBlack(padRight(label+":", 18)), value)
	}

	printf("\n  %s\n", ui.HiCyanBold("Cache Statistics"))
	printf("  %s\n", ui.HiBlack(ui.HRule(44)))

	row("Total entries", ui.HiWhite(fmt.Sprintf("%d", len(stats.Entries))))
	row("Cache size", ui.HiWhite(formatBytes(stats.TotalSize)))

	if oldest, ok := stats.Oldest(); ok {
		newest, _ := stats.Newest()
		row("Oldest entry", entryAge(oldest, now))
		row("Newest entry", entryAge(newest, now))
		row("Average age", ui.HiWhite(humanAge(stats.AverageAge(now))))
	} else {
		row("Entries", ui.HiBlackItalic("cache is empty"))
	}

	printf("\n")
	writeCounters(row, printf, stats.Counters, now)
	printf("\n")
	return b.String()
}

func entryAge(e pypi.CacheEntryInfo, now time.Time) string {
	return fmt.Sprintf("%s %s",
		ui.HiWhite(ago(now.Sub(e.CachedAt))),
		ui.HiBlack("("+e.Name+".json)"),
	)
}

func writeCounters(
	row func(label, value string),
	printf func(format string, a ...any),
	c pypi.CacheCounters,
	now time.Time,
) {
	if c.Lookups() == 0 {
		row("Hit rate", ui.HiBlackItalic(
			"no lookups recorded yet (run angela check or update)",
		))
		return
	}

	rate := c.HitRate()
	rateColor := ui.HiGreen
	if rate < lowHitRate {
		rateColor = ui.HiYellow
	}
	row("Hit rate", rateColor(fmt.Sprintf(
		"%.0f%% of %d lookups", rate*100, c.Lookups(),
	)))
	row("Hits", ui.Green(fmt.Sprintf("%d", c.Hits)))
	row("Revalidated (304)", ui.Cyan(fmt.Sprintf("%d", c.Revalidated)))
	row("Misses", ui.HiYellow(fmt.Sprintf("%d", c.Misses)))
	if !c.Since.IsZero() {
		row("Counting since", ui.HiBlack(ago(now.Sub(c.Since))))
	}

	if rate < lowHitRate && c.Lookups() >= 10 {
		tip := fmt.Sprintf(
			"Hit rate below %.0f%%: the %s TTL may be too short"+
				" for how often you run angela.",
			lowHitRate*100,
			humanAge(pypi.DefaultCacheTTL),
		)
		printf("\n  %s %s\n",
			ui.HiYellow(ui.ArrowRight), ui.HiBlackItalic(tip),
		)
	}
}

// formatBytes renders a byte count with a binary (1024) base
func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// humanAge renders a duration with its two most significant units,
// e.g. "7 days", "2 days 4 hours", "5 minutes", "just now"
func humanAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return "just now"
	}

	units := []struct {
		size time.Duration
		name string
	}{
		{24 * time.Hour, "day"},
		{time.Hour, "hour"},
		{time.Minute, "minute"},
	}

	var parts []string
	for _, u := range units {
		if n := int(d / u.size); n > 0 {
			name := u.name
			if n != 1 {
				name += "s" // pluralize() would turn "day" into "daies"
			}
			parts = append(parts, fmt.Sprintf("%d %s", n, name))
			d -= time.Duration(n) * u.size
		}
		if len(parts) == 2 {
			break
		}
	}
	return strings.Join(parts, " ")
}

// ago renders "5 minutes ago", or "just now" for very recent times
func ago(d time.Duration) string {
	age := humanAge(d)
	if age == "just now" {
		return age
	}
	return age + " ago"
}
