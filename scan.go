package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"sort"
	"sync"
	"time"
)

const (
	confirmFactor  = 4 // addresses re-checked per finalist
	confirmRepeats = 3
	confirmWorkers = 8
	minSurvivors   = 6 // addresses that get every speed round
)

// stats collects every measurement of one address.
type stats struct {
	IP       netip.Addr
	Attempts int
	Samples  []result
}

func (s *stats) add(r result) {
	s.Attempts++
	if r.Error == "" {
		s.Samples = append(s.Samples, r)
	}
}

func (s *stats) successRate() float64 {
	if s.Attempts == 0 {
		return 0
	}
	return float64(len(s.Samples)) / float64(s.Attempts)
}

func (s *stats) duration(field func(result) time.Duration) time.Duration {
	values := make([]time.Duration, 0, len(s.Samples))
	for _, r := range s.Samples {
		values = append(values, field(r))
	}
	return median(values)
}

// latency is the median time to open a tunnel and finish a small download.
func (s *stats) latency() time.Duration {
	return s.duration(totalLatency)
}

func (s *stats) speed() (mbps float64, tests int) {
	var values []float64
	for _, r := range s.Samples {
		if r.SpeedMeasured {
			values = append(values, r.ThroughputMbps)
		}
	}
	return median(values), len(values)
}

// score rewards throughput and low latency, and penalises failed attempts.
func (s *stats) score() float64 {
	mbps, _ := s.speed()
	return max(mbps, 0.1) / max(s.latency().Seconds(), 0.001) * s.successRate()
}

func totalLatency(r result) time.Duration {
	return r.TCP + r.OuterTLS + r.WS + r.TTFB + r.SmallDownload
}

func median[T ~int64 | ~float64](values []T) T {
	if len(values) == 0 {
		return 0
	}
	v := slices.Clone(values)
	slices.Sort(v)
	mid := len(v) / 2
	if len(v)%2 == 1 {
		return v[mid]
	}
	return (v[mid-1] + v[mid]) / 2
}

// scan narrows candidates in three stages: a wide low-bandwidth discovery, a
// repeated latency check, and speed tests run one at a time so that they do not
// compete with each other for the local connection.
func scan(ctx context.Context, cfg config, tc trojanConfig, candidates []netip.Addr, baseline netip.Addr) []*stats {
	small := func(ip netip.Addr) result { return probeCandidate(ctx, cfg, tc, ip, 0) }
	large := func(ip netip.Addr) result { return probeCandidate(ctx, cfg, tc, ip, cfg.largeBytes) }

	all := make(map[netip.Addr]*stats)
	record := func(r result) {
		if r.Error != "" && cfg.verbose {
			fmt.Fprintf(os.Stderr, "%s failed: %s\n", r.IP, r.Error)
		}
		s := all[r.IP]
		if s == nil {
			if r.Error != "" {
				return // never worked; nothing to rank
			}
			s = &stats{IP: r.IP}
			all[r.IP] = s
		}
		s.add(r)
	}
	working := func() []*stats {
		list := make([]*stats, 0, len(all))
		for _, s := range all {
			list = append(list, s)
		}
		sortByLatency(list)
		return list
	}

	runStage(ctx, "discover", shuffled(candidates), cfg.workers, small, record)
	pool := working()
	fmt.Fprintf(os.Stderr, "working=%d of %d\n", len(pool), len(candidates))
	if ctx.Err() != nil || len(pool) == 0 {
		return pool
	}

	keep := max(cfg.finalists, cfg.top)
	pool = keepBest(pool, keep*confirmFactor, baseline)
	// Discovery latency was measured under load, so start again from scratch.
	discovery := pool
	all = make(map[netip.Addr]*stats, len(pool))
	for _, s := range pool {
		all[s.IP] = &stats{IP: s.IP}
	}
	for i := 0; i < confirmRepeats && ctx.Err() == nil; i++ {
		name := fmt.Sprintf("latency %d/%d", i+1, confirmRepeats)
		runStage(ctx, name, shuffled(addresses(pool)), confirmWorkers, small, record)
	}
	pool = slices.DeleteFunc(working(), func(s *stats) bool { return len(s.Samples) == 0 })
	if len(pool) == 0 {
		return discovery
	}
	if cfg.finalists == 0 || cfg.largeBytes == 0 || ctx.Err() != nil {
		return pool
	}

	pool = keepBest(pool, cfg.finalists, baseline)
	for i := 0; i < cfg.rounds && ctx.Err() == nil; i++ {
		if i > 0 {
			pool = keepBest(pool, max(len(pool)/2, minSurvivors), baseline)
		}
		name := fmt.Sprintf("speed %d/%d", i+1, cfg.rounds)
		runStage(ctx, name, shuffled(addresses(pool)), 1, large, record)
		sortByScore(pool)
	}
	return pool
}

// runStage probes every address and calls record from a single goroutine.
// Probes cut short by cancellation are not recorded.
func runStage(ctx context.Context, name string, ips []netip.Addr, workers int, probe func(netip.Addr) result, record func(result)) {
	jobs := make(chan netip.Addr)
	results := make(chan result)
	var wg sync.WaitGroup
	for range min(workers, len(ips)) {
		wg.Go(func() {
			for ip := range jobs {
				r := probe(ip)
				if r.Error != "" && ctx.Err() != nil {
					continue
				}
				results <- r
			}
		})
	}
	go func() {
		defer close(jobs)
		for _, ip := range ips {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	start := time.Now()
	done, ok := 0, 0
	report := func() {
		fmt.Fprintf(os.Stderr, "[%s] %d/%d ok=%d %s\n", name, done, len(ips), ok, time.Since(start).Round(time.Second))
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case r, open := <-results:
			if !open {
				report()
				return
			}
			done++
			if r.Error == "" {
				ok++
			}
			record(r)
		case <-ticker.C:
			report()
		}
	}
}

// keepBest returns the first n entries of a sorted list, plus the baseline.
func keepBest(list []*stats, n int, baseline netip.Addr) []*stats {
	if len(list) <= n {
		return list
	}
	kept := slices.Clone(list[:n])
	for _, s := range list[n:] {
		if s.IP == baseline {
			kept = append(kept, s)
		}
	}
	return kept
}

func sortByLatency(list []*stats) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if ra, rb := a.successRate(), b.successRate(); ra != rb {
			return ra > rb
		}
		if la, lb := a.latency(), b.latency(); la != lb {
			return la < lb
		}
		return a.IP.Less(b.IP)
	})
}

func sortByScore(list []*stats) {
	sort.SliceStable(list, func(i, j int) bool { return list[i].score() > list[j].score() })
}

func addresses(list []*stats) []netip.Addr {
	ips := make([]netip.Addr, len(list))
	for i, s := range list {
		ips[i] = s.IP
	}
	return ips
}

func shuffled(ips []netip.Addr) []netip.Addr {
	out := slices.Clone(ips)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func appendMissing(ips []netip.Addr, ip netip.Addr) []netip.Addr {
	if slices.Contains(ips, ip) {
		return ips
	}
	return append(ips, ip)
}

func printRanking(list []*stats, top int, baseline netip.Addr) {
	fmt.Fprintln(os.Stderr)
	fmt.Printf("%-15s %8s %8s %8s %8s %8s %8s %6s %8s %8s\n",
		"ip", "tcp", "tls", "ws", "ttfb", "total", "mbps", "tests", "success", "score")
	for i, s := range list {
		if i >= top && s.IP != baseline {
			continue
		}
		mbps, tests := s.speed()
		speed, score := "-", "-"
		if tests > 0 {
			speed, score = fmt.Sprintf("%.2f", mbps), fmt.Sprintf("%.2f", s.score())
		}
		note := ""
		if s.IP == baseline {
			note = "  (current)"
		}
		fmt.Printf("%-15s %8s %8s %8s %8s %8s %8s %6d %7.0f%% %8s%s\n",
			s.IP,
			formatDuration(s.duration(func(r result) time.Duration { return r.TCP })),
			formatDuration(s.duration(func(r result) time.Duration { return r.OuterTLS })),
			formatDuration(s.duration(func(r result) time.Duration { return r.WS })),
			formatDuration(s.duration(func(r result) time.Duration { return r.TTFB })),
			formatDuration(s.latency()),
			speed, tests, s.successRate()*100, score, note)
	}
}
