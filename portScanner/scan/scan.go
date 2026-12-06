// Package scan is the TCP-connect port scanner behind the portScanner
// command, importable so the oneClick pipeline can run it in-process and
// receive open ports as they are found.
package scan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// Top100Ports is the default port list: remote access, web and its usual
// alternates, databases, queues, container/orchestration and admin
// consoles.
var Top100Ports = []int{
	21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 389, 445, 465, 587, 593,
	636, 873, 993, 995, 1080, 1723, 2049, 3389, 5900, 5985, 5986, 6000,
	80, 81, 443, 3000, 3001, 3128, 4443, 5000, 5001, 7443, 8000, 8001, 8008,
	8080, 8081, 8082, 8083, 8088, 8089, 8090, 8181, 8443, 8880, 8888, 9000,
	9001, 9090, 9443, 9999, 10000,
	2082, 2083, 2086, 2087, 2095, 2096,
	1433, 1521, 3306, 5432, 5984, 6379, 7474, 9042, 9200, 9300, 11211, 27017,
	1883, 2181, 4369, 5672, 9092, 15672,
	2375, 2376, 2379, 2380, 6443, 8500, 10250,
	1099, 4848, 5044, 5601, 7001, 7002, 7077, 8009, 8086, 8161, 8834, 50070,
}

// AllPorts returns 1..65535.
func AllPorts() []int {
	out := make([]int, 65535)
	for i := range out {
		out[i] = i + 1
	}
	return out
}

// ParsePorts parses "80,443,8000-8100" into a sorted, de-duplicated list.
func ParsePorts(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty ports string")
	}
	set := make(map[int]struct{})
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			ends := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(ends[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid range start %q: %w", ends[0], err)
			}
			end, err := strconv.Atoi(strings.TrimSpace(ends[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid range end %q: %w", ends[1], err)
			}
			if start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range: %d-%d", start, end)
			}
			for p := start; p <= end; p++ {
				set[p] = struct{}{}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", part, err)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port out of range: %d", p)
		}
		set[p] = struct{}{}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// Options configures Run.
type Options struct {
	Ports       []int         // default Top100Ports
	Timeout     time.Duration // per connection attempt (default 5s)
	HostThreads int           // hosts in parallel (default 10)
	PortThreads int           // ports in parallel per host (default 50)
	Network     string        // "tcp" (default) or "udp"
	// OnOpen is called (from scanning goroutines, serialized) for every
	// open port as soon as it is found.
	OnOpen func(host string, port int)
	// PortsFor, when set, overrides Ports per host (nil result: Ports).
	PortsFor func(host string) []int
}

// Run connect-scans every host and returns the open ports per host
// (sorted). Hosts on the toolkit's exclusion list (netx) are skipped, and
// the per-host rate limit (AUTOHUNTING_RATE), when set, paces the
// connection attempts. A cancelled ctx stops the scan and returns what was
// found so far.
func Run(ctx context.Context, hosts []string, opts Options) map[string][]int {
	if len(opts.Ports) == 0 {
		opts.Ports = Top100Ports
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.HostThreads <= 0 {
		opts.HostThreads = 10
	}
	if opts.PortThreads <= 0 {
		opts.PortThreads = 50
	}
	if opts.Network == "" {
		opts.Network = "tcp"
	}
	limited := netx.Settings().Rate > 0

	results := make(map[string][]int)
	var mu sync.Mutex
	hostSem := make(chan struct{}, opts.HostThreads)
	var hostsWg sync.WaitGroup
	seen := map[string]struct{}{}

	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		if netx.Excluded(h) || ctx.Err() != nil {
			continue
		}
		hostSem <- struct{}{}
		hostsWg.Add(1)
		go func(h string) {
			defer func() { <-hostSem; hostsWg.Done() }()
			ports := opts.Ports
			if opts.PortsFor != nil {
				if p := opts.PortsFor(h); p != nil {
					ports = p
				}
			}
			portSem := make(chan struct{}, opts.PortThreads)
			var wg sync.WaitGroup
			for _, port := range ports {
				if ctx.Err() != nil {
					break
				}
				portSem <- struct{}{}
				wg.Add(1)
				go func(port int) {
					defer func() { <-portSem; wg.Done() }()
					if limited {
						if err := netx.Wait(ctx, h); err != nil {
							return
						}
					}
					if !dial(ctx, opts.Network, h, port, opts.Timeout) {
						return
					}
					mu.Lock()
					results[h] = append(results[h], port)
					if opts.OnOpen != nil {
						opts.OnOpen(h, port)
					}
					mu.Unlock()
				}(port)
			}
			wg.Wait()
		}(h)
	}
	hostsWg.Wait()

	mu.Lock()
	defer mu.Unlock()
	for h := range results {
		sort.Ints(results[h])
	}
	return results
}

func dial(ctx context.Context, network, host string, port int, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// netx.DialContext honours the toolkit's host -> IP overrides.
	conn, err := netx.DialContext(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// NormalizeHost strips a scheme, path and port from a target line; ""
// for blanks and # comments.
func NormalizeHost(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	if i := strings.Index(line, "://"); i >= 0 {
		line = line[i+3:]
	}
	if i := strings.IndexAny(line, "/?#"); i >= 0 {
		line = line[:i]
	}
	if h, p, err := net.SplitHostPort(line); err == nil {
		if _, perr := strconv.Atoi(p); perr == nil {
			return strings.ToLower(h)
		}
	}
	return strings.ToLower(strings.Trim(line, "[]"))
}
