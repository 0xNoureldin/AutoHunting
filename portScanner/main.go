package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Top100Ports is a curated list of the 100 ports most likely to matter in
// external recon: remote access, databases, caches, message brokers,
// container/orchestration APIs, admin consoles and common alternate web
// ports. It replaces a list that was 38 real ports padded out with 62
// consecutive Windows RPC ephemeral ports (49152-49199), which are almost
// never reachable or interesting on an internet-facing host.
var Top100Ports = []int{
	// remote access / file transfer / mail / directory
	21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 389, 445, 465, 587, 593,
	636, 873, 993, 995, 1080, 1723, 2049, 3389, 5900, 5985, 5986, 6000,
	// web (standard and alternate)
	80, 81, 443, 3000, 3001, 3128, 4443, 5000, 5001, 7443, 8000, 8001, 8008,
	8080, 8081, 8082, 8083, 8088, 8089, 8090, 8181, 8443, 8880, 8888, 9000,
	9001, 9090, 9443, 9999, 10000,
	// hosting control panels (cPanel/WHM/webmail)
	2082, 2083, 2086, 2087, 2095, 2096,
	// databases / caches / search
	1433, 1521, 3306, 5432, 5984, 6379, 7474, 9042, 9200, 9300, 11211, 27017,
	// brokers / streaming / coordination
	1883, 2181, 4369, 5672, 9092, 15672,
	// container, orchestration and service-discovery APIs
	2375, 2376, 2379, 2380, 6443, 8500, 10250,
	// app servers / admin consoles / monitoring
	1099, 4848, 5044, 5601, 7001, 7002, 7077, 8009, 8086, 8161, 8834, 50070,
}

func scanPort(connType, host string, port int, timeout time.Duration) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout(connType, addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	return true
}

// parsePorts supports: "80,443,1000-2000"
func parsePorts(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty ports string")
	}

	set := make(map[int]struct{})
	parts := strings.Split(s, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// Range like 1000-2000
		if strings.Contains(part, "-") {
			ends := strings.SplitN(part, "-", 2)
			if len(ends) != 2 {
				return nil, fmt.Errorf("invalid range: %q", part)
			}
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

		// Single port like 80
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

func readHostsFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var hosts []string
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := normalizeHost(sc.Text())
		if line == "" {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		hosts = append(hosts, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return hosts, nil
}

// normalizeHost reduces an input line to a bare host: comments and blanks
// become "", and a "host:port" entry (oneClick merges notable open ports
// back into its subdomain list in that form) becomes "host" -- dialing
// "host:8081" as a hostname would build the invalid address
// "[host:8081]:22" for every port and silently find nothing.
func normalizeHost(line string) string {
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

func main() {
	start := time.Now()

	host := flag.String("host", "", "Target host to scan")
	portsFlag := flag.String("ports", "", "Comma-separated list of ports or port ranges to scan (e.g., 80,443,1000-2000)")
	allPorts := flag.Bool("all-ports", false, "Scan all 65535 ports instead of the default top 100 (ignored if -ports is set)")
	timeout := flag.Int("timeout", 10, "Timeout in seconds for each port scan")
	portThreads := flag.Int("threads", 10, "Number of concurrent threads to use for port scanning")
	hostThreads := flag.Int("host-threads", 10, "Number of concurrent threads to use for host scanning")
	hostFile := flag.String("host-file", "", "File containing list of hosts to scan (one per line)")
	connectionType := flag.String("connection-type", "tcp", "Type of connection to use (tcp/udp)")
	outputFile := flag.String("output-file", "", "File to write the scan results to")
	flag.Parse()

	if *timeout < 1 {
		log.Fatal("timeout must be at least 1 second")
	}
	if *portThreads < 1 {
		log.Fatal("threads must be at least 1")
	}
	if *hostThreads < 1 {
		log.Fatal("host-threads must be at least 1")
	}

	connType := strings.ToLower(strings.TrimSpace(*connectionType))
	if connType != "tcp" && connType != "udp" {
		log.Fatal("connection-type must be tcp or udp")
	}

	// Decide which hosts to scan
	var hosts []string
	if strings.TrimSpace(*hostFile) != "" {
		h, err := readHostsFromFile(*hostFile)
		if err != nil {
			log.Fatalf("failed to read host-file: %v", err)
		}
		hosts = h
	} else {
		if strings.TrimSpace(*host) == "" {
			log.Fatal("Host is required (use -host or -host-file)")
		}
		hosts = []string{normalizeHost(*host)}
	}

	if len(hosts) == 0 {
		log.Fatal("no hosts to scan")
	}

	// Decide which ports to scan: -ports takes precedence, then -all-ports,
	// falling back to the default top-100 list.
	portsToScan := Top100Ports
	if strings.TrimSpace(*portsFlag) != "" {
		parsed, err := parsePorts(*portsFlag)
		if err != nil {
			log.Fatalf("invalid -ports value: %v", err)
		}
		portsToScan = parsed
	} else if *allPorts {
		portsToScan = make([]int, 65535)
		for i := range portsToScan {
			portsToScan[i] = i + 1
		}
	}

	fmt.Printf("Scanning %d host(s) | %d port(s) | conn=%s | timeout=%ds | hostThreads=%d | portThreads=%d\n",
		len(hosts), len(portsToScan), connType, *timeout, *hostThreads, *portThreads)

	// Collect results for output
	// map[host][]openPorts
	results := make(map[string][]int)
	var resultsMu sync.Mutex

	// host concurrency control
	hostSem := make(chan struct{}, *hostThreads)
	var hostsWg sync.WaitGroup

	// Semaphores are acquired BEFORE spawning each goroutine. Spawning first
	// and acquiring inside meant -all-ports parked 65535 goroutines per
	// active host (x host-threads) all at once -- hundreds of thousands of
	// goroutines and gigabytes of stack for a scan whose real parallelism
	// is only host-threads x threads.
	for _, h := range hosts {
		h := h
		hostSem <- struct{}{}
		hostsWg.Add(1)

		go func() {
			defer hostsWg.Done()
			defer func() { <-hostSem }()

			// port concurrency control (per host)
			portSem := make(chan struct{}, *portThreads)
			var portsWg sync.WaitGroup

			for _, port := range portsToScan {
				port := port
				portSem <- struct{}{}
				portsWg.Add(1)

				go func() {
					defer portsWg.Done()
					defer func() { <-portSem }()

					if scanPort(connType, h, port, time.Duration(*timeout)*time.Second) {
						// UDP note: DialTimeout success often means "open|filtered"
						fmt.Printf("%s:%d OPEN\n", h, port)

						resultsMu.Lock()
						results[h] = append(results[h], port)
						resultsMu.Unlock()
					}
				}()
			}

			portsWg.Wait()

			// Keep ports sorted per host
			resultsMu.Lock()
			sort.Ints(results[h])
			resultsMu.Unlock()
		}()
	}

	hostsWg.Wait()

	// Write output if requested
	if strings.TrimSpace(*outputFile) != "" {
		f, err := os.Create(*outputFile)
		if err != nil {
			log.Fatalf("failed to create output file: %v", err)
		}
		defer f.Close()

		// simple, readable output
		hostsSorted := make([]string, 0, len(results))
		for h := range results {
			hostsSorted = append(hostsSorted, h)
		}
		sort.Strings(hostsSorted)

		for _, h := range hostsSorted {
			for _, p := range results[h] {
				_, _ = fmt.Fprintf(f, "%s:%d\n", h, p)
			}
		}

		fmt.Printf("Results written to %s\n", *outputFile)
	}

	fmt.Printf("Done in %s\n", time.Since(start).Round(time.Millisecond))
}
