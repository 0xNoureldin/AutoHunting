// Command portScanner is a TCP-connect port scanner.
//
//	portScanner -host example.com
//	portScanner -host-file hosts.txt -ports 80,443,8000-8100 -output-file open.txt
//
// Open ports are appended to -output-file as they are found, so an
// interrupted scan keeps its results; the file is rewritten sorted at the
// end. It honours the toolkit's target policy from the environment
// (AUTOHUNTING_EXCLUDE, AUTOHUNTING_RATE, AUTOHUNTING_RESOLVE; see netx).
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/noureldinSAF/AutoHunting/portScanner/scan"
)

// Top100Ports is kept here for the command's tests and help text.
var Top100Ports = scan.Top100Ports

func parsePorts(s string) ([]int, error) { return scan.ParsePorts(s) }
func normalizeHost(line string) string   { return scan.NormalizeHost(line) }

func readHostsFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var hosts []string
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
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
	return hosts, sc.Err()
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

	portsToScan := scan.Top100Ports
	if strings.TrimSpace(*portsFlag) != "" {
		parsed, err := parsePorts(*portsFlag)
		if err != nil {
			log.Fatalf("invalid -ports value: %v", err)
		}
		portsToScan = parsed
	} else if *allPorts {
		portsToScan = scan.AllPorts()
	}

	fmt.Printf("Scanning %d host(s) | %d port(s) | conn=%s | timeout=%ds | hostThreads=%d | portThreads=%d\n",
		len(hosts), len(portsToScan), connType, *timeout, *hostThreads, *portThreads)

	// Results are appended as they arrive so an interrupted scan keeps them.
	var out *os.File
	if strings.TrimSpace(*outputFile) != "" {
		f, err := os.Create(*outputFile)
		if err != nil {
			log.Fatalf("failed to create output file: %v", err)
		}
		out = f
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	results := scan.Run(ctx, hosts, scan.Options{
		Ports:       portsToScan,
		Timeout:     time.Duration(*timeout) * time.Second,
		HostThreads: *hostThreads,
		PortThreads: *portThreads,
		Network:     connType,
		OnOpen: func(h string, p int) {
			fmt.Printf("%s:%d OPEN\n", h, p)
			if out != nil {
				fmt.Fprintf(out, "%s:%d\n", h, p)
			}
		},
	})

	if out != nil {
		out.Close()
		hostsSorted := make([]string, 0, len(results))
		for h := range results {
			hostsSorted = append(hostsSorted, h)
		}
		sort.Strings(hostsSorted)
		var b strings.Builder
		for _, h := range hostsSorted {
			for _, p := range results[h] {
				fmt.Fprintf(&b, "%s:%d\n", h, p)
			}
		}
		if err := os.WriteFile(*outputFile, []byte(b.String()), 0o644); err != nil {
			log.Fatalf("failed to write output file: %v", err)
		}
		fmt.Printf("Results written to %s\n", *outputFile)
	}
	if ctx.Err() != nil {
		fmt.Println("Interrupted: partial results kept")
	}
	fmt.Printf("Done in %s\n", time.Since(start).Round(time.Millisecond))
}
