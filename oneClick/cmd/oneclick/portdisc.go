package main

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
	"github.com/noureldinSAF/AutoHunting/portScanner/scan"
)

// Port discovery.
//
// Two passes, both per unique IP address rather than per hostname -- fifty
// names on one address are one machine, and scanning it fifty times only
// multiplies the traffic:
//
//   - a web-port sweep (always on): a connect to a short list of ports where
//     web applications live, so the HTTP probe finds the admin panel on
//     :8443 or the dev server on :3000 and not just whatever is on 80/443;
//   - a full port scan (-port-scan): the top 100 ports, a custom list or all
//     65535, on the target's own addresses. CDN / shared-edge addresses are
//     skipped: every customer of the CDN shares them, and what answers
//     there is the CDN, not the target.

// defaultWebPorts are the ports the web-port sweep tries on every address.
var defaultWebPorts = []int{
	80, 443, 81, 3000, 3001, 4443, 5000, 5001, 7001, 7443, 8000, 8001, 8008,
	8080, 8081, 8082, 8083, 8088, 8090, 8181, 8443, 8880, 8888, 9000, 9001,
	9090, 9443, 10000, 10443,
}

// cdnWebPorts are the only ports worth a look on a CDN address: a CDN
// accepts connections on all of its proxy ports for every customer, so an
// "open" port there says nothing until the HTTP probe gets a real answer.
var cdnWebPorts = []int{80, 443, 8080, 8443}

// nonHTTPPorts are services that never speak HTTP; open ports outside this
// set are handed to the HTTP probe.
var nonHTTPPorts = map[int]struct{}{
	21: {}, 22: {}, 23: {}, 25: {}, 53: {}, 110: {}, 111: {}, 135: {}, 139: {}, 143: {}, 389: {},
	445: {}, 465: {}, 587: {}, 593: {}, 636: {}, 873: {}, 993: {}, 995: {}, 1080: {}, 1099: {},
	1433: {}, 1521: {}, 1723: {}, 1883: {}, 2049: {}, 2181: {}, 3306: {}, 3389: {}, 4369: {},
	5432: {}, 5672: {}, 5900: {}, 6000: {}, 6379: {}, 9042: {}, 9092: {}, 9300: {}, 11211: {}, 27017: {},
}

// ignoredPorts are the common web ports excluded from ports.txt: 80/443
// are covered by every other web-facing stage, and 8080/8443 are common
// enough alternates that listing them on every host is noise. They are
// still probed over HTTP.
var ignoredPorts = map[int]struct{}{80: {}, 443: {}, 8080: {}, 8443: {}}

const (
	sweepDialTimeout    = 3 * time.Second
	portScanDialTimeout = 5 * time.Second
	// portScanThreadsFloor: a TCP connect is as cheap as a DNS query.
	portScanThreadsFloor = 50
)

// portState is what is known about open ports, per IP. It is saved to
// open_ports.json so a resumed run (or a later discovery round) only looks
// at addresses it has not seen yet.
type portState struct {
	mu     sync.Mutex
	Open   map[string][]int `json:"open"`
	Swept  map[string]bool  `json:"swept"`
	Full   map[string]bool  `json:"full,omitempty"`
	Tarpit map[string]bool  `json:"tarpit,omitempty"`
}

func newPortState() *portState {
	return &portState{Open: map[string][]int{}, Swept: map[string]bool{}, Full: map[string]bool{}, Tarpit: map[string]bool{}}
}

func (s *portState) init() {
	if s.Open == nil {
		s.Open = map[string][]int{}
	}
	if s.Swept == nil {
		s.Swept = map[string]bool{}
	}
	if s.Full == nil {
		s.Full = map[string]bool{}
	}
	if s.Tarpit == nil {
		s.Tarpit = map[string]bool{}
	}
}

func (s *portState) add(ip string, ports ...int) {
	set := map[int]struct{}{}
	for _, p := range append(s.Open[ip], ports...) {
		set[p] = struct{}{}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	s.Open[ip] = out
}

// sweep connects to the web ports of every address not swept yet and
// returns how many addresses it covered and how many open ports it found.
func (s *portState) sweep(ctx context.Context, ips []string, webPorts []int, concurrency int) (covered, open int) {
	var todo []string
	s.mu.Lock()
	for _, ip := range ips {
		if net.ParseIP(ip) != nil && !s.Swept[ip] {
			todo = append(todo, ip)
		}
	}
	s.mu.Unlock()
	if len(todo) == 0 {
		return 0, 0
	}
	if len(webPorts) == 0 {
		webPorts = defaultWebPorts
	}
	res := scan.Run(ctx, todo, scan.Options{
		Ports:       webPorts,
		Timeout:     sweepDialTimeout,
		HostThreads: max(concurrency, 20),
		PortThreads: len(webPorts),
		PortsFor: func(ip string) []int {
			if cdnOfIP(ip) != "" {
				return cdnWebPorts
			}
			return nil
		},
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ip := range todo {
		if ctx.Err() == nil {
			s.Swept[ip] = true
		}
		ports := res[ip]
		if cdnOfIP(ip) == "" && sweepLooksLikeTarpit(len(ports), len(webPorts)) {
			s.Tarpit[ip] = true
			s.Swept[ip] = true
			continue
		}
		if len(ports) > 0 {
			s.add(ip, ports...)
			open += len(ports)
			s.Swept[ip] = true
		}
	}
	return len(todo), open
}

// sweepLooksLikeTarpit: an address that accepts a connection on two thirds
// or more of a sweep of at least 10 web ports is answering for every port
// (a firewall or tarpit), not running that many web servers.
func sweepLooksLikeTarpit(found, swept int) bool {
	return swept >= 10 && found*3 >= swept*2
}

// tarpitIPs returns the addresses whose port results are ignored.
func (s *portState) tarpitIPs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sortedKeys(s.Tarpit)
}

// fakeConnectProbes are addresses no host can have (the documentation
// ranges of RFC 5737) on ports a firewall that answers for everything
// would answer on. A TCP connect to one of them can only succeed when
// something on the way -- a firewall, a VPN client, a proxy, an antivirus
// -- completes the handshake itself, for every address and port. Port
// discovery is meaningless on such a network: every port of every address
// looks open.
var fakeConnectProbes = []string{"192.0.2.1:81", "198.51.100.1:8000", "203.0.113.1:9443"}

// selfTestDial is replaceable for tests.
var selfTestDial = netx.DialContext

// networkFakesConnects reports whether connects to addresses that cannot
// exist succeed, and the first one that did.
func networkFakesConnects(ctx context.Context, timeout time.Duration) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ch := make(chan string, len(fakeConnectProbes))
	dial := selfTestDial // read once: the dials may outlive this call
	for _, addr := range fakeConnectProbes {
		go func(addr string) {
			c, err := dial(ctx, "tcp", addr)
			if err != nil {
				ch <- ""
				return
			}
			c.Close()
			ch <- addr
		}(addr)
	}
	for range fakeConnectProbes {
		if addr := <-ch; addr != "" {
			return true, addr
		}
	}
	return false, ""
}

// tarpitOpenPortThreshold is how many open ports on a single address make
// its results untrustworthy. Some firewalls, IDS tarpits and load balancers
// complete the TCP handshake on every port, so a connect scan reports all
// of them "open". Real internet-facing hosts very rarely expose this many
// services.
const tarpitOpenPortThreshold = 30

// fullScan scans ports on every address that is not a CDN's and has not
// been scanned yet. onOpen (may be nil) sees each open port as it is found.
// It returns the addresses scanned, the open ports found and the addresses
// dropped as tarpits.
func (s *portState) fullScan(ctx context.Context, ips []string, ports []int, concurrency int, onOpen func(ip string, port int)) (scanned, open int, tarpits []string) {
	var todo []string
	s.mu.Lock()
	for _, ip := range ips {
		if net.ParseIP(ip) != nil && !s.Full[ip] && cdnOfIP(ip) == "" {
			todo = append(todo, ip)
		}
	}
	s.mu.Unlock()
	if len(todo) == 0 {
		return 0, 0, nil
	}
	res := scan.Run(ctx, todo, scan.Options{
		Ports:       ports,
		Timeout:     portScanDialTimeout,
		HostThreads: max(concurrency, 10),
		PortThreads: max(concurrency, portScanThreadsFloor),
		OnOpen:      onOpen,
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ip := range todo {
		found := res[ip]
		if len(found) >= tarpitOpenPortThreshold {
			s.Tarpit[ip] = true
			tarpits = append(tarpits, ip)
			if ctx.Err() == nil {
				s.Full[ip] = true
			}
			continue
		}
		if ctx.Err() == nil {
			s.Full[ip] = true
		}
		s.add(ip, found...)
		open += len(found)
	}
	sort.Strings(tarpits)
	return len(todo), open, tarpits
}

// httpPortsFor returns the ports of a host's addresses worth sending an
// HTTP request to, and whether any of its addresses has port information
// at all (false: the caller should fall back to the default ports).
func (s *portState) httpPortsFor(ips []string) (ports []int, known bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := map[int]struct{}{}
	for _, ip := range ips {
		if s.Tarpit[ip] {
			continue
		}
		if s.Swept[ip] || s.Full[ip] {
			known = true
		}
		for _, p := range s.Open[ip] {
			if _, skip := nonHTTPPorts[p]; !skip {
				set[p] = struct{}{}
			}
		}
	}
	for p := range set {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, known
}

// portReport renders ports.txt (host:port, up to hostsPerIP hosts per
// address) and ports_by_ip.txt for every notable open port, and returns the
// total number of open ports known.
func (s *portState) portReport(hostsByIP map[string][]string) (byHost, byIP []string, total int) {
	const hostsPerIP = 10
	s.mu.Lock()
	defer s.mu.Unlock()
	ips := make([]string, 0, len(s.Open))
	for ip := range s.Open {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	seen := map[string]struct{}{}
	for _, ip := range ips {
		if s.Tarpit[ip] {
			continue
		}
		hosts := append([]string(nil), hostsByIP[ip]...)
		sort.Strings(hosts)
		for _, p := range s.Open[ip] {
			total++
			if _, ignored := ignoredPorts[p]; ignored {
				continue
			}
			label := "no known hostname"
			if len(hosts) > 0 {
				shown := hosts
				more := ""
				if len(shown) > hostsPerIP {
					shown, more = shown[:hostsPerIP], fmt.Sprintf(" +%d more", len(hosts)-hostsPerIP)
				}
				label = strings.Join(shown, ",") + more
				for _, h := range shown {
					l := h + ":" + strconv.Itoa(p)
					if _, dup := seen[l]; !dup {
						seen[l] = struct{}{}
						byHost = append(byHost, l)
					}
				}
			} else {
				byHost = append(byHost, net.JoinHostPort(ip, strconv.Itoa(p)))
			}
			byIP = append(byIP, fmt.Sprintf("%s  [%s]", net.JoinHostPort(ip, strconv.Itoa(p)), label))
		}
	}
	sort.Strings(byHost)
	return byHost, byIP, total
}

// dropTarpitHosts removes every result line belonging to a host with at
// least tarpitOpenPortThreshold open ports, returning the remaining lines
// and the hosts that were dropped.
func dropTarpitHosts(lines []string) (kept []string, dropped []string) {
	perHost := map[string]int{}
	hostOf := func(l string) string {
		if i := strings.LastIndex(l, ":"); i >= 0 {
			return l[:i]
		}
		return l
	}
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			perHost[hostOf(l)]++
		}
	}
	bad := map[string]struct{}{}
	for h, n := range perHost {
		if n >= tarpitOpenPortThreshold {
			bad[h] = struct{}{}
			dropped = append(dropped, h)
		}
	}
	sort.Strings(dropped)
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if _, isBad := bad[hostOf(t)]; isBad {
			continue
		}
		kept = append(kept, t)
	}
	return kept, dropped
}

// portScanStatus describes the port-scanning stage for the banner and
// summary: off, on with a specific -ports spec, on scanning all 65535
// ports, or on with the default top-100 list.
func portScanStatus(enabled, allPorts bool, portsSpec string) string {
	switch {
	case !enabled:
		return "off"
	case portsSpec != "":
		return "on (ports: " + portsSpec + ")"
	case allPorts:
		return "on (all 65535 ports)"
	default:
		return "on (top 100 ports)"
	}
}

// portScanPorts resolves the -ports / -all-ports choice to a port list.
func portScanPorts(allPorts bool, portsSpec string) ([]int, error) {
	switch {
	case portsSpec != "":
		return scan.ParsePorts(portsSpec)
	case allPorts:
		return scan.AllPorts(), nil
	default:
		return scan.Top100Ports, nil
	}
}
