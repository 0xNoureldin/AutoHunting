package dnsprobe

import (
	"reflect"
	"sort"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// ProbeStream hands over every alive name (dangling CNAMEs included) while
// the probe is running, and still returns the same report as Probe.
func TestProbeStreamReportsAliveNamesAsTheyResolve(t *testing.T) {
	z := &fakeZone{
		records: map[string][]dns.RR{
			"old.test.local.":  {rr(t, "old.test.local. 60 IN CNAME gone-app.azurewebsites.example.")},
			"live.test.local.": {rr(t, "live.test.local. 60 IN A 192.0.2.10")},
		},
		rcode: map[string]int{"old.test.local.": dns.RcodeNameError},
	}
	useResolvers(t, startFakeDNSServer(t, z.handle))

	var mu sync.Mutex
	var streamed []string
	rep := ProbeStream([]string{"nope.test.local", "old.test.local", "live.test.local"}, 2, 2, func(host string) {
		mu.Lock()
		streamed = append(streamed, host)
		mu.Unlock()
	})

	sort.Strings(streamed)
	if want := []string{"live.test.local", "old.test.local"}; !reflect.DeepEqual(streamed, want) {
		t.Fatalf("streamed = %v, want %v", streamed, want)
	}
	if want := []string{"old.test.local", "live.test.local"}; !reflect.DeepEqual(rep.Alive, want) {
		t.Fatalf("Alive = %v, want %v", rep.Alive, want)
	}
}
