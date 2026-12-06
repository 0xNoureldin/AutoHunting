package alterx

import (
	"runtime"
	"testing"
	"time"
)

// RunMutator stops reading once it has maxSize results. It used to just
// leave the loop: the goroutine feeding the channel then blocked forever on
// its next send, holding on to every name it had generated.
func TestRunMutatorLimitDoesNotLeakGoroutines(t *testing.T) {
	inputs := []string{"api.example.com", "dev.example.com", "mail.example.com", "shop.example.com"}

	// Without a limit the generator produces far more than the limit used
	// below, so the limited run really does stop early.
	all, err := RunMutator(inputs, 0, false)
	if err != nil {
		t.Fatalf("RunMutator: %v", err)
	}
	const limit = 5
	if len(all) <= limit*10 {
		t.Fatalf("expected many permutations to make the limit meaningful, got %d", len(all))
	}

	before := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		got, err := RunMutator(inputs, limit, false)
		if err != nil {
			t.Fatalf("RunMutator: %v", err)
		}
		if len(got) != limit {
			t.Fatalf("got %d results, want the limit of %d", len(got), limit)
		}
	}

	// Each leaked run left one goroutine behind: 20 runs, 20 goroutines.
	deadline := time.Now().Add(5 * time.Second)
	after := runtime.NumGoroutine()
	for after > before+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		after = runtime.NumGoroutine()
	}
	if after > before+2 {
		t.Fatalf("goroutines: %d before, %d after 20 limited runs -- the generator is still blocked on its channel", before, after)
	}
}
