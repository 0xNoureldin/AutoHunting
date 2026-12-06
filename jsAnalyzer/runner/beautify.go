package runner

import (
	"context"
	"runtime"
	"time"

	"github.com/cyinnove/logify"
	"github.com/ditashi/jsbeautifier-go/jsbeautifier"
)

const (
	// MaxBeautifySize: larger sources are analysed as they are.
	MaxBeautifySize = 5 * 1024 * 1024 // 5 MB
	// maxBeautifyWait caps how long a file waits for the beautifier. The
	// request timeout (-timeout) used to be the wait; with -timeout 300 one
	// pathological file held a worker for five minutes.
	maxBeautifyWait = 20 * time.Second
)

// beautifyWait is how long to wait for the beautifier: the request timeout,
// but never more than maxBeautifyWait.
func beautifyWait(timeout time.Duration) time.Duration {
	if timeout <= 0 || timeout > maxBeautifyWait {
		return maxBeautifyWait
	}
	return timeout
}

// beautifier runs the JS beautifier with a bound on how many runs exist at
// once. The beautifier cannot be cancelled: a run that outlives its wait
// keeps going in its goroutine. Each run holds a slot until it really
// ends, so such runs cannot pile up -- when every slot is taken the source
// is used as it is.
type beautifier struct {
	slots chan struct{}
	run   func(source string) (string, error)
}

func newBeautifier(slots int) *beautifier {
	if slots < 1 {
		slots = 1
	}
	return &beautifier{
		slots: make(chan struct{}, slots),
		run: func(source string) (string, error) {
			return jsbeautifier.Beautify(&source, jsbeautifier.DefaultOptions())
		},
	}
}

// defaultBeautifier serves the callers that have no Scanner.
var defaultBeautifier = newBeautifier(2 * runtime.GOMAXPROCS(0))

// beautify returns the beautified source, or the source itself when it is
// too large, when no slot is free, when the beautifier fails, or when it
// takes longer than wait.
func (b *beautifier) beautify(ctx context.Context, source string, wait time.Duration) string {
	if len(source) > MaxBeautifySize || source == "" {
		return source
	}
	select {
	case b.slots <- struct{}{}:
	default:
		return source // every slot is held, some by runs that timed out
	}

	type result struct {
		pretty string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-b.slots }()
		defer func() {
			if r := recover(); r != nil {
				done <- result{err: errBeautifyPanic}
			}
		}()
		pretty, err := b.run(source)
		done <- result{pretty, err}
	}()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			logify.Errorf("Error beautifying JS content: %v", r.err)
			return source
		}
		return r.pretty
	case <-timer.C:
		return source
	case <-ctx.Done():
		return source
	}
}

type beautifyError string

func (e beautifyError) Error() string { return string(e) }

const errBeautifyPanic = beautifyError("beautifier panicked")

// BeatifyJS beautifies source (see beautifier.beautify). It waits for
// min(opts.Timeout, 20s).
func BeatifyJS(source string, opts AnalyzeOptions) string {
	return defaultBeautifier.beautify(context.Background(), source, beautifyWait(opts.Timeout))
}
