package http

import (
	"context"
	"errors"
	"fmt"
)

var DefaultPorts = []string{
	"80", "443", "8080", "8000", "8443", "8081", "81", "8888", "888",
	"8001", "82", "88", "9000", "5000", "4443", "8083", "8085", "554",
	"84", "8082", "83", "8010", "8181", "10000", "9090", "9001", "8880",
	"8008", "9999",
}

// ErrNoBase is returned by Probe when no endpoint of the target answered.
var ErrNoBase = errors.New("no reachable HTTP(S) port")

// Probe returns a client pinned to the first base of t that answers HTTP,
// trying them in the order of Target.Bases. ip is the address t resolved to
// (Target.Resolve); ports overrides DefaultPorts for a target given without
// a port (vhoster's -ports); timeout is in seconds.
func Probe(ctx context.Context, t Target, ip string, ports []string, timeout int) (*Client, error) {
	var lastErr error
	closed := map[string]bool{}
	for _, b := range t.Bases(ip, ports) {
		if closed[b.Port] {
			// Nothing accepted the connection for the other scheme, so
			// nothing will for this one either.
			continue
		}
		c, err := NewClient(b, timeout)
		if err != nil {
			return nil, err
		}
		err = c.Alive(ctx, t.Host)
		if err == nil {
			return c, nil
		}
		c.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if IsDialError(err) {
			closed[b.Port] = true
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w (last error: %v)", ErrNoBase, lastErr)
	}
	return nil, ErrNoBase
}
