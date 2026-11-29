package http

import (
	"crypto/tls"
	"net/http"
	"sync"
	"time"
)

var (
	clientsMu sync.Mutex
	clients   = map[int]*http.Client{}
)

// getClient returns one shared client per timeout value. It used to build a
// brand new client and Transport for every single request -- thousands per
// vhost scan -- so no connection was ever reused (a full TCP+TLS handshake
// per candidate) and every abandoned Transport kept its idle connections
// open until garbage collection, piling up file descriptors against the
// very server being scanned.
//
// Redirects are not followed: the redirect status/size is part of what
// distinguishes a configured vhost from the default one, and following a
// redirect to "https://<candidate>/" would resolve the candidate through
// real DNS -- leaving the target server entirely and fingerprinting
// something else.
func getClient(timeout int) *http.Client {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	if c, ok := clients[timeout]; ok {
		return c
	}
	c := &http.Client{
		Timeout: time.Second * time.Duration(timeout),
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	clients[timeout] = c
	return c
}
