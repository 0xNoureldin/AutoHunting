package scan

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestRunFindsOpenPortAndReportsItLive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := ln.Addr().(*net.TCPAddr).Port

	// A port that was just closed is a reliable "closed" sample.
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	var live []string
	got := Run(context.Background(), []string{"127.0.0.1", "127.0.0.1", ""}, Options{
		Ports:   []int{open, closed},
		Timeout: time.Second,
		OnOpen:  func(h string, p int) { live = append(live, h+":"+strconv.Itoa(p)) },
	})
	if len(got) != 1 || len(got["127.0.0.1"]) != 1 || got["127.0.0.1"][0] != open {
		t.Fatalf("results = %v, want only port %d", got, open)
	}
	if len(live) != 1 {
		t.Fatalf("OnOpen calls = %v", live)
	}
}

func TestRunPortsForOverride(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	open := ln.Addr().(*net.TCPAddr).Port
	got := Run(context.Background(), []string{"127.0.0.1"}, Options{
		Ports:    []int{1},
		Timeout:  time.Second,
		PortsFor: func(string) []int { return []int{open} },
	})
	if len(got["127.0.0.1"]) != 1 {
		t.Fatalf("results = %v", got)
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := Run(ctx, []string{"127.0.0.1"}, Options{Ports: []int{1, 2, 3}}); len(got) != 0 {
		t.Fatalf("results = %v", got)
	}
}
