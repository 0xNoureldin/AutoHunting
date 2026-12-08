//go:build !windows

package main

import (
	"net"

	"github.com/miekg/dns"
)

// systemDNSServers returns the servers of /etc/resolv.conf.
func systemDNSServers() ([]string, string) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, "/etc/resolv.conf (" + err.Error() + ")"
	}
	var servers []string
	for _, s := range cfg.Servers {
		servers = append(servers, net.JoinHostPort(s, cfg.Port))
	}
	return servers, "/etc/resolv.conf"
}
