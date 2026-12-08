//go:build windows

package main

import (
	"errors"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemDNSServers returns the DNS servers of the network adapters that
// are up and have a gateway -- what Windows itself uses (there is no
// /etc/resolv.conf). Without them every lookup the pipeline makes beyond
// A/AAAA (SOA, CAA, DMARC, NS checks of the takeover test) failed with
// "no DNS server configured".
func systemDNSServers() ([]string, string) {
	size := uint32(15000)
	var buf []byte
	for {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(syscall.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_PREFIX|windows.GAA_FLAG_INCLUDE_GATEWAYS, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || size <= uint32(len(buf)) {
			return nil, "network adapters (" + err.Error() + ")"
		}
	}
	if size == 0 {
		return nil, "network adapters"
	}
	var servers []string
	seen := map[string]bool{}
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.FirstGatewayAddress == nil {
			continue
		}
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			sa, err := d.Address.Sockaddr.Sockaddr()
			if err != nil {
				continue
			}
			var ip net.IP
			switch sa := sa.(type) {
			case *syscall.SockaddrInet4:
				ip = net.IP(sa.Addr[:]).To16()
			case *syscall.SockaddrInet6:
				ip = make(net.IP, net.IPv6len)
				copy(ip, sa.Addr[:])
				// fec0::/10 are the deprecated site-local addresses Windows
				// lists when no IPv6 DNS server is set; nothing answers there.
				if ip[0] == 0xfe && ip[1]&0xc0 == 0xc0 {
					continue
				}
			default:
				continue
			}
			s := net.JoinHostPort(ip.String(), "53")
			if !seen[s] {
				seen[s] = true
				servers = append(servers, s)
			}
		}
	}
	return servers, "network adapters"
}
