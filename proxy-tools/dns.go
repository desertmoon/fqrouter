package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// defaultDNSServers is used when fqsocks does not pass an explicit list.
//
// These are public resolvers reachable from mainland China mobile networks,
// which is where this helper actually runs. The list intentionally avoids
// relying on the system resolver: an Android app process has no
// /etc/resolv.conf of its own -- the linker-visible one is a stub pointing at
// [::1]:53 -- so net.LookupIP() fails with "connection refused" and every
// outbound dial by xray would fail before it ever reached the network.
var defaultDNSServers = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"114.114.114.114:53",
	"8.8.8.8:53",
	"1.1.1.1:53",
}

const dnsLookupTimeout = 5 * time.Second

// vpnMode is set once run() decides which dialer to install; the DNS resolver
// needs it too, because a protected socket is the only way out in VPN mode.
var vpnMode bool

var (
	dnsOnce    sync.Once
	dnsServers []string
	dnsCache   sync.Map // host -> *dnsCacheEntry
)

type dnsCacheEntry struct {
	addrs  []string
	expire time.Time
}

const dnsCacheTTL = 5 * time.Minute

// configureDNS installs the upstream resolver list and, once, points Go's
// resolver at it. Calling it with an empty list keeps the defaults.
func configureDNS(servers []string) {
	dnsOnce.Do(func() {
		dnsServers = normalizeServers(servers)
		// A custom dialer that still uses the normal resolver would recurse;
		// instead we resolve through the servers above and hand the resulting
		// IP literals back to the dialer.
		net.DefaultResolver = &net.Resolver{
			PreferGo:     true,
			StrictErrors: false,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				var lastErr error
				for _, server := range dnsServers {
					host, port, err := net.SplitHostPort(server)
					if err != nil {
						lastErr = err
						continue
					}
					// Try a plain dial first. It was measured on the device
					// that the app process can still reach the public
					// resolvers this way even while the VPN is up -- Android
					// exempts the owning app's own traffic from the tunnel.
					// Only fall back to an fdsock2-protected socket, because
					// SocksVpnService does not reliably hand one back for
					// UDP and a failed lookup here stalls every outbound dial.
					//
					// Deliberately NOT bound to bindIP even in root mode: the
					// manager DNATs unbound port-53 traffic to its own resolver
					// (10.1.2.3:12345), which is the only resolver that can
					// reach upstreams past the firewall. Binding would skip
					// that redirect and send the query straight to a blocked
					// public server.
					dialer := &net.Dialer{Timeout: dnsLookupTimeout}
					conn, err2 := dialer.DialContext(ctx, "udp", server)
					if err2 == nil {
						return conn, nil
					}
					lastErr = err2
					if !vpnMode {
						continue
					}
					portNumber := portNum(port)
					conn, err2 = dialUDPConnected(ctx, host, portNumber)
					if err2 == nil {
						return conn, nil
					}
					lastErr = err2
				}
				if lastErr == nil {
					lastErr = fmt.Errorf("no dns server configured")
				}
				return nil, lastErr
			},
		}
	})
}

// portNum converts a decimal port string, falling back to 53 so a malformed
// resolver entry cannot disable every lookup.
func portNum(port string) int {
	value, err := strconv.Atoi(port)
	if err != nil || value <= 0 || value > 65535 {
		return 53
	}
	return value
}

func normalizeServers(servers []string) []string {
	normalized := make([]string, 0, len(servers))
	for _, server := range servers {
		if server == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		normalized = append(normalized, server)
	}
	if len(normalized) == 0 {
		return defaultDNSServers
	}
	return normalized
}

// lookupHost resolves host to a list of IP literals, preferring IPv4 because
// the Android device this runs on usually has no IPv6 route.
func lookupHost(host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	if cached, ok := dnsCache.Load(host); ok {
		entry := cached.(*dnsCacheEntry)
		if time.Now().Before(entry.expire) {
			return entry.addrs, nil
		}
		dnsCache.Delete(host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var v4, v6 []string
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			v4 = append(v4, ip.IP.String())
		} else {
			v6 = append(v6, ip.IP.String())
		}
	}
	addrs := append(v4, v6...)
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	dnsCache.Store(host, &dnsCacheEntry{addrs: addrs, expire: time.Now().Add(dnsCacheTTL)})
	return addrs, nil
}
