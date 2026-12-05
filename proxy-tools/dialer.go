package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// fdSock2Name is the Linux abstract namespace socket that
// fqrouter/android/src/fq/router2/SocksVpnService.java listens on. It is a
// variable only so tests can point it at a filesystem socket.
var fdSock2Name = "\x00fdsock2"

// fdSock2Dialer obtains its sockets from Android's VpnService through the
// fdsock2 protocol instead of creating them directly.
//
// This matters because the VPN routes every IPv4 destination into the TUN
// device. A socket created with a plain socket(2) call would therefore send the
// QUIC/TLS handshake back into fqsocks, which would try to proxy it again. The
// file descriptors handed out by fdsock2 have been passed through
// VpnService.protect(), which pins them to the underlying network.
type fdSock2Dialer struct{}

func newFdSock2Dialer() *fdSock2Dialer {
	return &fdSock2Dialer{}
}

func (d *fdSock2Dialer) DestIpAddress() net.IP {
	return nil
}

func (d *fdSock2Dialer) Dial(ctx context.Context, source xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	host := dest.Address.String()
	port := int(dest.Port)

	if dest.Network == xnet.Network_UDP {
		return d.dialUDP(ctx, host, port)
	}
	return d.dialTCP(ctx, host, port)
}

// dialAddress turns a host into something fdsock2 can hand to Java's
// InetSocketAddress. Java would have to resolve a hostname itself, but its
// resolver runs inside the app process, where lookups either go through the TUN
// (and fail: no working system resolver on Android) or do not exist at all for
// IPv6-only node domains. Resolving here, with the configured upstreams, keeps
// the Java side on plain IP literals.
func dialAddress(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	addrs, err := lookupHost(host)
	if err != nil {
		return "", errors.New("failed to resolve " + host).Base(err)
	}
	return addrs[0], nil
}

func (d *fdSock2Dialer) dialTCP(ctx context.Context, host string, port int) (net.Conn, error) {
	timeout := 16 * time.Second
	ip, err := dialAddress(host)
	if err != nil {
		return nil, errors.New("fdsock2: failed to open tcp socket to " + host).Base(err)
	}
	request := fmt.Sprintf("OPEN TCP,%s,%d,%d\n", ip, port, timeout/time.Millisecond)

	fd, err := fdSock2Request(request, timeout)
	if err != nil {
		return nil, errors.New("fdsock2: failed to open tcp socket to " + host).Base(err)
	}

	file := os.NewFile(uintptr(fd), "fdsock2-tcp")
	conn, err := net.FileConn(file)
	file.Close() // FileConn dups the descriptor, so drop ours either way.
	if err != nil {
		return nil, errors.New("fdsock2: failed to wrap tcp socket").Base(err)
	}
	return conn, nil
}

func (d *fdSock2Dialer) dialUDP(ctx context.Context, host string, port int) (net.Conn, error) {
	timeout := 16 * time.Second

	// fdsock2 only hands out an unconnected datagram socket, so the destination
	// has to travel alongside it and be applied on every write.
	fd, err := fdSock2Request("OPEN UDP\n", timeout)
	if err != nil {
		return nil, errors.New("fdsock2: failed to open udp socket").Base(err)
	}

	file := os.NewFile(uintptr(fd), "fdsock2-udp")
	packetConn, err := net.FilePacketConn(file)
	file.Close()
	if err != nil {
		return nil, errors.New("fdsock2: failed to wrap udp socket").Base(err)
	}

	ip, err := dialAddress(host)
	if err != nil {
		packetConn.Close()
		return nil, errors.New("fdsock2: bad udp destination").Base(err)
	}
	destAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		packetConn.Close()
		return nil, errors.New("fdsock2: bad udp destination").Base(err)
	}

	return &internet.PacketConnWrapper{PacketConn: packetConn, Dest: destAddr}, nil
}

// dialUDPConnected asks fdsock2 for a protected datagram socket and connects it
// to host:port. The DNS resolver needs a net.Conn (not a PacketConn), and in VPN
// mode a plain dial would send the query into the TUN and never come back.
func dialUDPConnected(ctx context.Context, host string, port int) (net.Conn, error) {
	timeout := dnsLookupTimeout
	fd, err := fdSock2Request("OPEN UDP\n", timeout+5*time.Second)
	if err != nil {
		return nil, errors.New("fdsock2: failed to open udp socket").Base(err)
	}
	ip, err := dialAddress(host)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	parseIP := net.ParseIP(ip)
	var sockaddr unix.Sockaddr
	if v4 := parseIP.To4(); v4 != nil {
		sockaddr = &unix.SockaddrInet4{Port: port}
		copy(sockaddr.(*unix.SockaddrInet4).Addr[:], v4)
	} else {
		sockaddr = &unix.SockaddrInet6{Port: port}
		copy(sockaddr.(*unix.SockaddrInet6).Addr[:], parseIP.To16())
	}
	if err := unix.Connect(fd, sockaddr); err != nil {
		unix.Close(fd)
		return nil, errors.New("fdsock2: failed to connect udp socket").Base(err)
	}
	file := os.NewFile(uintptr(fd), "fdsock2-udp-dns")
	conn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		return nil, errors.New("fdsock2: failed to wrap udp socket").Base(err)
	}
	return conn, nil
}

// fdSock2Request sends one fdsock2 request and returns the protected descriptor
// that SocksVpnService passes back over SCM_RIGHTS.
func fdSock2Request(request string, timeout time.Duration) (int, error) {
	socketFD, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(socketFD)

	timeval := unix.NsecToTimeval(timeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(socketFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeval); err != nil {
		return -1, err
	}

	if err := unix.Connect(socketFD, &unix.SockaddrUnix{Name: fdSock2Name}); err != nil {
		return -1, err
	}
	if _, err := unix.Write(socketFD, []byte(request)); err != nil {
		return -1, err
	}

	data := make([]byte, 16)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := unix.Recvmsg(socketFD, data, oob, 0)
	if err != nil {
		return -1, err
	}

	if oobn == 0 {
		// SocksVpnService answers '!' when it could not connect or protect.
		if n > 0 && strings.HasPrefix(string(data[:n]), "!") {
			return -1, fmt.Errorf("fdsock2 refused %q", strings.TrimSpace(request))
		}
		return -1, fmt.Errorf("fdsock2 returned no descriptor for %q", strings.TrimSpace(request))
	}

	messages, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, err
	}
	for _, message := range messages {
		fds, err := unix.ParseUnixRights(&message)
		if err != nil || len(fds) == 0 {
			continue
		}
		return fds[0], nil
	}
	return -1, fmt.Errorf("fdsock2 returned no usable descriptor for %q", strings.TrimSpace(request))
}

// bindDialer makes every socket this process opens originate from a fixed
// source address.
//
// Root mode has no VpnService to protect descriptors with. Instead the manager
// installs an iptables OUTPUT rule that redirects every outbound TCP connection
// to the local transparent gateway -- except those whose source address is
// already the loopback alias 10.1.2.3. A socket that binds that address is
// therefore the only way for the helper to reach a node without being caught by
// its own redirect rule, which would loop the connection back into fqsocks.
type bindDialer struct {
	ip net.IP
}

func newBindDialer(ip net.IP) *bindDialer {
	return &bindDialer{ip: ip}
}

func (d *bindDialer) DestIpAddress() net.IP {
	return nil
}

func (d *bindDialer) Dial(ctx context.Context, source xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	local := d.ip
	if source != nil && source.IP() != nil && !source.IP().IsUnspecified() {
		local = source.IP()
	}
	host := dest.Address.String()
	port := int(dest.Port)

	if dest.Network == xnet.Network_UDP {
		return d.dialUDP(ctx, local, host, port)
	}

	ip, err := dialAddress(host)
	if err != nil {
		return nil, errors.New("bind: failed to resolve " + host).Base(err)
	}
	dialer := &net.Dialer{
		Timeout:   16 * time.Second,
		LocalAddr: &net.TCPAddr{IP: local},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, errors.New("bind: failed to open tcp socket to " + host).Base(err)
	}
	return conn, nil
}

func (d *bindDialer) dialUDP(ctx context.Context, local net.IP, host string, port int) (net.Conn, error) {
	ip, err := dialAddress(host)
	if err != nil {
		return nil, errors.New("bind: bad udp destination").Base(err)
	}
	destAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, errors.New("bind: bad udp destination").Base(err)
	}
	var lc net.ListenConfig
	packetConn, err := lc.ListenPacket(ctx, "udp", net.JoinHostPort(local.String(), "0"))
	if err != nil {
		return nil, errors.New("bind: failed to open udp socket").Base(err)
	}
	return &internet.PacketConnWrapper{PacketConn: packetConn, Dest: destAddr}, nil
}
