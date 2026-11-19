package main

// Test for the fdsock2 client. macOS has no Linux abstract-namespace sockets,
// so the test points fdSock2Name at a filesystem unix socket and serves the
// same protocol SocksVpnService.java implements.

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fdSock2Server is a minimal stand-in for SocksVpnService.listenFdServerSocket.
type fdSock2Server struct {
	listener net.Listener
	mu       sync.Mutex
	requests []string
	// failTCP makes every OPEN TCP request answer '!' like a refused connect.
	failTCP bool
}

func startFdSock2Server(t *testing.T, failTCP bool) *fdSock2Server {
	t.Helper()

	dir, err := os.MkdirTemp("", "fdsock2")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	path := filepath.Join(dir, "fdsock2.sock")

	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	previous := fdSock2Name
	fdSock2Name = path
	t.Cleanup(func() {
		fdSock2Name = previous
		listener.Close()
		os.RemoveAll(dir)
	})

	server := &fdSock2Server{listener: listener, failTCP: failTCP}
	go server.serve()
	return server
}

func (s *fdSock2Server) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *fdSock2Server) handle(conn net.Conn) {
	defer conn.Close()

	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}

	request, err := bufio.NewReader(unixConn).ReadString('\n')
	if err != nil {
		return
	}
	request = strings.TrimSpace(request)

	s.mu.Lock()
	s.requests = append(s.requests, request)
	s.mu.Unlock()

	parts := strings.Split(request, ",")
	switch parts[0] {
	case "OPEN TCP":
		s.handleTCP(unixConn, parts)
	case "OPEN UDP":
		s.handleUDP(unixConn)
	case "PING":
		unixConn.Write([]byte("PONG"))
	}
}

func (s *fdSock2Server) handleTCP(conn *net.UnixConn, parts []string) {
	if s.failTCP {
		conn.Write([]byte("!"))
		return
	}
	if len(parts) < 3 {
		conn.Write([]byte("!"))
		return
	}

	port, err := strconv.Atoi(parts[2])
	if err != nil {
		conn.Write([]byte("!"))
		return
	}

	sock, err := net.DialTimeout("tcp", net.JoinHostPort(parts[1], strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		conn.Write([]byte("!"))
		return
	}

	tcpConn, ok := sock.(*net.TCPConn)
	if !ok {
		sock.Close()
		conn.Write([]byte("!"))
		return
	}
	defer tcpConn.Close()

	file, err := tcpConn.File()
	if err != nil {
		conn.Write([]byte("!"))
		return
	}
	defer file.Close()

	rights := unix.UnixRights(int(file.Fd()))
	if _, _, err := conn.WriteMsgUnix([]byte("*"), rights, nil); err != nil {
		return
	}
}

func (s *fdSock2Server) handleUDP(conn *net.UnixConn) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		conn.Write([]byte("!"))
		return
	}

	udpConn, ok := packetConn.(*net.UDPConn)
	if !ok {
		packetConn.Close()
		conn.Write([]byte("!"))
		return
	}
	defer udpConn.Close()

	file, err := udpConn.File()
	if err != nil {
		conn.Write([]byte("!"))
		return
	}
	defer file.Close()

	rights := unix.UnixRights(int(file.Fd()))
	conn.WriteMsgUnix([]byte("*"), rights, nil)
}

func (s *fdSock2Server) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// echoServer accepts connections and echoes a fixed greeting.
func echoServer(t *testing.T) (string, int) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()

	address := listener.Addr().(*net.TCPAddr)
	return address.IP.String(), address.Port
}

func TestFdSock2RequestRejectsRefusedConnection(t *testing.T) {
	server := startFdSock2Server(t, true)

	_, err := fdSock2Request("OPEN TCP,127.0.0.1,9,1000\n", 2*time.Second)
	if err == nil {
		t.Fatal("expected an error when fdsock2 answers '!'")
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Fatalf("unexpected error: %v", err)
	}

	requests := server.recorded()
	if len(requests) != 1 || !strings.HasPrefix(requests[0], "OPEN TCP,127.0.0.1,9") {
		t.Fatalf("unexpected requests: %v", requests)
	}
}

func TestFdSock2DialerDialsTCPThroughTheServer(t *testing.T) {
	startFdSock2Server(t, false)
	host, port := echoServer(t)

	dialer := newFdSock2Dialer()
	conn, err := dialer.dialTCP(context.Background(), host, port)
	if err != nil {
		t.Fatalf("dialTCP: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello fdsock2")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: %q != %q", got, payload)
	}
}

func TestFdSock2DialerDialsUDPThroughTheServer(t *testing.T) {
	startFdSock2Server(t, false)

	// The mock hands out an unconnected socket bound to a random port; the
	// dialer must wrap it so writes are aimed at the requested destination.
	conn, err := newFdSock2Dialer().dialUDP(context.Background(), "127.0.0.1", 9)
	if err != nil {
		t.Fatalf("dialUDP: %v", err)
	}
	defer conn.Close()

	wrapper, ok := conn.(interface{ RemoteAddr() net.Addr })
	if !ok {
		t.Fatalf("dialUDP returned %T, which has no RemoteAddr", conn)
	}
	if wrapper.RemoteAddr().String() != "127.0.0.1:9" {
		t.Fatalf("unexpected destination: %v", wrapper.RemoteAddr())
	}
}

func TestFdSock2RequestSurvivesConcurrentCalls(t *testing.T) {
	startFdSock2Server(t, false)
	host, port := echoServer(t)

	const workers = 8
	var waitGroup sync.WaitGroup
	errors := make(chan error, workers)
	waitGroup.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer waitGroup.Done()
			conn, err := newFdSock2Dialer().dialTCP(context.Background(), host, port)
			if err != nil {
				errors <- err
				return
			}
			conn.Close()
		}()
	}
	waitGroup.Wait()
	close(errors)
	for err := range errors {
		t.Fatalf("concurrent dial failed: %v", err)
	}
}
