package main

// End-to-end test: start an in-process xray server that speaks VLESS and
// Hysteria2, run the helper against it, and proxy a real HTTP request through
// the loopback SOCKS5 ports the helper reports.

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	_ "github.com/xtls/xray-core/main/distro/all"
)

const (
	vlessUUID  = "7917213a-c22a-4a00-9233-e31b671b4301"
	hy2Auth    = "testpass"
	testDomain = "example.com"
)

// startXrayServer launches one xray instance serving both a VLESS inbound and a
// Hysteria2 inbound, each forwarding to the real internet through freedom.
func startXrayServer(t *testing.T) (vlessPort, hy2Port int) {
	t.Helper()

	certPath, err := filepath.Abs(filepath.Join("testdata", "cert.pem"))
	if err != nil {
		t.Fatalf("abs cert: %v", err)
	}
	keyPath, err := filepath.Abs(filepath.Join("testdata", "key.pem"))
	if err != nil {
		t.Fatalf("abs key: %v", err)
	}

	vlessPort = freePort(t)
	hy2Port = freePort(t)

	document := map[string]interface{}{
		"log": map[string]interface{}{"loglevel": "warning"},
		"inbounds": []interface{}{
			map[string]interface{}{
				"listen": "127.0.0.1", "port": vlessPort, "protocol": "vless",
				"settings": map[string]interface{}{
					"decryption": "none",
					"clients":    []interface{}{map[string]interface{}{"id": vlessUUID}},
				},
				"streamSettings": map[string]interface{}{
					"network": "tcp", "security": "none",
				},
			},
			map[string]interface{}{
				"listen": "127.0.0.1", "port": hy2Port, "protocol": "hysteria",
				"settings": map[string]interface{}{
					"version": 2,
					"clients": []interface{}{map[string]interface{}{"auth": hy2Auth}},
				},
				"streamSettings": map[string]interface{}{
					"network": "hysteria", "security": "tls",
					"tlsSettings": map[string]interface{}{
						"alpn": []interface{}{"h3"},
						"certificates": []interface{}{map[string]interface{}{
							"certificateFile": certPath, "keyFile": keyPath,
						}},
					},
					"hysteriaSettings": map[string]interface{}{"version": 2},
				},
			},
		},
		"outbounds": []interface{}{map[string]interface{}{"protocol": "freedom"}},
	}

	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal server config: %v", err)
	}
	conf, err := serial.DecodeJSONConfig(bytesReader(raw))
	if err != nil {
		t.Fatalf("decode server config: %v", err)
	}
	built, err := conf.Build()
	if err != nil {
		t.Fatalf("build server config: %v", err)
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatalf("new server instance: %v", err)
	}
	if err := instance.Start(); err != nil {
		t.Fatalf("start server instance: %v", err)
	}
	t.Cleanup(func() { instance.Close() })

	return vlessPort, hy2Port
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// startHelper runs run() in a goroutine and returns the ready document.
func startHelper(t *testing.T, request *Request) *Ready {
	t.Helper()

	directory := t.TempDir()
	requestPath := filepath.Join(directory, "request.json")
	readyPath := filepath.Join(directory, "ready.json")

	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	if err := os.WriteFile(requestPath, raw, 0o600); err != nil {
		t.Fatalf("write request: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- run(requestPath, readyPath) }()
	t.Cleanup(func() {
		// run() blocks until it receives a signal; nothing sends one here, so
		// just make sure the test does not hang on a leaked goroutine.
		select {
		case <-done:
		default:
		}
	})

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		select {
		case err := <-done:
			t.Fatalf("helper exited early: %v", err)
		default:
		}
		data, err := os.ReadFile(readyPath)
		if err != nil {
			continue
		}
		ready := &Ready{}
		if err := json.Unmarshal(data, ready); err != nil {
			continue
		}
		return ready
	}
	t.Fatalf("helper never became ready")
	return nil
}

// socks5Get performs a SOCKS5 CONNECT to host:port through the loopback port
// and issues a minimal HTTP/1.1 GET.
func socks5Get(t *testing.T, socksPort int, host string, port int) string {
	t.Helper()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 10*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("socks greeting: %v", err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		t.Fatalf("socks greeting reply: %v", err)
	}
	if greeting[0] != 0x05 || greeting[1] != 0x00 {
		t.Fatalf("unexpected greeting reply: %v", greeting)
	}

	request := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		t.Fatalf("test only supports IPv4 destinations, got %q", host)
	}
	request = append(request, 0x01)
	request = append(request, ip.To4()...)
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("socks connect: %v", err)
	}

	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("socks connect reply: %v", err)
	}
	if reply[1] != 0x00 {
		t.Fatalf("socks connect failed with %d", reply[1])
	}

	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", testDomain)
	response, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	return response
}

func TestHelperProxiesVlessAndHysteria2(t *testing.T) {
	if testing.Short() {
		t.Skip("needs network access and a local xray server")
	}
	if os.Getenv("FQPROXY_HELPER_SKIP_E2E") != "" {
		t.Skip("FQPROXY_HELPER_SKIP_E2E is set")
	}

	vlessPort, hy2Port := startXrayServer(t)

	destination := net.ParseIP(resolveExample(t)).To4()
	if destination == nil {
		t.Fatal("could not resolve the test destination")
	}

	ready := startHelper(t, &Request{
		LogLevel: "warning",
		Proxies: []*Proxy{
			{
				ID: "v1", Type: "vless", Host: "127.0.0.1", Port: vlessPort,
				UUID: vlessUUID, Network: "tcp", Security: "none",
			},
			{
				ID: "h1", Type: "hysteria2", Host: "127.0.0.1", Port: hy2Port,
				Password: hy2Auth, SNI: testDomain, Insecure: true,
			},
		},
	})

	if ready.Error != "" {
		t.Fatalf("helper reported an error: %s", ready.Error)
	}
	for _, id := range []string{"v1", "h1"} {
		result, ok := ready.Proxies[id]
		if !ok || result.Port == 0 {
			t.Fatalf("proxy %s was not started: %+v", id, ready.Proxies)
		}
		if result.Error != "" {
			t.Fatalf("proxy %s failed: %s", id, result.Error)
		}
	}

	for _, id := range []string{"v1", "h1"} {
		status := socks5Get(t, ready.Proxies[id].Port, destination.String(), 80)
		t.Logf("%s -> %s", id, status)
		if want := "HTTP/1.1 200"; len(status) < len(want) || status[:len(want)] != want {
			t.Fatalf("proxy %s: unexpected status line %q", id, status)
		}
	}
}

// resolveExample resolves the test destination without depending on the system
// resolver's IPv6 preference.
func resolveExample(t *testing.T) string {
	t.Helper()

	addresses, err := net.LookupIP(testDomain)
	if err != nil {
		t.Skipf("no network access: %v", err)
	}
	for _, address := range addresses {
		if v4 := address.To4(); v4 != nil {
			return v4.String()
		}
	}
	t.Skip("no IPv4 address for the test destination")
	return ""
}
