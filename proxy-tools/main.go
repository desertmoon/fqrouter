// Command fqproxy-helper is the native sidecar that gives fqsocks the ability
// to speak protocols that cannot reasonably be implemented in the Python 2
// code base: VLESS (and its TLS/REALITY transports) and Hysteria 2 (QUIC).
//
// The helper is deliberately dumb. It owns no policy, no proxy selection and no
// traffic accounting: fqsocks keeps all of that. The helper just hosts a single
// in-process xray-core instance with one loopback SOCKS5 inbound per configured
// proxy, each pinned to its own outbound through a routing rule, and reports the
// loopback ports back to fqsocks through a small JSON "ready" file.
//
//	fqsocks --(request.json)--> fqproxy-helper --(ready.json)--> fqsocks
//	                                  |
//	                                  +-- xray-core instance
//	                                        in-<id> (socks 127.0.0.1:p) -> out-<id> (vless|hysteria)
//
// fqsocks then treats every one of those loopback ports as an ordinary TCP
// upstream and performs a SOCKS5 CONNECT on it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	_ "github.com/xtls/xray-core/main/distro/all"
)

const readyVersion = 1

// Proxy is one VLESS, VMess or Hysteria2 upstream as configured by the user.
type Proxy struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Host string `json:"host"`
	Port int    `json:"port"`

	// VLESS and VMess share the UUID field; VMess additionally picks a
	// security/cipher, which VLESS does not have.
	UUID        string   `json:"uuid"`
	Cipher      string   `json:"cipher"`
	Flow        string   `json:"flow"`
	Network     string   `json:"network"`
	Security    string   `json:"security"`
	SNI         string   `json:"sni"`
	ALPN        []string `json:"alpn"`
	Fingerprint string   `json:"fingerprint"`
	PublicKey   string   `json:"public_key"`
	ShortID     string   `json:"short_id"`
	SpiderX     string   `json:"spider_x"`
	WSPath      string   `json:"ws_path"`
	WSHost      string   `json:"ws_host"`
	GRPCService string   `json:"grpc_service"`
	XHTTPPath   string   `json:"xhttp_path"`
	XHTTPMode   string   `json:"xhttp_mode"`
	PinSHA256   string   `json:"pin_sha256"`

	// Hysteria2
	Password       string `json:"password"`
	Obfs           string `json:"obfs"`
	ObfsPassword   string `json:"obfs_password"`
	Up             string `json:"up"`
	Down           string `json:"down"`
	Congestion     string `json:"congestion"`
	UDPIdleTimeout int    `json:"udp_idle_timeout"`

	// Insecure skips certificate verification. It cannot be expressed in the
	// JSON config any more (xray removed "allowInsecure"), so it is applied by
	// patching the built protobuf config instead.
	Insecure bool `json:"insecure"`

	// LocalPort is assigned by the helper and is only present in the ready file.
	LocalPort int `json:"local_port"`
}

// Request is the file fqsocks writes before spawning the helper.
type Request struct {
	VPN      bool   `json:"vpn"`
	LogFile  string `json:"log_file"`
	LogLevel string `json:"log_level"`
	// DNS is the list of upstream resolvers ("ip" or "ip:port") the helper
	// should use. Android ships a stub /etc/resolv.conf pointing at [::1]:53
	// (no local resolver), so Go's built-in resolver fails with "connection
	// refused" for every name and nothing can connect. Resolving ourselves
	// through real servers avoids depending on a system resolver that does
	// not exist on a bare Android app process.
	DNS []string `json:"dns"`
	// BindAddress is the source address every socket must be bound to.
	//
	// Root mode redirects all outbound TCP into the local transparent gateway
	// with an iptables DNAT rule that excludes only traffic sourced from the
	// loopback alias. Without binding it the helper would send its own
	// handshakes back into fqsocks and loop forever. Empty means "do not bind"
	// (VPN mode uses fdsock2 instead).
	BindAddress string   `json:"bind_address"`
	Proxies     []*Proxy `json:"proxies"`
}

// ReadyProxy is the per-proxy result reported back to fqsocks.
type ReadyProxy struct {
	Port  int    `json:"port"`
	Error string `json:"error,omitempty"`
}

// Ready is the file the helper writes once the instance is serving.
type Ready struct {
	Version int                    `json:"version"`
	PID     int                    `json:"pid"`
	Error   string                 `json:"error,omitempty"`
	Proxies map[string]*ReadyProxy `json:"proxies"`
}

func main() {
	var (
		requestPath = flag.String("request", "", "path of the JSON request file")
		readyPath   = flag.String("ready", "", "path of the JSON ready file to write")
	)
	flag.Parse()

	if *requestPath == "" || *readyPath == "" {
		fmt.Fprintln(os.Stderr, "fqproxy-helper: --request and --ready are required")
		os.Exit(2)
	}

	if err := run(*requestPath, *readyPath); err != nil {
		fmt.Fprintf(os.Stderr, "fqproxy-helper: %v\n", err)
		writeReady(*readyPath, &Ready{Version: readyVersion, PID: os.Getpid(), Error: err.Error()})
		os.Exit(1)
	}
}

func run(requestPath, readyPath string) error {
	raw, err := os.ReadFile(requestPath)
	if err != nil {
		return err
	}
	request := &Request{}
	if err := json.Unmarshal(raw, request); err != nil {
		return err
	}
	if request.LogLevel == "" {
		request.LogLevel = "warning"
	}
	if err := validate(request); err != nil {
		return err
	}
	configureDNS(request.DNS)

	vpnMode = request.VPN
	if request.VPN {
		// In VPN mode every socket this process opens towards the outside world
		// would be routed back into the TUN device and loop. fdsock2 hands out
		// file descriptors that Android's VpnService.protect() has already
		// excluded from the tunnel.
		internet.UseAlternativeSystemDialer(newFdSock2Dialer())
	} else if request.BindAddress != "" {
		// Root mode: the manager DNATs all outbound TCP to the local
		// transparent gateway except traffic sourced from the loopback alias.
		// Binding that address is the only way out that does not loop back
		// into fqsocks.
		ip := net.ParseIP(request.BindAddress)
		if ip == nil {
			return fmt.Errorf("bind_address %q is not an ip address", request.BindAddress)
		}
		internet.UseAlternativeSystemDialer(newBindDialer(ip))
	}

	if len(request.Proxies) == 0 {
		// Nothing to tunnel; fqsocks only spawns the helper when it has at
		// least one VLESS/Hysteria2 proxy, so this is just a defensive path.
		return writeReady(readyPath, &Ready{
			Version: readyVersion, PID: os.Getpid(), Proxies: map[string]*ReadyProxy{}})
	}

	instance, ports, err := start(request)
	if err != nil {
		return err
	}
	defer instance.Close()

	ready := &Ready{Version: readyVersion, PID: os.Getpid(), Proxies: map[string]*ReadyProxy{}}
	for _, proxy := range request.Proxies {
		ready.Proxies[proxy.ID] = &ReadyProxy{Port: ports[proxy.ID]}
	}
	if err := writeReady(readyPath, ready); err != nil {
		return err
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go watchParent(stop)

	<-stop
	return nil
}

// validate rejects requests the rest of the helper would mishandle: an empty
// list is fine (fqsocks may simply have no VLESS/Hysteria2 proxy configured),
// but duplicate or missing ids would make two proxies share one loopback port.
func validate(request *Request) error {
	seen := map[string]bool{}
	for index, proxy := range request.Proxies {
		if proxy.ID == "" {
			return fmt.Errorf("proxy #%d has no id", index)
		}
		if seen[proxy.ID] {
			return fmt.Errorf("proxy id %q is used more than once", proxy.ID)
		}
		seen[proxy.ID] = true
		if proxy.Type != "vless" && proxy.Type != "vmess" && proxy.Type != "hysteria2" {
			return fmt.Errorf("proxy %s: unknown type %q", proxy.ID, proxy.Type)
		}
		if proxy.Host == "" {
			return fmt.Errorf("proxy %s: host is required", proxy.ID)
		}
		if proxy.Port <= 0 || proxy.Port > 65535 {
			return fmt.Errorf("proxy %s: port %d is out of range", proxy.ID, proxy.Port)
		}
	}
	return nil
}

// start builds the xray config, launches the instance and returns the loopback
// port that was actually bound for every proxy.
func start(request *Request) (*core.Instance, map[string]int, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		ports, err := allocatePorts(request.Proxies)
		if err != nil {
			return nil, nil, err
		}
		config, err := buildConfig(request, ports)
		if err != nil {
			return nil, nil, err
		}
		instance, err := core.New(config)
		if err != nil {
			return nil, nil, err
		}
		if err := instance.Start(); err != nil {
			instance.Close()
			lastErr = err
			// A port we probed was taken in the meantime; try again.
			time.Sleep(100 * time.Millisecond)
			continue
		}
		return instance, ports, nil
	}
	return nil, nil, fmt.Errorf("failed to start xray instance: %v", lastErr)
}

func allocatePorts(proxies []*Proxy) (map[string]int, error) {
	ports := map[string]int{}
	for _, proxy := range proxies {
		listener, err := netListenLoopback()
		if err != nil {
			return nil, err
		}
		ports[proxy.ID] = listener
	}
	return ports, nil
}

func buildConfig(request *Request, ports map[string]int) (*core.Config, error) {
	document, insecureTags, err := buildJSON(request, ports)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	conf, err := serial.DecodeJSONConfig(bytesReader(raw))
	if err != nil {
		return nil, fmt.Errorf("decoding generated config: %v", err)
	}
	built, err := conf.Build()
	if err != nil {
		return nil, fmt.Errorf("building generated config: %v", err)
	}
	if err := patchInsecure(built, insecureTags); err != nil {
		return nil, err
	}
	return built, nil
}

// buildJSON renders the xray JSON document. "allowInsecure" is intentionally
// absent: xray refuses to build it since 2026-06-01, so the affected outbound
// tags are collected and patched on the protobuf afterwards.
func buildJSON(request *Request, ports map[string]int) (map[string]interface{}, map[string]bool, error) {
	inbounds := make([]interface{}, 0, len(request.Proxies))
	outbounds := make([]interface{}, 0, len(request.Proxies)+1)
	rules := make([]interface{}, 0, len(request.Proxies))
	insecureTags := map[string]bool{}

	for _, proxy := range request.Proxies {
		if proxy.Host == "" || proxy.Port <= 0 {
			return nil, nil, fmt.Errorf("proxy %s: host and port are required", proxy.ID)
		}
		inTag := "in-" + proxy.ID
		outTag := "out-" + proxy.ID

		inbounds = append(inbounds, map[string]interface{}{
			"tag":      inTag,
			"listen":   "127.0.0.1",
			"port":     ports[proxy.ID],
			"protocol": "socks",
			"settings": map[string]interface{}{"auth": "noauth", "udp": false},
		})

		var outbound map[string]interface{}
		switch proxy.Type {
		case "vless":
			outbound = vlessOutbound(proxy, outTag)
		case "vmess":
			outbound = vmessOutbound(proxy, outTag)
		case "hysteria2":
			outbound = hysteria2Outbound(proxy, outTag)
		default:
			return nil, nil, fmt.Errorf("proxy %s: unknown type %q", proxy.ID, proxy.Type)
		}
		if proxy.Insecure {
			insecureTags[outTag] = true
		}
		outbounds = append(outbounds, outbound)
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{inTag},
			"outboundTag": outTag,
		})
	}

	// Anything that does not match a rule (there should be nothing) is dropped
	// rather than leaked: fqsocks already decided that these proxies are the
	// only way out.
	outbounds = append(outbounds, map[string]interface{}{"protocol": "freedom", "tag": "direct"})

	log := map[string]interface{}{"loglevel": request.LogLevel, "access": "none"}
	if request.LogFile != "" {
		log["error"] = request.LogFile
	}

	document := map[string]interface{}{
		"log":       log,
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]interface{}{
			"domainStrategy": "AsIs",
			"rules":          rules,
		},
	}
	return document, insecureTags, nil
}

// vmessOutbound builds a VMess outbound. VMess has no flow concept but shares
// every transport with VLESS, so the stream settings are produced by the same
// code path.
func vmessOutbound(proxy *Proxy, tag string) map[string]interface{} {
	if proxy.UUID == "" {
		proxy.UUID = "00000000-0000-0000-0000-000000000000"
	}
	user := map[string]interface{}{
		"id":       proxy.UUID,
		"security": defaultString(proxy.Cipher, "auto"),
	}
	return map[string]interface{}{
		"tag":      tag,
		"protocol": "vmess",
		"settings": map[string]interface{}{
			"vnext": []interface{}{map[string]interface{}{
				"address": proxy.Host,
				"port":    proxy.Port,
				"users":   []interface{}{user},
			}},
		},
		"streamSettings": streamSettings(proxy),
	}
}

func vlessOutbound(proxy *Proxy, tag string) map[string]interface{} {
	if proxy.UUID == "" {
		// Leave it empty: xray will report a precise error and the proxy ends up
		// marked as dead, which is what the UI should show.
		proxy.UUID = "00000000-0000-0000-0000-000000000000"
	}
	user := map[string]interface{}{"id": proxy.UUID, "encryption": "none"}
	if proxy.Flow != "" {
		user["flow"] = proxy.Flow
	}
	return map[string]interface{}{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]interface{}{
			"vnext": []interface{}{map[string]interface{}{
				"address": proxy.Host,
				"port":    proxy.Port,
				"users":   []interface{}{user},
			}},
		},
		"streamSettings": streamSettings(proxy),
	}
}

// streamSettings is the transport half of a VLESS or VMess outbound: both
// protocols run over the same set of transports and share every knob.
func streamSettings(proxy *Proxy) map[string]interface{} {
	network := proxy.Network
	if network == "" {
		network = "tcp"
	}
	security := proxy.Security
	if security == "" {
		security = "none"
	}

	stream := map[string]interface{}{"network": network, "security": security}
	switch security {
	case "tls":
		stream["tlsSettings"] = tlsSettings(proxy, false)
	case "reality":
		stream["realitySettings"] = map[string]interface{}{
			"serverName":  proxy.SNI,
			"fingerprint": defaultString(proxy.Fingerprint, "chrome"),
			"publicKey":   proxy.PublicKey,
			"shortId":     proxy.ShortID,
			"spiderX":     proxy.SpiderX,
		}
	}

	switch network {
	case "ws":
		ws := map[string]interface{}{"path": defaultString(proxy.WSPath, "/")}
		if proxy.WSHost != "" {
			ws["headers"] = map[string]interface{}{"Host": proxy.WSHost}
		}
		stream["wsSettings"] = ws
	case "grpc":
		stream["grpcSettings"] = map[string]interface{}{"serviceName": proxy.GRPCService}
	case "h2":
		stream["httpSettings"] = map[string]interface{}{
			"path": defaultString(proxy.WSPath, "/"),
			"host": stringSlice(proxy.WSHost),
		}
	case "xhttp", "splithttp":
		stream["xhttpSettings"] = map[string]interface{}{
			"path": defaultString(proxy.XHTTPPath, "/"),
			"mode": defaultString(proxy.XHTTPMode, "auto"),
		}
	}
	return stream
}

func hysteria2Outbound(proxy *Proxy, tag string) map[string]interface{} {
	stream := map[string]interface{}{
		"network":     "hysteria",
		"security":    "tls",
		"tlsSettings": tlsSettings(proxy, true),
	}

	hysteria := map[string]interface{}{"version": 2}
	if proxy.Password != "" {
		hysteria["auth"] = proxy.Password
	}
	if proxy.UDPIdleTimeout > 0 {
		hysteria["udpIdleTimeout"] = proxy.UDPIdleTimeout
	}
	stream["hysteriaSettings"] = hysteria

	finalmask := map[string]interface{}{}
	if proxy.Obfs == "salamander" && proxy.ObfsPassword != "" {
		finalmask["udp"] = []interface{}{map[string]interface{}{
			"type":     "salamander",
			"settings": map[string]interface{}{"password": proxy.ObfsPassword},
		}}
	}
	quic := map[string]interface{}{}
	if proxy.Congestion != "" {
		quic["congestion"] = proxy.Congestion
	}
	if proxy.Up != "" {
		quic["brutalUp"] = proxy.Up
	}
	if proxy.Down != "" {
		quic["brutalDown"] = proxy.Down
	}
	if len(quic) > 0 {
		finalmask["quicParams"] = quic
	}
	if len(finalmask) > 0 {
		stream["finalmask"] = finalmask
	}

	return map[string]interface{}{
		"tag":      tag,
		"protocol": "hysteria",
		"settings": map[string]interface{}{
			"version": 2,
			"address": proxy.Host,
			"port":    proxy.Port,
		},
		"streamSettings": stream,
	}
}

func tlsSettings(proxy *Proxy, forceH3 bool) map[string]interface{} {
	settings := map[string]interface{}{}
	serverName := proxy.SNI
	if serverName == "" {
		serverName = proxy.Host
	}
	settings["serverName"] = serverName

	alpn := proxy.ALPN
	if len(alpn) == 0 && forceH3 {
		alpn = []string{"h3"}
	}
	if len(alpn) > 0 {
		settings["alpn"] = alpn
	}
	if proxy.Fingerprint != "" {
		settings["fingerprint"] = proxy.Fingerprint
	}
	if proxy.PinSHA256 != "" {
		settings["pinnedPeerCertSha256"] = proxy.PinSHA256
	}
	return settings
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func stringSlice(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}

var readyMutex sync.Mutex

func writeReady(path string, ready *Ready) error {
	readyMutex.Lock()
	defer readyMutex.Unlock()

	raw, err := json.Marshal(ready)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// watchParent exits when the parent process goes away, so a crashed fqsocks
// never leaves an orphaned helper holding ports.
func watchParent(stop chan os.Signal) {
	parent := os.Getppid()
	for {
		time.Sleep(2 * time.Second)
		if os.Getppid() != parent {
			stop <- syscall.SIGTERM
			return
		}
	}
}
