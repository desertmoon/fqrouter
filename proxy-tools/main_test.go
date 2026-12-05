package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateAcceptsAWellFormedRequest(t *testing.T) {
	request := &Request{Proxies: []*Proxy{
		{ID: "v1", Type: "vless", Host: "example.com", Port: 443},
		{ID: "h1", Type: "hysteria2", Host: "example.com", Port: 8443},
	}}
	if err := validate(request); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestValidateAcceptsAnEmptyProxyList(t *testing.T) {
	if err := validate(&Request{}); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestValidateRejectsBadRequests(t *testing.T) {
	cases := map[string]*Request{
		"missing id": {
			Proxies: []*Proxy{{Type: "vless", Host: "example.com", Port: 443}},
		},
		"duplicate id": {
			Proxies: []*Proxy{
				{ID: "same", Type: "vless", Host: "example.com", Port: 443},
				{ID: "same", Type: "hysteria2", Host: "example.com", Port: 443},
			},
		},
		"unknown type": {
			Proxies: []*Proxy{{ID: "x", Type: "shadowsocks", Host: "example.com", Port: 443}},
		},
		"missing host": {
			Proxies: []*Proxy{{ID: "x", Type: "vless", Port: 443}},
		},
		"port out of range": {
			Proxies: []*Proxy{{ID: "x", Type: "vless", Host: "example.com", Port: 70000}},
		},
		"zero port": {
			Proxies: []*Proxy{{ID: "x", Type: "vless", Host: "example.com"}},
		},
	}
	for name, request := range cases {
		if err := validate(request); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
}

func TestBuildJSONWiresEveryProxyToItsOwnInbound(t *testing.T) {
	request := &Request{
		LogLevel: "warning",
		Proxies: []*Proxy{
			{ID: "v1", Type: "vless", Host: "v.example.com", Port: 443, UUID: "uuid-1",
				Security: "reality", SNI: "www.microsoft.com", PublicKey: "pub", ShortID: "ab"},
			{ID: "h1", Type: "hysteria2", Host: "h.example.com", Port: 8443,
				Password: "secret", Obfs: "salamander", ObfsPassword: "obfs"},
		},
	}
	ports := map[string]int{"v1": 50001, "h1": 50002}

	document, insecureTags, err := buildJSON(request, ports)
	if err != nil {
		t.Fatalf("buildJSON: %v", err)
	}
	if len(insecureTags) != 0 {
		t.Fatalf("unexpected insecure tags: %v", insecureTags)
	}

	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed := map[string]interface{}{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	inbounds := parsed["inbounds"].([]interface{})
	if len(inbounds) != 2 {
		t.Fatalf("expected 2 inbounds, got %d", len(inbounds))
	}
	first := inbounds[0].(map[string]interface{})
	if first["tag"] != "in-v1" || first["port"].(float64) != 50001 {
		t.Fatalf("unexpected first inbound: %v", first)
	}
	if first["listen"] != "127.0.0.1" {
		t.Fatalf("inbound must stay on loopback: %v", first["listen"])
	}

	rules := parsed["routing"].(map[string]interface{})["rules"].([]interface{})
	if len(rules) != 2 {
		t.Fatalf("expected 2 routing rules, got %d", len(rules))
	}
	for index, expected := range []struct{ in, out string }{
		{"in-v1", "out-v1"}, {"in-h1", "out-h1"},
	} {
		rule := rules[index].(map[string]interface{})
		if rule["inboundTag"].([]interface{})[0] != expected.in {
			t.Fatalf("rule %d: unexpected inbound tag: %v", index, rule["inboundTag"])
		}
		if rule["outboundTag"] != expected.out {
			t.Fatalf("rule %d: unexpected outbound tag: %v", index, rule["outboundTag"])
		}
	}

	outbounds := parsed["outbounds"].([]interface{})
	// one per proxy plus the trailing freedom fallback
	if len(outbounds) != 3 {
		t.Fatalf("expected 3 outbounds, got %d", len(outbounds))
	}
	if outbounds[2].(map[string]interface{})["protocol"] != "freedom" {
		t.Fatalf("missing freedom fallback: %v", outbounds[2])
	}
}

func TestBuildJSONOmitsAllowInsecure(t *testing.T) {
	// xray removed "allowInsecure" from its JSON schema; if it ever leaks back
	// into the document the instance refuses to start.
	request := &Request{Proxies: []*Proxy{
		{ID: "h1", Type: "hysteria2", Host: "h.example.com", Port: 443, Insecure: true},
	}}
	document, insecureTags, err := buildJSON(request, map[string]int{"h1": 50003})
	if err != nil {
		t.Fatalf("buildJSON: %v", err)
	}
	if !insecureTags["out-h1"] {
		t.Fatalf("out-h1 should be marked insecure: %v", insecureTags)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, outbound := range parsed["outbounds"].([]interface{}) {
		stream, ok := outbound.(map[string]interface{})["streamSettings"].(map[string]interface{})
		if !ok {
			continue
		}
		tlsSettings, ok := stream["tlsSettings"].(map[string]interface{})
		if !ok {
			continue
		}
		if _, found := tlsSettings["allowInsecure"]; found {
			t.Fatalf("allowInsecure must not appear in the generated config: %v", tlsSettings)
		}
	}
}

func TestWriteReadyIsAtomicAndReadable(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "ready.json")

	ready := &Ready{
		Version: readyVersion,
		PID:     os.Getpid(),
		Proxies: map[string]*ReadyProxy{"v1": {Port: 12345}},
	}
	if err := writeReady(path, ready); err != nil {
		t.Fatalf("writeReady: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	parsed := &Ready{}
	if err := json.Unmarshal(raw, parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed.Version != readyVersion || parsed.Proxies["v1"].Port != 12345 {
		t.Fatalf("unexpected ready file: %s", raw)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file was left behind")
	}
}

func TestBuildJSONWiresVMessWithItsOwnTransport(t *testing.T) {
	request := &Request{
		LogLevel: "warning",
		Proxies: []*Proxy{
			{ID: "m1", Type: "vmess", Host: "m.example.com", Port: 443,
				UUID: "7917213a-c22a-4a00-9233-e31b671b4301", Cipher: "aes-128-gcm",
				Network: "ws", Security: "tls", SNI: "m.example.com", WSPath: "/ray"},
			{ID: "m2", Type: "vmess", Host: "n.example.com", Port: 80,
				UUID: "7917213a-c22a-4a00-9233-e31b671b4301"},
		},
	}
	ports := map[string]int{"m1": 50011, "m2": 50012}

	document, _, err := buildJSON(request, ports)
	if err != nil {
		t.Fatalf("buildJSON: %v", err)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed := map[string]interface{}{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	outbounds := parsed["outbounds"].([]interface{})
	first := outbounds[0].(map[string]interface{})
	if first["protocol"] != "vmess" {
		t.Fatalf("expected a vmess outbound, got %v", first["protocol"])
	}
	settings := first["settings"].(map[string]interface{})
	vnext := settings["vnext"].([]interface{})[0].(map[string]interface{})
	if vnext["address"] != "m.example.com" || vnext["port"].(float64) != 443 {
		t.Fatalf("unexpected vnext: %v", vnext)
	}
	user := vnext["users"].([]interface{})[0].(map[string]interface{})
	if user["id"] != "7917213a-c22a-4a00-9233-e31b671b4301" {
		t.Fatalf("unexpected user id: %v", user["id"])
	}
	if user["security"] != "aes-128-gcm" {
		t.Fatalf("unexpected cipher: %v", user["security"])
	}
	stream := first["streamSettings"].(map[string]interface{})
	if stream["network"] != "ws" || stream["security"] != "tls" {
		t.Fatalf("unexpected transport: %v", stream)
	}
	if stream["wsSettings"].(map[string]interface{})["path"] != "/ray" {
		t.Fatalf("unexpected ws settings: %v", stream["wsSettings"])
	}

	// The second VMess proxy uses no transport wrapping at all, and must still
	// carry a cipher because xray rejects an empty security value.
	second := outbounds[1].(map[string]interface{})
	secondUser := second["settings"].(map[string]interface{})["vnext"].([]interface{})[0].(map[string]interface{})["users"].([]interface{})[0].(map[string]interface{})
	if secondUser["security"] != "auto" {
		t.Fatalf("vmess must default to auto, got %v", secondUser["security"])
	}
	if second["streamSettings"].(map[string]interface{})["network"] != "tcp" {
		t.Fatalf("unexpected default network: %v", second["streamSettings"])
	}
}
