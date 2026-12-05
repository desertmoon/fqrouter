# fqproxy-helper

Native sidecar that gives fqsocks VLESS, VMess and Hysteria2 support.

## Why a separate binary

fqsocks is Python 2 and targets the interpreter bundled in the Android payload.
All three protocols need TLS 1.3 and/or QUIC, none of which is available there
(the bundled Python has no `_ssl`, and adding a QUIC stack is out of the
question). So the protocol work happens in a Go binary that embeds
[xray-core](https://github.com/XTLS/Xray-core), and fqsocks treats it as a
tunnel:

```
fqsocks ProxyClient  ->  127.0.0.1:<port> (SOCKS5)  ->  xray instance  ->  server
```

One process serves every configured proxy. Each proxy gets its own loopback
SOCKS5 inbound inside a single xray instance, wired to its own outbound by a
routing rule keyed on the inbound tag, so there is no port-per-connection
juggling and no custom dispatch API.

## Protocol

The helper is launched with two file paths:

```sh
fqproxy-helper --request=/path/request.json --ready=/path/ready.json
```

`request.json`:

```json
{
  "vpn": false,
  "log_level": "warning",
  "log_file": "/path/fqproxy-helper.log",
  "proxies": [
    {
      "id": "v1",
      "type": "vless",
      "host": "example.com",
      "port": 443,
      "uuid": "…",
      "security": "reality",
      "network": "tcp",
      "sni": "www.microsoft.com",
      "public_key": "…",
      "short_id": "ab",
      "flow": "xtls-rprx-vision"
    },
    {
      "id": "m1",
      "type": "vmess",
      "host": "example.com",
      "port": 443,
      "uuid": "…",
      "cipher": "auto",
      "security": "tls",
      "network": "ws",
      "ws_path": "/ray",
      "sni": "example.com"
    },
    {
      "id": "h1",
      "type": "hysteria2",
      "host": "example.com",
      "port": 443,
      "password": "…",
      "sni": "example.com",
      "obfs": "salamander",
      "obfs_password": "…"
    }
  ]
}
```

`ready.json` is written once the instance is up:

```json
{"version": 1, "pid": 1234, "proxies": {"v1": {"port": 59445}, "h1": {"port": 59446}}}
```

A proxy that could not be started appears with an `error` field instead of a
`port`. The helper exits when its parent dies (it polls `getppid`), so it can
not be left behind by a restarted manager.

## VPN mode

On Android, fqrouter's `SocksVpnService` installs a TUN device whose routes
cover essentially all of IPv4. A socket the helper opened itself would send its
handshake back into that tunnel and be proxied again, forever. With `"vpn": true`
the helper installs a custom xray `SystemDialer` that obtains descriptors from
`VpnService` through the `fdsock2` abstract unix socket
(`OPEN TCP,host,port,ms` / `OPEN UDP`) instead of calling `socket(2)`. The
descriptors are already `protect()`ed, so they bypass the tunnel. This covers
all three protocols, because xray's VLESS-TCP, VMess-TCP and Hysteria2-QUIC
transports all dial through the same `DialSystem` path.

## Building

```sh
# host binary, for testing
go build -o fqproxy-helper .

# Android payload binary: static, no cgo, no NDK
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 \
  go build -trimpath -ldflags '-s -w' -o fqproxy-helper .
```

`android/prepare-payload.py` runs the second command and drops the result into
`payload/proxy-tools/`, which `Deployer.java` unpacks and chmods. `GOOS=linux`
rather than `android` is deliberate: the `android` port requires cgo plus the
NDK, while a static linux/arm binary runs unchanged on Android.

## Tests

```sh
go test ./...
```

The `fdsock2` client is covered by a test that serves the same protocol
`SocksVpnService.java` implements, so the descriptor-passing path is exercised
on a desktop machine too.
