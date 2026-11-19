package main

import (
	"bytes"
	"io"
	"net"
)

// netListenLoopback reserves a free loopback port and immediately releases it
// again. xray binds it right afterwards; start() retries when it loses a race.
func netListenLoopback() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func bytesReader(raw []byte) io.Reader {
	return bytes.NewReader(raw)
}
