package net

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestDialerUsesContextSOCKS5ProxyForTCP(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks: %v", err)
	}
	defer socksLn.Close()

	gotDomain := make(chan string, 1)
	go func() {
		c, err := socksLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		// Greeting: VER, NMETHODS, METHODS...
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(c, methods); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})

		// CONNECT request: VER, CMD, RSV, ATYP
		req := make([]byte, 4)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		if req[3] != 0x03 {
			return
		}
		nBuf := make([]byte, 1)
		if _, err := io.ReadFull(c, nBuf); err != nil {
			return
		}
		hostBuf := make([]byte, nBuf[0])
		if _, err := io.ReadFull(c, hostBuf); err != nil {
			return
		}
		portBuf := make([]byte, 2)
		if _, err := io.ReadFull(c, portBuf); err != nil {
			return
		}
		gotDomain <- string(hostBuf) + ":" + strconv.Itoa(int(binary.BigEndian.Uint16(portBuf)))

		upstream, err := net.Dial("tcp", echoLn.Addr().String())
		if err != nil {
			return
		}
		defer upstream.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		go func() { _, _ = io.Copy(upstream, c) }()
		_, _ = io.Copy(c, upstream)
	}()

	ctx, cancel := context.WithTimeout(WithSOCKS5Proxy(context.Background(), socksLn.Addr().String()), 5*time.Second)
	defer cancel()

	// mgmt.internal.invalid does not resolve on host DNS; only the SOCKS5 server intercepts it.
	target := net.JoinHostPort("mgmt.internal.invalid", strconv.Itoa(echoPort))
	conn, err := NewDialer().DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatalf("DialContext over SOCKS5 failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(reply) != "ping" {
		t.Fatalf("reply = %q, want ping", string(reply))
	}
	select {
	case d := <-gotDomain:
		if d != target {
			t.Fatalf("SOCKS5 target = %q, want %q", d, target)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS5 server did not receive domain target")
	}
}
