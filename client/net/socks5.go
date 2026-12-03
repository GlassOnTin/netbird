package net

import (
	"context"
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/proxy"
)

type socks5ProxyCtxKey struct{}

// WithSOCKS5Proxy attaches an optional carrier SOCKS5 proxy address
// ("host:port", e.g. "127.0.0.1:41234") to ctx so TCP underlay dials made on
// behalf of an embedded client traverse that SOCKS5 listener rather than the
// host's default route (GlassHaven/Haven#876). Empty addr returns ctx unchanged.
func WithSOCKS5Proxy(ctx context.Context, addr string) context.Context {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ctx
	}
	return context.WithValue(ctx, socks5ProxyCtxKey{}, trimmed)
}

// SOCKS5ProxyFromContext returns the carrier SOCKS5 proxy address attached by
// WithSOCKS5Proxy, or empty when direct dialing is used.
func SOCKS5ProxyFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(socks5ProxyCtxKey{}).(string)
	return v
}

// DialSOCKS5Context dials targetAddr ("host:port") over TCP through the SOCKS5
// server at proxyAddr. Hostname targets are sent as SOCKS5 ATYP=DOMAINNAME so
// split-horizon names resolve on the carrier side.
func DialSOCKS5Context(ctx context.Context, proxyAddr, targetAddr string, base *net.Dialer) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{}
	}
	d, err := proxy.SOCKS5("tcp", proxyAddr, nil, base)
	if err != nil {
		return nil, fmt.Errorf("socks5 dialer %s: %w", proxyAddr, err)
	}
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", targetAddr)
	}
	return d.Dial("tcp", targetAddr)
}
