package egress

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseAllowlist(t *testing.T) {
	a, err := ParseAllowlist(strings.NewReader("# x\n\n api.github.com \nexample.com\n"))
	if err != nil || len(a) != 2 || !a["api.github.com"] || !a["example.com"] {
		t.Fatalf("got %v, %v", a, err)
	}
	if a, err := ParseAllowlist(strings.NewReader("")); err != nil || len(a) != 0 {
		t.Fatalf("empty list: %v, %v", a, err)
	}
	for _, bad := range []string{"*.github.com", "API.github.com", "1.2.3.4", "a.com:443", "https://a.com", "a.com b.com", "::1"} {
		if _, err := ParseAllowlist(strings.NewReader("ok.com\n" + bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"140.82.114.5": true, "2606:4700::1111": true, "64:ff9b::8c52:7205": true,
		"127.0.0.1": false, "10.96.0.1": false, "172.18.0.2": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.100.100.200": false, "0.0.0.0": false, "224.0.0.1": false,
		"255.255.255.255": false, "::1": false, "::": false, "fe80::1": false, "fd00:ec2::254": false,
		"::ffff:169.254.169.254": false, "64:ff9b::a9fe:a9fe": false, "2002:a9fe:a9fe::1": false,
	} {
		if got := public(netip.MustParseAddr(ip)); got != want {
			t.Errorf("public(%s) = %v, want %v", ip, got, want)
		}
	}
}

func startProxy(t *testing.T, p *Proxy) (addr string, logs *bytes.Buffer) {
	t.Helper()
	logs = &bytes.Buffer{}
	p.log = slog.New(slog.NewJSONHandler(logs, nil))
	s := httptest.NewServer(p)
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), logs
}

// send writes a raw request and returns the response and the open connection.
func send(t *testing.T, addr, raw string) (*http.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, raw)
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: strings.Fields(raw)[0]})
	if err != nil {
		t.Fatal(err)
	}
	return res, c, br
}

func TestRefusals(t *testing.T) {
	p := NewProxy(Allowlist{"api.github.com": true, "localhost": true}, nil)
	addr, logs := startProxy(t, p)
	for _, c := range []struct{ line, reason string }{
		{"CONNECT example.com:443", "host not declared"},
		{"CONNECT evil.api.github.com:443", "host not declared"},
		{"CONNECT api.github.com.evil.com:443", "host not declared"},
		{"CONNECT 140.82.114.5:443", "host not declared"},
		{"CONNECT [::1]:443", "host not declared"},
		{"CONNECT api.github.com:22", "port is not 443"},
		{"GET http://api.github.com/", "only https is allowed"},
		// Declared, but its DNS points inside.
		{"CONNECT localhost:443", "non-public address"},
	} {
		logs.Reset()
		res, _, _ := send(t, addr, c.line+" HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 403 {
			t.Errorf("%s: status %d", c.line, res.StatusCode)
		}
		if !strings.Contains(logs.String(), c.reason) || !strings.Contains(logs.String(), `"deny"`) {
			t.Errorf("%s: body %q, log %q, want %q", c.line, body, logs, c.reason)
		}
	}
}

// The tunnel must carry bytes sent together with CONNECT, and pass on each
// side's EOF without cutting off the other direction.
func TestTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		in, _ := io.ReadAll(c) // until the client's EOF
		fmt.Fprintf(c, "got %s", in)
	}()

	p := NewProxy(Allowlist{"api.github.com": true}, nil)
	p.dial = func(context.Context, string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }
	addr, _ := startProxy(t, p)
	res, c, br := send(t, addr, "CONNECT API.github.com.:443 HTTP/1.1\r\nHost: x\r\n\r\nearly ")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	io.WriteString(c, "late")
	c.(*net.TCPConn).CloseWrite()
	out, err := io.ReadAll(br)
	if err != nil || string(out) != "got early late" {
		t.Fatalf("%q, %v", out, err)
	}
}
