// Package egress is the Kubernetes enforcement of a bundle's declared hosts:
// an allowlist file, and an HTTPS CONNECT proxy that tunnels only to the hosts
// in it. The proxy runs as a sidecar; the pod's firewall
// (deploy/egress/rules.nft) is what makes it the only way out.
//
// It uses only the standard library so the sidecar image stays small.
package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Port is the only destination port, as for the sbx rules and MCP URLs.
const Port = "443"

// Same shape as manifest.ValidHost: lowercase DNS labels, the last one with a
// letter in it (so no IPv4 literal). TestEgressOutputParses in package main checks that the proxy
// accepts what capm egress writes.
var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var lastLabelAlpha = regexp.MustCompile(`[a-z][^.]*$`)

// Allowlist is a set of exact lowercase hostnames.
type Allowlist map[string]bool

// ParseAllowlist reads one hostname per line; blank lines and lines starting
// with "#" are skipped. Any other line is an error, so that a damaged file
// stops the proxy instead of quietly changing what is allowed. An empty list
// is valid and denies everything.
func ParseAllowlist(r io.Reader) (Allowlist, error) {
	a := Allowlist{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		h := strings.TrimSpace(sc.Text())
		if h == "" || strings.HasPrefix(h, "#") {
			continue
		}
		if len(h) > 253 || !hostRe.MatchString(h) || !lastLabelAlpha.MatchString(h) {
			return nil, fmt.Errorf("allowlist line %d: %q is not a lowercase hostname", n, h)
		}
		a[h] = true
	}
	return a, sc.Err()
}

var errNotPublic = errors.New("resolves to a non-public address")

var (
	nat64    = netip.MustParsePrefix("64:ff9b::/96")
	reserved = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT; also cloud metadata and some pod ranges
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
		netip.MustParsePrefix("2002::/16"),      // 6to4, embeds an IPv4 address
	}
)

// public reports whether ip is an ordinary internet address. The publisher of
// a bundle controls the DNS of the hosts it declares, so without this check a
// declared name could point into the cluster or at the cloud metadata service.
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// dialPublic checks the address actually being connected to, after resolution,
// so a name cannot resolve to one address for the check and another for the
// dial.
func dialPublic(ctx context.Context, host string) (net.Conn, error) {
	d := net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !public(ap.Addr()) {
				return errNotPublic
			}
			return nil
		},
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, Port))
}

// Proxy is the CONNECT proxy. Each request writes one log line.
type Proxy struct {
	allow Allowlist
	log   *slog.Logger
	dial  func(ctx context.Context, host string) (net.Conn, error) // replaced in tests
}

func NewProxy(allow Allowlist, log *slog.Logger) *Proxy {
	return &Proxy{allow: allow, log: log, dial: dialPublic}
}

// check returns the host to connect to, or why the request is refused.
func (p *Proxy) check(r *http.Request) (host, refusal string) {
	if r.Method != http.MethodConnect {
		return "", "only https is allowed"
	}
	h, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		return "", "malformed target"
	}
	// DNS names are case-insensitive and may be written fully qualified.
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if !p.allow[h] {
		return "", "host not declared"
	}
	if port != Port {
		return "", "port is not " + Port
	}
	return h, ""
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := func(status int, reason string) {
		verdict := "deny"
		if status == http.StatusOK {
			verdict = "allow"
		}
		p.log.Info(verdict, "status", status, "method", r.Method, "target", r.Host, "reason", reason)
	}
	refuse := func(status int, reason string) {
		log(status, reason)
		http.Error(w, "capm egress: "+reason, status)
	}

	host, refusal := p.check(r)
	if refusal != "" {
		refuse(http.StatusForbidden, refusal)
		return
	}
	up, err := p.dial(r.Context(), host)
	if errors.Is(err, errNotPublic) {
		refuse(http.StatusForbidden, errNotPublic.Error())
		return
	}
	if err != nil {
		p.log.Warn("dial failed", "target", host, "error", err.Error())
		refuse(http.StatusBadGateway, "could not connect")
		return
	}
	defer up.Close()

	down, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		refuse(http.StatusInternalServerError, "cannot tunnel this connection")
		return
	}
	defer down.Close()
	log(http.StatusOK, "declared")
	if _, err := io.WriteString(down, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		// buf, not down: the client may already have sent bytes with CONNECT.
		pipe(up, buf.Reader)
	}()
	pipe(down, up)
	<-done
}

// pipe copies until EOF, then passes the EOF on. On a copy error it closes dst
// so that the other direction ends too.
func pipe(dst net.Conn, src io.Reader) {
	_, err := io.Copy(dst, src)
	if t, ok := dst.(*net.TCPConn); ok && err == nil {
		t.CloseWrite()
		return
	}
	dst.Close()
}
