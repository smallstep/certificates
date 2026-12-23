package acme

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// Client is the interface used to verify ACME challenges.
type Client interface {
	// Get issues an HTTP GET to the specified URL.
	Get(url string) (*http.Response, error)

	// LookupTXT returns the DNS TXT records for the given domain name.
	LookupTxt(name string) ([]string, error)

	// TLSDial connects to the given network address using net.Dialer and then
	// initiates a TLS handshake, returning the resulting TLS connection.
	TLSDial(network, addr string, config *tls.Config) (*tls.Conn, error)
}

type clientKey struct{}

// NewClientContext adds the given client to the context.
func NewClientContext(ctx context.Context, c Client) context.Context {
	return context.WithValue(ctx, clientKey{}, c)
}

// ClientFromContext returns the current client from the given context.
func ClientFromContext(ctx context.Context) (c Client, ok bool) {
	c, ok = ctx.Value(clientKey{}).(Client)
	return
}

// MustClientFromContext returns the current client from the given context. It will
// return a new instance of the client if it does not exist.
func MustClientFromContext(ctx context.Context) Client {
	c, ok := ClientFromContext(ctx)
	if !ok {
		return NewClient()
	}
	return c
}

type client struct {
	http   *http.Client
	dialer *net.Dialer
}

// maxRedirects is the maximum number of redirects followed when validating an
// http-01 challenge. RFC 8555 requires the server to follow redirects, so they
// cannot be refused outright, but the chain must terminate.
const maxRedirects = 10

var (
	allowedSchemes = []string{"http", "https"}
	allowedPorts   = []string{"80", "443", ""} // empty port can indicate a default one
)

// checkRedirect bounds the redirect chain followed during challenge validation,
// keeps it on http and https, and ensures only port 80, 443 and [InsecurePortHTTP01]
// (if set) are used.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}

	if !slices.Contains(allowedSchemes, req.URL.Scheme) {
		return fmt.Errorf("redirect to unsupported scheme %q", req.URL.Scheme)
	}

	port := req.URL.Port()
	if !slices.Contains(allowedPorts, port) && (InsecurePortHTTP01 == 0 || port != strconv.Itoa(InsecurePortHTTP01)) {
		return fmt.Errorf("redirect to unsupported port %q", port)
	}

	return nil
}

// deniedRanges are the IP ranges the challenge client refuses to connect to,
// for http-01 and tls-alpn-01 alike. They hold instance metadata services,
// which hand out credentials to whoever asks from the instance itself, and no
// ACME validation target legitimately lives there. The private ranges step-ca
// commonly issues for are deliberately left reachable.
//
// This is defense in depth and is deliberately not exhaustive: an enumerative
// deny list never is. What keeps an http-01 fetch blind is that http01Validate
// builds its errors with NewError rather than NewDetailedError, so no fetched
// byte reaches the ACME client. These ranges are the endpoints where an
// unauthenticated request on its own is already enough to matter.
//
// IPv4 link-local is not denied as a whole: container runtimes hand out
// addresses from it that legitimately reach an ACME client. Only the blocks
// the metadata services sit in are denied, plus the ones outside them.
var deniedRanges = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.0/24"),   // 169.254.169.254: AWS, GCP, Azure, Oracle, OpenStack and most other IMDS over IPv4
	netip.MustParsePrefix("169.254.170.0/24"),   // AWS ECS task metadata and credentials (169.254.170.2), EKS Pod Identity (169.254.170.23)
	netip.MustParsePrefix("169.254.0.23/32"),    // Tencent Cloud IMDS, metadata.tencentyun.com
	netip.MustParsePrefix("169.254.42.42/32"),   // Scaleway IMDS over IPv4
	netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local, holds OpenStack's fe80::a9fe:a9fe
	netip.MustParsePrefix("fd00:ec2::/64"),      // AWS IMDS over IPv6
	netip.MustParsePrefix("fd00:c1::/64"),       // Oracle Cloud IMDS over IPv6, fd00:c1::a9fe:a9fe
	netip.MustParsePrefix("fd20:ce::254/128"),   // GCP IMDS over IPv6
	netip.MustParsePrefix("fd00:42::42/128"),    // Scaleway IMDS over IPv6
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud ECS IMDS
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure WireServer
	netip.MustParsePrefix("192.0.0.192/32"),     // Oracle Cloud Classic IMDS
}

// nat64Layouts gives, per RFC 6052 §2.2 prefix length, the byte offsets of the
// IPv4 address embedded in an IPv6 address using that length. Where the address
// sits depends on the prefix length, and byte 8 is reserved and never part of
// it. The whole table is transcribed, including the two lengths no prefix below
// can use, so that it can be checked against the vectors RFC 6052 §2.4
// publishes; nat64Prefixes picks the lengths that actually apply.
var nat64Layouts = map[int][4]int{
	32: {4, 5, 6, 7},
	40: {5, 6, 7, 9},
	48: {6, 7, 9, 10},
	56: {7, 9, 10, 11},
	64: {9, 10, 11, 12},
	96: {12, 13, 14, 15},
}

// nat64Prefixes are the prefixes that carry an IPv4 address inside an IPv6 one.
// On a network running NAT64, dialing one of these reaches that embedded IPv4
// address, so they are another way to spell an entry in deniedRanges, much as
// an IPv4-mapped address is.
//
// Each carries the prefix lengths a deployment may use under it. The Well-Known
// Prefix is defined as a /96, so only that layout can apply to it; the Local-Use
// Prefix is a /48 allocation a network derives its own longer prefix from, and
// which one it picked cannot be known here, so every length it permits is
// decoded.
//
// They are listed separately rather than as the single 64:ff9b::/47 that spans
// both, because that prefix also covers the space between them, which RFC 8215
// leaves unallocated and is not NAT64.
var nat64Prefixes = []struct {
	prefix  netip.Prefix
	lengths []int
}{
	{netip.MustParsePrefix("64:ff9b::/96"), []int{96}},               // RFC 6052 Well-Known Prefix, global
	{netip.MustParsePrefix("64:ff9b:1::/48"), []int{48, 56, 64, 96}}, // RFC 8215 Local-Use Prefix, within one network
}

// checkDialAddress refuses to connect to a denied address. It is used as the
// [net.Dialer] control function, so it runs after name resolution on the
// address that is about to be dialed: a redirect to a host name that resolves
// into one of the denied ranges is caught too, and no packet is sent.
//
// Note that this cannot see the final destination when the CA is configured
// with a proxy, because the address dialed is then the proxy's.
func checkDialAddress(_, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("error parsing address %q: %w", address, err)
	}

	// The zone is stripped before the prefix check: netip.Prefix.Contains
	// reports false for any address carrying one, so a zoned literal such as
	// [fe80::1%en0] would otherwise miss every prefix. A link-local address is
	// only dialable with a zone, which is the form net.Dialer passes here, so
	// without this the fe80::/10 entry would match nothing that could connect.
	addr := addrPort.Addr().Unmap().WithZone("")
	if containsAddr(deniedRanges, addr) {
		return fmt.Errorf("dial to %q is not allowed", address)
	}

	// NAT64 carries an IPv4 address inside the IPv6 one, so a denied IPv4
	// endpoint stays reachable through a NAT64 prefix unless the address it
	// embeds is checked too. Every layout the prefix permits is checked and any
	// hit refuses the dial, because the length the network actually uses is not
	// knowable here.
	for _, embedded := range nat64EmbeddedIPv4(addr) {
		if containsAddr(deniedRanges, embedded) {
			return fmt.Errorf("dial to %q is not allowed", address)
		}
	}

	return nil
}

// nat64EmbeddedIPv4 returns the IPv4 addresses addr would be translated to, one
// for each RFC 6052 layout the NAT64 prefix it falls in permits. It returns
// nothing for an address outside those prefixes.
//
// Only one of these is the real destination; the others read bytes that belong
// to the prefix or the suffix under the layout the network actually uses. That
// is deliberate, because which layout that is cannot be known here, but it has
// two consequences. A denied address can be reached only by the spelling that
// matches the deployment, so refusing on any candidate costs nothing real; and
// a candidate that lands in a denied range by coincidence refuses an address
// that was never going to be translated there. The second is why deniedRanges
// must not grow a range containing 0.0.0.0: the layouts that do not apply to a
// short address decode to exactly that, so it would refuse most of NAT64 space.
func nat64EmbeddedIPv4(addr netip.Addr) []netip.Addr {
	var embedded []netip.Addr
	b := addr.As16()
	for _, nat64 := range nat64Prefixes {
		if !nat64.prefix.Contains(addr) {
			continue
		}
		for _, length := range nat64.lengths {
			offsets := nat64Layouts[length]
			embedded = append(embedded, netip.AddrFrom4([4]byte{
				b[offsets[0]], b[offsets[1]], b[offsets[2]], b[offsets[3]],
			}))
		}
	}

	return embedded
}

// containsAddr reports whether addr falls in any of the prefixes. The address
// must already be unmapped and free of a zone.
func containsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool {
		return prefix.Contains(addr)
	})
}

// NewClient returns an implementation of Client for verifying ACME challenges.
func NewClient() Client {
	// One dialer for both validators: the http-01 transport below and the
	// tls-alpn-01 TLSDial, so the denied ranges are one policy rather than two
	// that can drift apart.
	dialer := &net.Dialer{
		Timeout: 30 * time.Second,
		Control: checkDialAddress,
	}

	return &client{
		http: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: checkRedirect,
			Transport: &http.Transport{
				Proxy:                  http.ProxyFromEnvironment,
				DialContext:            dialer.DialContext,
				MaxResponseHeaderBytes: maxResponseHeaderBytes,
				DisableKeepAlives:      true,
				TLSClientConfig: &tls.Config{
					// An http-01 challenge starts as plaintext HTTP and may be
					// redirected to HTTPS. The applicant is not authenticated by
					// the transport in either case: the proof is the key
					// authorization in the body, not the server certificate. So
					// a redirect target is not required to present a chain this
					// CA trusts, which matters for the internal hosts step-ca
					// typically validates.
					//nolint:gosec // http-01 is authenticated by the key authorization, not by TLS
					InsecureSkipVerify: true, // lgtm[go/disabled-certificate-check]
				},
			},
		},
		dialer: dialer,
	}
}

func (c *client) Get(url string) (*http.Response, error) {
	return c.http.Get(url)
}

func (c *client) LookupTxt(name string) ([]string, error) {
	return net.LookupTXT(name)
}

func (c *client) TLSDial(network, addr string, config *tls.Config) (*tls.Conn, error) {
	return tls.DialWithDialer(c.dialer, network, addr, config)
}
