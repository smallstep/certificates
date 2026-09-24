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

// deniedRanges are the IP ranges the challenge client refuses to connect to.
// They hold the link-local instance metadata services of the major clouds
// (169.254.169.254 on AWS, GCP and Azure; fd00:ec2::254 on AWS over IPv6),
// which hand out credentials to whoever asks from the instance itself. No ACME
// validation target legitimately lives there, so they are denied outright while
// the private ranges step-ca commonly issues for are left reachable.
var deniedRanges = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("fd00:ec2::/64"),  // AWS IPv6 instance metadata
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
	for _, denied := range deniedRanges {
		if denied.Contains(addr) {
			return fmt.Errorf("dial to %q is not allowed", address)
		}
	}

	return nil
}

// NewClient returns an implementation of Client for verifying ACME challenges.
func NewClient() Client {
	httpDialer := &net.Dialer{
		Timeout: 30 * time.Second,
		Control: checkDialAddress,
	}

	return &client{
		http: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: checkRedirect,
			Transport: &http.Transport{
				Proxy:                  http.ProxyFromEnvironment,
				DialContext:            httpDialer.DialContext,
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
		dialer: &net.Dialer{
			Timeout: 30 * time.Second,
		},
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
