package acme

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/jose"
)

// endlessBody stands in for a validation target that never stops sending. It
// fails the read once the caller has taken far more than a key authorization
// could ever be, so an unbounded io.ReadAll surfaces as a test failure instead
// of hanging the suite.
type endlessBody struct{ read int64 }

func (b *endlessBody) Read(p []byte) (int, error) {
	if b.read > 1<<20 {
		return 0, errors.New("body read was not bounded")
	}
	for i := range p {
		p[i] = 'A'
	}
	b.read += int64(len(p))
	return len(p), nil
}

func (b *endlessBody) Close() error { return nil }

func TestHTTP01Validate_boundsResponseBody(t *testing.T) {
	body := &endlessBody{}

	ch := &Challenge{
		ID:     "chID",
		Token:  "token",
		Type:   HTTP01,
		Status: StatusPending,
		Value:  "zap.internal",
	}

	jwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)

	vc := &mockClient{
		get: func(string) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
		},
	}

	var stored *Challenge
	db := &MockDB{
		MockUpdateChallenge: func(_ context.Context, updch *Challenge) error {
			stored = updch
			return nil
		},
	}

	ctx := NewClientContext(context.Background(), vc)
	require.NoError(t, http01Validate(ctx, ch, db, jwk))

	assert.LessOrEqual(t, body.read, int64(maxKeyAuthorizationSize+1),
		"http01Validate read more of the response body than the key authorization limit")

	// Reading past the limit is what rejects the challenge; the body is never
	// compared.
	require.NotNil(t, stored)
	assert.Equal(t, StatusInvalid, stored.Status)
	require.NotNil(t, stored.Error)
	assert.Equal(t, "urn:ietf:params:acme:error:rejectedIdentifier", stored.Error.Type)

	// None of the oversized body is handed back to the ACME client.
	b, err := json.Marshal(stored)
	require.NoError(t, err)
	assert.NotContains(t, string(b), strings.Repeat("A", 64))
}

// The fetched body is attacker-controlled and must not travel back to the ACME
// client. It lands in Error.Err, which is not serialized; everything else on
// the challenge is. This drives http01Validate itself, because the invariant
// belongs to the call site: an error built with NewDetailedError instead of
// NewError would fold the body into the serialized detail.
func TestHTTP01Validate_doesNotReflectBodyToClient(t *testing.T) {
	const marker = "internal-response-body-DO-NOT-REFLECT"

	ch := &Challenge{
		ID:     "chID",
		Token:  "token",
		Type:   HTTP01,
		Status: StatusPending,
		Value:  "zap.internal",
	}

	jwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)

	vc := &mockClient{
		get: func(string) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(marker)),
			}, nil
		},
	}

	var stored *Challenge
	db := &MockDB{
		MockUpdateChallenge: func(_ context.Context, updch *Challenge) error {
			stored = updch
			return nil
		},
	}

	ctx := NewClientContext(context.Background(), vc)
	require.NoError(t, http01Validate(ctx, ch, db, jwk))

	require.NotNil(t, stored)
	require.NotNil(t, stored.Error)
	assert.Equal(t, StatusInvalid, stored.Status)

	// The body did reach the error, so the assertions below are about the
	// code path that actually carries it, not a path that never sees it.
	require.Error(t, stored.Error.Err)
	require.Contains(t, stored.Error.Err.Error(), marker)

	// GetChallenge renders the stored challenge to the POSTing account and
	// acme/db/nosql persists the same struct, so marshaling it is what both
	// boundaries do with the body.
	b, err := json.Marshal(stored)
	require.NoError(t, err)
	assert.NotContains(t, string(b), marker,
		"the fetched response body is serialized onto the challenge returned to the ACME client")

	assert.NotContains(t, stored.Error.Detail, marker)
	assert.Equal(t, "The server will not issue certificates for the identifier", stored.Error.Detail)

	// ToLog marshals the same struct for the request log.
	logged, err := stored.ToLog()
	require.NoError(t, err)
	assert.NotContains(t, logged, marker)
}

// A body of exactly maxKeyAuthorizationSize bytes is within the limit and still
// validates; one byte more is refused outright rather than truncated.
//
// The distinction is the whole point of reading maxKeyAuthorizationSize+1 and
// rejecting on overflow. Reading only maxKeyAuthorizationSize would truncate an
// oversized body back down to something that compares equal: padding the key
// authorization out to exactly the limit hides whatever follows it, so a
// response no conforming ACME server would accept would validate.
func TestHTTP01Validate_bodySizeBoundary(t *testing.T) {
	jwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)

	keyAuth, err := KeyAuthorization("token", jwk)
	require.NoError(t, err)

	// The key authorization padded with spaces to exactly the limit. TrimSpace
	// reduces it back to keyAuth, so whether the challenge validates turns
	// entirely on how much of the body was read.
	atLimit := keyAuth + strings.Repeat(" ", maxKeyAuthorizationSize-len(keyAuth))
	require.Len(t, atLimit, maxKeyAuthorizationSize)

	tests := []struct {
		name       string
		body       string
		wantStatus Status
	}{
		{"at-limit", atLimit, StatusValid},
		{"one-byte-over", atLimit + " ", StatusInvalid},
		{"padded-to-limit-then-garbage", atLimit + "EXTRA-GARBAGE-AFTER-THE-LIMIT", StatusInvalid},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ch := &Challenge{
				ID:     "chID",
				Token:  "token",
				Type:   HTTP01,
				Status: StatusPending,
				Value:  "zap.internal",
			}

			vc := &mockClient{
				get: func(string) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(tt.body)),
					}, nil
				},
			}

			var stored *Challenge
			db := &MockDB{
				MockUpdateChallenge: func(_ context.Context, updch *Challenge) error {
					stored = updch
					return nil
				},
			}

			ctx := NewClientContext(context.Background(), vc)
			require.NoError(t, http01Validate(ctx, ch, db, jwk))

			require.NotNil(t, stored)
			assert.Equal(t, tt.wantStatus, stored.Status,
				"a %d byte body was handled as if it were within the limit", len(tt.body))
		})
	}
}

func TestCheckRedirect(t *testing.T) {
	req := func(rawurl string) *http.Request {
		u, err := url.Parse(rawurl)
		require.NoError(t, err)
		return &http.Request{URL: u}
	}

	assert.NoError(t, checkRedirect(req("http://example.com"), nil))
	assert.NoError(t, checkRedirect(req("https://example.com"), make([]*http.Request, 9)))

	assert.Error(t, checkRedirect(req("http://example.com"), make([]*http.Request, maxRedirects)))
	assert.Error(t, checkRedirect(req("file:///etc/passwd"), nil))
	assert.Error(t, checkRedirect(req("gopher://example.com:11211/"), nil))

	// The ports an http-01 validation can reach without a redirect: 80 by
	// default, and 443 once a target redirects to https.
	assert.NoError(t, checkRedirect(req("http://example.com:80"), nil))
	assert.NoError(t, checkRedirect(req("https://example.com:443"), nil))
	assert.NoError(t, checkRedirect(req("http://example.com:443"), nil))
	assert.NoError(t, checkRedirect(req("https://example.com:80"), nil))

	// Any other port would hand the applicant reach the identifier it ordered
	// never had. The scheme is allowed in each of these, so they fail on the
	// port alone.
	assert.Error(t, checkRedirect(req("http://example.com:8080"), nil))
	assert.Error(t, checkRedirect(req("http://10.0.0.7:6379"), nil))
	assert.Error(t, checkRedirect(req("https://vault.internal:8200"), nil))
	assert.Error(t, checkRedirect(req("http://[::1]:2379"), nil))
}

// A CA started with --insecure --acme-http-port validates against that port,
// so a redirect back to it has to be followed. The allowance is read at call
// time: InsecurePortHTTP01 is set from commands/app.go long after this package
// is initialized, so a port captured into allowedPorts at init would always be
// the zero value, and the allowance would never apply to the configured port.
func TestCheckRedirect_insecurePort(t *testing.T) {
	req := func(t *testing.T, rawurl string) *http.Request {
		t.Helper()
		u, err := url.Parse(rawurl)
		require.NoError(t, err)
		return &http.Request{URL: u}
	}

	tests := []struct {
		name         string
		insecurePort int
		rawurl       string
		wantErr      bool
	}{
		// The standard ports stay allowed whether or not an insecure port is
		// configured; configuring one must not narrow the set to itself.
		{"default/implicit-port", 0, "http://example.com/", false},
		{"default/80", 0, "http://example.com:80/", false},
		{"default/443", 0, "https://example.com:443/", false},
		{"insecure/implicit-port", 8080, "http://example.com/", false},
		{"insecure/80", 8080, "http://example.com:80/", false},
		{"insecure/443", 8080, "https://example.com:443/", false},

		// The configured port is allowed only while it is configured.
		{"default/8080", 0, "http://example.com:8080/", true},
		{"insecure/8080", 8080, "http://example.com:8080/", false},

		// Everything else stays refused in both configurations.
		{"default/6379", 0, "http://10.0.0.7:6379/", true},
		{"insecure/6379", 8080, "http://10.0.0.7:6379/", true},

		// Port 0 is never a validation target. It is listed because the
		// zero value of InsecurePortHTTP01 formats as "0": if that ever
		// reaches the allow-list, these two fail.
		{"default/0", 0, "http://example.com:0/", true},
		{"insecure/0", 8080, "http://example.com:0/", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			InsecurePortHTTP01 = tt.insecurePort
			t.Cleanup(func() { InsecurePortHTTP01 = 0 })

			err := checkRedirect(req(t, tt.rawurl), nil)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestNewClient_setsCheckRedirect(t *testing.T) {
	c, ok := NewClient().(*client)
	require.True(t, ok)
	require.NotNil(t, c.http.CheckRedirect)

	u, err := url.Parse("ftp://example.com")
	require.NoError(t, err)
	assert.Error(t, c.http.CheckRedirect(&http.Request{URL: u}, nil))
}

var _ io.ReadCloser = (*endlessBody)(nil)

// Both validators dial a host the applicant named, so both are held to the
// deny list. tls-alpn-01 follows no redirects, so the reachable host is the
// ordered identifier that already passed order-time policy; the point is that
// one dialer means one policy, which cannot drift.
//
// 127.0.0.0/8 stands in for a denied range so the test needs no route to a real
// metadata endpoint and can count what reaches the listener.
func TestNewClient_appliesDeniedRangesToBothValidators(t *testing.T) {
	deniedRanges = append(deniedRanges, netip.MustParsePrefix("127.0.0.0/8"))
	t.Cleanup(func() { deniedRanges = deniedRanges[:len(deniedRanges)-1] })

	var accepted atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})

	c := NewClient()

	// tls-alpn-01.
	//nolint:gosec // the CA does not verify the challenge target's certificate
	_, err = c.TLSDial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	require.Error(t, err, "TLSDial connected to a denied address")
	assert.Contains(t, err.Error(), "is not allowed")

	// http-01, as a control: it was already covered, and must stay so.
	_, err = c.Get("http://" + ln.Addr().String() + "/")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not allowed")

	assert.Zero(t, accepted.Load(), "a connection reached a denied address")
}

// RFC 6052 §2.4 publishes one IPv4-embedded address per prefix length, each
// encoding 192.0.2.33. Extracting with nat64Layouts has to reproduce it.
//
// This pins the offsets to the specification rather than to this package's
// reading of it: the vectors in TestCheckDialAddress were themselves derived
// from these offsets, so on their own they would pass just as happily if the
// table were wrong.
func TestNAT64Layouts_matchRFC6052Vectors(t *testing.T) {
	vectors := map[int]string{
		32: "2001:db8:c000:221::",
		40: "2001:db8:1c0:2:21::",
		48: "2001:db8:122:c000:2:2100::",
		56: "2001:db8:122:3c0:0:221::",
		64: "2001:db8:122:344:c0:2:2100::",
		96: "2001:db8:122:344::192.0.2.33",
	}

	require.Len(t, nat64Layouts, len(vectors), "every layout must have a vector")

	for length, offsets := range nat64Layouts {
		vector, ok := vectors[length]
		require.True(t, ok, "no RFC 6052 vector for a /%d prefix", length)

		addr, err := netip.ParseAddr(vector)
		require.NoError(t, err)

		b := addr.As16()
		embedded := netip.AddrFrom4([4]byte{b[offsets[0]], b[offsets[1]], b[offsets[2]], b[offsets[3]]})
		assert.Equal(t, "192.0.2.33", embedded.String(), "RFC 6052 §2.4 vector for a /%d prefix", length)
	}
}

func TestCheckDialAddress(t *testing.T) {
	assert.NoError(t, checkDialAddress("tcp4", "93.184.216.34:80", nil))
	assert.NoError(t, checkDialAddress("tcp4", "10.0.0.7:443", nil))
	assert.NoError(t, checkDialAddress("tcp4", "127.0.0.1:443", nil))
	assert.NoError(t, checkDialAddress("tcp6", "[2606:2800:220:1:248:1893:25c8:1946]:443", nil))

	// Instance metadata services, including the IPv4-mapped IPv6 spelling of
	// the address and the remainder of the blocks around them.
	assert.Error(t, checkDialAddress("tcp4", "169.254.169.254:80", nil))
	assert.Error(t, checkDialAddress("tcp4", "169.254.169.1:80", nil))
	assert.Error(t, checkDialAddress("tcp4", "169.254.170.2:80", nil))
	assert.Error(t, checkDialAddress("tcp4", "169.254.170.23:80", nil))
	assert.Error(t, checkDialAddress("tcp4", "169.254.0.23:80", nil))
	assert.Error(t, checkDialAddress("tcp4", "169.254.42.42:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[::ffff:169.254.169.254]:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[fd00:ec2::254]:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[fd00:c1::a9fe:a9fe]:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[fd20:ce::254]:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[fd00:42::42]:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[fe80::1]:80", nil))

	// The rest of IPv4 link-local stays reachable, because container runtimes use it.
	assert.NoError(t, checkDialAddress("tcp4", "169.254.1.2:443", nil))
	assert.NoError(t, checkDialAddress("tcp4", "169.254.0.1:80", nil))
	assert.NoError(t, checkDialAddress("tcp4", "169.254.0.24:80", nil))
	assert.NoError(t, checkDialAddress("tcp6", "[::ffff:169.254.1.2]:443", nil))

	// net.Dialer hands the control function TCPAddr.String(), zone included, so
	// the zoned spelling is the one a link-local target actually dials with.
	// url.Parse turns a Location of http://[fe80::1%25en0]/ into this host.
	assert.Error(t, checkDialAddress("tcp6", "[fe80::1%en0]:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[fe80::1%2]:80", nil))
	assert.Error(t, checkDialAddress("tcp6", "[fe80::1%25]:80", nil))

	// A zone on an address outside the denied ranges is still allowed.
	assert.NoError(t, checkDialAddress("tcp6", "[2606:2800:220:1:248:1893:25c8:1946%en0]:443", nil))

	// Metadata services that do not live on a link-local address.
	assert.Error(t, checkDialAddress("tcp4", "100.100.100.200:80", nil)) // Alibaba Cloud
	assert.Error(t, checkDialAddress("tcp4", "168.63.129.16:80", nil))   // Azure WireServer
	assert.Error(t, checkDialAddress("tcp4", "192.0.0.192:80", nil))     // Oracle Cloud Classic

	// Their neighbors are ordinary addresses and stay reachable: these are
	// /32 entries, not ranges.
	assert.NoError(t, checkDialAddress("tcp4", "100.100.100.201:80", nil))
	assert.NoError(t, checkDialAddress("tcp4", "168.63.129.17:80", nil))
	assert.NoError(t, checkDialAddress("tcp4", "192.0.0.193:80", nil))

	// The NAT64 well-known prefix embeds an IPv4 address in its low 32 bits,
	// which on a NAT64 network is what the dial actually reaches.
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b::a9fe:a9fe]:80", nil)) // 169.254.169.254
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b::6464:64c8]:80", nil)) // 100.100.100.200
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b::a83f:8110]:80", nil)) // 168.63.129.16

	// RFC 8215 reserves a second prefix for translation inside one network. It
	// is a /48 allocation a deployment derives its own prefix from, and RFC 6052
	// puts the embedded address in different bytes for each prefix length, so
	// every length it permits has to be decoded. These are the four spellings of
	// 169.254.169.254 a NAT64 gateway under that allocation would translate.
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1:a9fe:a9:fe00::]:80", nil))      // /48
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1:aba9:fe:a9fe::]:80", nil))      // /56
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1:abcd:a9:fea9:fe00:0]:80", nil)) // /64
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1::a9fe:a9fe]:80", nil))          // /96

	// The same four for 100.100.100.200.
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1:6464:64:c800::]:80", nil))      // /48
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1:ab64:64:64c8::]:80", nil))      // /56
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1:abcd:64:6464:c800:0]:80", nil)) // /64
	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1::6464:64c8]:80", nil))          // /96

	assert.Error(t, checkDialAddress("tcp6", "[64:ff9b:1:abcd::a9fe:a9fe]:80", nil)) // a /96 taken from that /48

	// A NAT64 address embedding an address that is not denied is still allowed,
	// so neither prefix is blanket-refused.
	assert.NoError(t, checkDialAddress("tcp6", "[64:ff9b::5db8:d822]:80", nil))            // 93.184.216.34
	assert.NoError(t, checkDialAddress("tcp6", "[64:ff9b:1::5db8:d822]:80", nil))          // 93.184.216.34, /96
	assert.NoError(t, checkDialAddress("tcp6", "[64:ff9b:1:abcd:5d:b8d8:2200:0]:80", nil)) // 93.184.216.34, /64
	assert.NoError(t, checkDialAddress("tcp6", "[64:ff9b:1:5db8:d8:2200::]:80", nil))      // 93.184.216.34, /48

	// The space between the two prefixes is unallocated and is not NAT64, so it
	// is not translated. Collapsing both into 64:ff9b::/47 would sweep it in.
	assert.NoError(t, checkDialAddress("tcp6", "[64:ff9b:0:1::a9fe:a9fe]:80", nil))

	assert.Error(t, checkDialAddress("tcp4", "169.254.169.254", nil))
	assert.Error(t, checkDialAddress("tcp4", "not-an-address", nil))
}

func TestNewClient_deniesRedirectToMetadataAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	c := NewClient()

	// This test is about the dial control, so it has to reach the dial. With a
	// proxy configured the address dialed is the proxy's, and the redirect
	// target is never dialed at all, so the assertion below would fail for a
	// reason that has nothing to do with the deny list. Clearing the
	// environment would not be enough: http.ProxyFromEnvironment caches its
	// configuration in a sync.Once on first use, so by the time this test runs
	// another one may already have latched it. Pin a direct dial instead.
	//
	// That a proxy bypasses the deny list entirely is a real and known gap,
	// recorded on checkDialAddress; it is not what this test covers.
	transport, ok := c.(*client).http.Transport.(*http.Transport)
	require.True(t, ok)
	transport.Proxy = nil

	// The redirect passes checkRedirect: the scheme and the port are both
	// allowed. It is stopped when the connection is dialed, before any packet
	// leaves the CA.
	_, err := c.Get(srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `dial to "169.254.169.254:80" is not allowed`)
}

func TestNewClient_deniesRedirectToUnsupportedPort(t *testing.T) {
	// httptest servers listen on an ephemeral port, which is never 80 or 443.
	var innerHits atomic.Int64
	inner := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		innerHits.Add(1)
	}))
	t.Cleanup(inner.Close)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL, http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	_, err := NewClient().Get(srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirect to unsupported port")
	assert.Zero(t, innerHits.Load(), "the CA connected to a redirect target on a disallowed port")
}

// headerServer answers one request with a response whose header block is at
// least size bytes and a four byte body, then closes. It is a raw listener
// because net/http will not write a header block this large, and the point is
// to act like a validation target that is not net/http.
func headerServer(t *testing.T, size int) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()

		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		// Drain the request so the client is never blocked writing it.
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}

		var b strings.Builder
		b.WriteString("HTTP/1.1 200 OK\r\n")
		for i := 0; b.Len() < size; i++ {
			fmt.Fprintf(&b, "X-Padding-%d: %s\r\n", i, strings.Repeat("p", 200))
		}
		b.WriteString("Content-Length: 4\r\n\r\nkey!")

		// The client hangs up as soon as the limit is exceeded, so a short
		// write is the expected outcome here, not a failure.
		_, _ = conn.Write([]byte(b.String()))
	}()

	t.Cleanup(func() {
		ln.Close()
		wg.Wait()
	})

	return "http://" + ln.Addr().String() + "/"
}

// maxKeyAuthorizationSize bounds the body only. The response headers come from
// the same applicant-controlled target, and net/http allows 10 MiB of them when
// Transport.MaxResponseHeaderBytes is left at zero, which is the memory the
// body limit exists to deny. This fails if that field is dropped from
// NewClient.
func TestNewClient_boundsResponseHeaders(t *testing.T) {
	resp, err := NewClient().Get(headerServer(t, 8<<10))
	require.NoError(t, err, "a header block well under the limit must still be accepted")
	t.Cleanup(func() { resp.Body.Close() })
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	_, err = NewClient().Get(headerServer(t, 4*maxResponseHeaderBytes))
	require.Error(t, err, "the CA accepted a header block larger than maxResponseHeaderBytes")
	assert.Contains(t, err.Error(), "response headers exceeded")
}
