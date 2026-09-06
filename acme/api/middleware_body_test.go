package api

import (
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/jose"
)

// countingBody reports how many bytes a handler actually pulled from the
// request body.
type countingBody struct {
	remaining int
	read      int
}

func (b *countingBody) Read(p []byte) (int, error) {
	if b.remaining == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > b.remaining {
		n = b.remaining
	}
	for i := range n {
		p[i] = 'x'
	}
	b.remaining -= n
	b.read += n
	return n, nil
}

func (b *countingBody) Close() error { return nil }

func TestParseJWS_bodySizeLimit(t *testing.T) {
	// A body far larger than the limit must not be buffered in its entirety.
	body := &countingBody{remaining: 64 << 20}

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/acme/new-account", body)
	w := httptest.NewRecorder()

	nextCalled := false
	parseJWS(func(http.ResponseWriter, *http.Request) { nextCalled = true })(w, req)

	assert.False(t, nextCalled, "next handler must not run for an oversized body")
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// http.MaxBytesReader reads one byte past the limit to detect the overflow.
	assert.LessOrEqual(t, body.read, maxRequestBodySize+1,
		"parseJWS buffered %d bytes, limit is %d", body.read, maxRequestBodySize)
}

func TestParseJWS_validBodyStillAccepted(t *testing.T) {
	key, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key.Key},
		new(jose.SignerOptions).WithType("JWT"))
	require.NoError(t, err)

	payload := make([]byte, 1024)
	_, err = rand.Read(payload)
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/acme/new-account",
		strings.NewReader(raw))
	w := httptest.NewRecorder()

	nextCalled := false
	parseJWS(func(_ http.ResponseWriter, r *http.Request) {
		nextCalled = true
		got, err := jwsFromContext(r.Context())
		require.NoError(t, err)
		assert.NotNil(t, got)
	})(w, req)

	assert.True(t, nextCalled, "a well-formed JWS must still be accepted: %s", w.Body.String())
}
