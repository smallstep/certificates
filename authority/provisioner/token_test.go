package provisioner

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/jose"
)

// signedTestToken returns a compact JWS and the key that signed it.
func signedTestToken(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		new(jose.SignerOptions).WithType("JWT"))
	require.NoError(t, err)
	token, err := jose.Signed(signer).Claims(map[string]any{"sub": "instance-1"}).Serialize()
	require.NoError(t, err)
	return token, key
}

type spellingTestCase struct {
	Token      string
	ShouldFail bool
}

// equivalentSpellings returns alternative encodings of token that the JOSE
// parser accepts and verifies as the very same signed token.
func equivalentSpellings(t *testing.T, token string) map[string]spellingTestCase {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	header, payload, signature := parts[0], parts[1], parts[2]

	spellings := map[string]spellingTestCase{
		"leading whitespace":  {"\t" + token, false},
		"trailing whitespace": {token + "\n", false},
		"embedded whitespace": {header + ".\n" + payload + ". " + signature, false},
		"padded header":       {header + "=." + payload + "." + signature, true},
		"padded payload":      {header + "." + payload + "==." + signature, true},
		"padded signature":    {header + "." + payload + "." + signature + "=", true},

		// The parser converts the JWS JSON serialization to the compact form.
		// JSON allows endless spellings of the same object.
		"flattened JSON": {fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`,
			header, payload, signature), false},
		"general JSON": {fmt.Sprintf(`{"payload":%q,"signatures":[{"protected":%q,"signature":%q}]}`,
			payload, header, signature), false},
		"JSON with extra members": {fmt.Sprintf(`{"x":1,"protected":%q,"payload":%q,"signature":%q,"y":[true]}`,
			header, payload, signature), false},
		"JSON with whitespace": {fmt.Sprintf("{\n  \"protected\": %q,\n  \"payload\": %q,\n  \"signature\": %q\n}",
			header, payload, signature), false},
		"JSON with escaped characters": {fmt.Sprintf(`{"protected":"\u00%x%s","payload":%q,"signature":%q,"header":null}`,
			header[0], header[1:], payload, signature), false},
		"JSON with case-folded keys": {fmt.Sprintf(`{"PROTECTED":%q,"Payload":%q,"signaturE":%q}`,
			header, payload, signature), false},
		// With one entry in "signatures", top-level members are ignored. The
		// reuse key must come from the same segments that were verified.
		"general JSON with decoy members": {fmt.Sprintf(`{"protected":"ZGVjb3k","signature":"ZGVjb3k","payload":%q,"signatures":[{"protected":%q,"signature":%q}]}`,
			payload, header, signature), false},
		"JSON with unprotected header": {fmt.Sprintf(`{"protected":%q,"header":{"kid":"x"},"payload":%q,"signature":%q}`,
			header, payload, signature), true},
	}

	// The final base64url character of each segment carries unused bits that
	// Go's non-strict decoder ignores, so several characters decode alike.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	decoded, err := base64.RawURLEncoding.DecodeString(signature)
	require.NoError(t, err)
	for _, c := range alphabet {
		candidate := signature[:len(signature)-1] + string(c)
		if candidate == signature {
			continue
		}
		if b, err := base64.RawURLEncoding.DecodeString(candidate); err == nil && bytes.Equal(b, decoded) {
			spellings["non-canonical trailing bits"] = spellingTestCase{
				Token:      header + "." + payload + "." + candidate,
				ShouldFail: false,
			}
			break
		}
	}
	require.Contains(t, spellings, "non-canonical trailing bits")

	return spellings
}

func TestTokenID(t *testing.T) {
	token, key := signedTestToken(t)

	want, err := TokenID(token)
	require.NoError(t, err)

	for name, spelling := range equivalentSpellings(t, token) {
		t.Run(name, func(t *testing.T) {
			// The alternative spelling must really be a different string that
			// still verifies against the same key, otherwise the test proves
			// nothing.
			require.NotEqual(t, token, spelling.Token)
			parsed, err := jose.ParseSigned(spelling.Token)
			if spelling.ShouldFail {
				require.Error(t, err, "spelling %q should fail", name)
				return
			}
			require.NoError(t, err)
			var claims map[string]any
			require.NoError(t, parsed.Claims(key.Public(), &claims))
			require.Equal(t, "instance-1", claims["sub"])

			got, err := TokenID(spelling.Token)
			require.NoError(t, err)
			assert.Equal(t, want, got, "equivalent token spelling must not yield a new reuse key")
		})
	}

	t.Run("distinct tokens differ", func(t *testing.T) {
		other, _ := signedTestToken(t)
		got, err := TokenID(other)
		require.NoError(t, err)
		assert.NotEqual(t, want, got)
	})

	t.Run("errors", func(t *testing.T) {
		for name, tok := range map[string]string{
			"empty":          "",
			"two parts":      "aGVhZGVy.cGF5bG9hZA",
			"four parts":     "aGVhZGVy.cGF5bG9hZA.c2ln.c2ln",
			"invalid base64": "aGVhZGVy.cGF5bG9hZA.!!!",
		} {
			t.Run(name, func(t *testing.T) {
				_, err := TokenID(tok)
				assert.Error(t, err)
			})
		}
	})
}

// assertStableTokenID checks that every equivalent spelling of token yields the
// same one-time-use key, which is what makes the reuse check in
// Authority.UseToken effective.
func assertStableTokenID(t *testing.T, p Interface, token string) {
	t.Helper()
	want, err := p.GetTokenID(token)
	require.NoError(t, err)
	require.NotEmpty(t, want)

	for spelling, alt := range equivalentSpellings(t, token) {
		got, err := p.GetTokenID(alt.Token)
		if alt.ShouldFail {
			require.Error(t, err, "spelling %q should fail", spelling)
			continue
		}

		require.NoError(t, err, "spelling %q must still be accepted", spelling)
		assert.Equal(t, want, got, "spelling %q must not yield a new reuse key", spelling)
	}
}

func TestGCP_GetTokenID_disableTrustOnFirstUse(t *testing.T) {
	token, _ := signedTestToken(t)
	assertStableTokenID(t, &GCP{Name: "gcp", DisableTrustOnFirstUse: true}, token)
}

func TestAWS_GetTokenID_disableTrustOnFirstUse(t *testing.T) {
	p, srv, err := generateAWSWithServer()
	require.NoError(t, err)
	defer srv.Close()
	p.DisableTrustOnFirstUse = true

	token, err := p.GetIdentityToken("foo.local", "https://ca.smallstep.com")
	require.NoError(t, err)

	assertStableTokenID(t, p, token)
}
