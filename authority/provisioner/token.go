package provisioner

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"unicode"

	"github.com/pkg/errors"
)

// TokenID returns an identifier for the given compact JWS, derived from the
// token's decoded contents instead of from its raw text. It is used as the key
// that protects against token reuse.
//
// The JOSE parser accepts several spellings of the same token: it strips
// whitespace before parsing, trims base64 padding, and uses Go's non-strict
// base64url decoder, which ignores the unused bits in a segment's final
// character. Signature verification runs on the decoded bytes, so every one of
// those spellings verifies identically. Hashing the raw text would therefore
// let a single signed token produce an unbounded number of distinct reuse keys,
// defeating the one-time-use check in Authority.UseToken.
func TokenID(token string) (string, error) {
	canonical, err := canonicalizeToken(token)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return strings.ToLower(hex.EncodeToString(sum[:])), nil
}

// canonicalizeToken rewrites a compact JWS into the single spelling that the
// JOSE parser and verifier operate on: no whitespace, and every segment encoded
// with canonical, unpadded base64url.
func canonicalizeToken(token string) (string, error) {
	token = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, token)

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("failed parsing token: compact JWS format must have three parts")
	}
	for i, part := range parts {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
		if err != nil {
			return "", errors.Wrap(err, "failed parsing token")
		}
		parts[i] = base64.RawURLEncoding.EncodeToString(b)
	}

	return strings.Join(parts, "."), nil
}
