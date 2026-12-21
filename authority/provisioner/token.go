package provisioner

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"

	"github.com/pkg/errors"
)

// TokenID returns an identifier for the given JWS, derived from the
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
//
// The parser also accepts the flattened and general JSON serialization of the
// same token, so those are converted to the compact form first.
func TokenID(token string) (string, error) {
	canonical, err := canonicalizeToken(token)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return strings.ToLower(hex.EncodeToString(sum[:])), nil
}

// canonicalizeToken rewrites a JWS into the single spelling that the JOSE
// parser and verifier operate on: compact serialization, no whitespace, and
// every segment encoded with canonical, unpadded base64url.
func canonicalizeToken(token string) (string, error) {
	token = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, token)

	if strings.HasPrefix(token, "{") {
		var err error
		if token, err = jsonToCompact(token); err != nil {
			return "", err
		}
	}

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

// jsonToCompact converts a JWS in the flattened or general JSON serialization
// to the compact serialization.
//
// It must select the same protected header, payload and signature as
// go.step.sm/crypto/jose.ParseSigned does when it converts JSON tokens before
// verification. If the two disagreed, a token could be verified on one set of
// segments and get its reuse key from another set chosen by the client. Keep
// it in sync with jsonToCompact in go.step.sm/crypto/jose/types.go.
func jsonToCompact(s string) (string, error) {
	type rawSignature struct {
		Protected string          `json:"protected"`
		Header    json.RawMessage `json:"header"`
		Signature string          `json:"signature"`
	}
	var v struct {
		Payload    *string        `json:"payload"`
		Signatures []rawSignature `json:"signatures"`
		rawSignature
	}
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return "", errors.Wrap(err, "failed parsing token")
	}

	sig := v.rawSignature
	switch {
	case len(v.Signatures) == 1:
		sig = v.Signatures[0]
	case len(v.Signatures) > 1:
		return "", errors.New("failed parsing token: too many signatures")
	}
	if v.Payload == nil {
		return "", errors.New("failed parsing token: missing payload")
	}
	if sig.Protected == "" || (len(sig.Header) > 0 && string(sig.Header) != "null") {
		return "", errors.New("failed parsing token: JWT requires a protected header and no unprotected header")
	}

	return sig.Protected + "." + *v.Payload + "." + sig.Signature, nil
}
