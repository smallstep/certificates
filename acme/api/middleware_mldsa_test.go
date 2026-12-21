//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.step.sm/crypto/jose"

	"github.com/smallstep/certificates/acme"
)

func mldsaParams(t *testing.T, alg string) mldsa.Parameters {
	t.Helper()
	switch alg {
	case jose.MLDSA44:
		return mldsa.MLDSA44()
	case jose.MLDSA65:
		return mldsa.MLDSA65()
	case jose.MLDSA87:
		return mldsa.MLDSA87()
	}
	t.Fatalf("unknown ML-DSA algorithm %q", alg)
	return mldsa.Parameters{}
}

// signMLDSA returns a compact JWS over payload, signed with an ML-DSA key of
// the given parameter set, carrying the public key as its "jwk" header.
func signMLDSA(t *testing.T, alg, url string, payload []byte) (*jose.JSONWebSignature, *mldsa.PrivateKey) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsaParams(t, alg))
	if err != nil {
		t.Fatal(err)
	}
	opts := new(jose.SignerOptions).WithHeader("url", url).WithHeader("nonce", "nonce")
	opts.EmbedJWK = true
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := jose.ParseJWS(signed.FullSerialize())
	if err != nil {
		t.Fatalf("parse an %s JWS: %v", alg, err)
	}
	return jws, key
}

func TestValidateJWS_MLDSA(t *testing.T) {
	u := "https://ca.smallstep.com/acme/new-account"
	db := &acme.MockDB{
		MockDeleteNonce: func(context.Context, acme.Nonce) error { return nil },
	}
	run := func(t *testing.T, jws *jose.JSONWebSignature) *httptest.ResponseRecorder {
		t.Helper()
		ctx := newBaseContext(context.WithValue(context.Background(), jwsContextKey, jws), db)
		req := httptest.NewRequest("POST", u, http.NoBody).WithContext(ctx)
		w := httptest.NewRecorder()
		validateJWS(func(w http.ResponseWriter, r *http.Request) { w.Write(testBody) })(w, req)
		return w
	}

	for _, alg := range []string{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run("ok/"+alg, func(t *testing.T) {
			jws, _ := signMLDSA(t, alg, u, []byte("{}"))
			if w := run(t, jws); w.Code != 200 {
				t.Fatalf("an %s JWS: status %d: %s", alg, w.Code, w.Body)
			}
		})
	}

	t.Run("fail/parameter-set-mismatch", func(t *testing.T) {
		jws, _ := signMLDSA(t, jose.MLDSA44, u, []byte("{}"))
		jws.Signatures[0].Protected.Algorithm = jose.MLDSA87
		w := run(t, jws)
		if w.Code != 400 || !bytes.Contains(w.Body.Bytes(), []byte(`"type":"urn:ietf:params:acme:error:malformed"`)) {
			t.Fatalf("an ML-DSA-44 key under ML-DSA-87: status %d: %s", w.Code, w.Body)
		}
	})

	t.Run("fail/ecdsa-key-with-mldsa-alg", func(t *testing.T) {
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		jws := &jose.JSONWebSignature{Signatures: []jose.Signature{{Protected: jose.Header{
			Algorithm:    jose.MLDSA65,
			JSONWebKey:   &jose.JSONWebKey{Key: ec.Public()},
			ExtraHeaders: map[jose.HeaderKey]any{"url": u},
		}}}}
		w := run(t, jws)
		if w.Code != 400 || !bytes.Contains(w.Body.Bytes(), []byte(`"type":"urn:ietf:params:acme:error:malformed"`)) {
			t.Fatalf("an ECDSA key under ML-DSA-65: status %d: %s", w.Code, w.Body)
		}
	})
}

// The signature itself verifies, and an EAB binding's payload, the account's
// ML-DSA JWK, matches the account key by thumbprint (keysAreEqual).
func TestVerifyAndEAB_MLDSA(t *testing.T) {
	for _, alg := range []string{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run(alg, func(t *testing.T) {
			jws, key := signMLDSA(t, alg, "https://ca/acme/new-account", []byte(`{"termsOfServiceAgreed":true}`))
			jwk := jws.Signatures[0].Protected.JSONWebKey
			ctx := context.WithValue(context.Background(), jwsContextKey, jws)
			ctx = context.WithValue(ctx, jwkContextKey, jwk)
			req := httptest.NewRequest("POST", "https://ca/acme/new-account", http.NoBody).WithContext(ctx)
			w := httptest.NewRecorder()
			verifyAndExtractJWSPayload(func(w http.ResponseWriter, r *http.Request) {
				p, err := payloadFromContext(r.Context())
				if err != nil || string(p.value) != `{"termsOfServiceAgreed":true}` {
					t.Errorf("payload %v, %v", p, err)
				}
				w.Write(testBody)
			})(w, req)
			if w.Code != 200 {
				t.Fatalf("verify an %s JWS: status %d: %s", alg, w.Code, w.Body)
			}

			same := &jose.JSONWebKey{Key: key.PublicKey(), Algorithm: alg}
			if !keysAreEqual(jwk, same) {
				t.Error("keysAreEqual: an ML-DSA JWK does not equal itself")
			}
			other, _ := signMLDSA(t, alg, "https://ca/acme/new-account", []byte("{}"))
			if keysAreEqual(jwk, other.Signatures[0].Protected.JSONWebKey) {
				t.Error("keysAreEqual: two ML-DSA keys compare equal")
			}
		})
	}
}
