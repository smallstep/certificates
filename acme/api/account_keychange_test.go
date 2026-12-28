package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/jose"

	"github.com/smallstep/certificates/acme"
	acmenosql "github.com/smallstep/certificates/acme/db/nosql"
)

// keyChangerDB is an acme.DB that supports account key rollover.
type keyChangerDB struct {
	*acme.MockDB
	changeAccountKey func(ctx context.Context, acc *acme.Account, newKey *jose.JSONWebKey) error
}

func (db *keyChangerDB) ChangeAccountKey(ctx context.Context, acc *acme.Account, newKey *jose.JSONWebKey) error {
	return db.changeAccountKey(ctx, acc, newKey)
}

// signKeyChange returns the inner JWS of a key-change request, in flattened
// JSON serialization, signed by key with its public key as the "jwk" header.
func signKeyChange(t *testing.T, key *jose.JSONWebKey, url string, payload any) []byte {
	t.Helper()
	b, err := json.Marshal(payload)
	require.NoError(t, err)
	opts := new(jose.SignerOptions).WithHeader("url", url)
	opts.EmbedJWK = true
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Algorithm), Key: key.Key}, opts)
	require.NoError(t, err)
	jws, err := signer.Sign(b)
	require.NoError(t, err)
	return []byte(jws.FullSerialize())
}

// rawKeyChange returns a flattened JSON JWS with the given protected header
// and payload, and a bogus signature.
func rawKeyChange(t *testing.T, protected map[string]any, payload any) []byte {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	b, err := json.Marshal(map[string]string{
		"protected": enc(protected),
		"payload":   enc(payload),
		"signature": base64.RawURLEncoding.EncodeToString([]byte("bogus")),
	})
	require.NoError(t, err)
	return b
}

func generateJWK(t *testing.T) *jose.JSONWebKey {
	t.Helper()
	jwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)
	return jwk
}

func publicJWK(jwk *jose.JSONWebKey) *jose.JSONWebKey {
	pub := jwk.Public()
	return &pub
}

func TestKeyChange(t *testing.T) {
	prov := newProv()
	linker := acme.NewLinker("test.ca.smallstep.com", "acme")
	baseCtx := acme.NewProvisionerContext(context.Background(), prov)
	accURL := linker.GetLink(baseCtx, acme.AccountLinkType, "accID")
	otherURL := linker.GetLink(baseCtx, acme.AccountLinkType, "otherID")
	keyChangeURL := linker.GetLink(baseCtx, acme.KeyChangeLinkType)

	oldKey := publicJWK(generateJWK(t))
	newKey := generateJWK(t)
	newKID, err := acme.KeyToID(newKey)
	require.NoError(t, err)

	newAccount := func() *acme.Account {
		return &acme.Account{ID: "accID", Key: oldKey, Status: acme.StatusValid}
	}
	okPayload := keyChangeRequest{Account: accURL, OldKey: oldKey}
	okBody := signKeyChange(t, newKey, keyChangeURL, okPayload)

	type test struct {
		db         acme.DB
		body       []byte
		statusCode int
		errType    acme.ProblemType
		location   string
	}
	noChange := func(t *testing.T) acme.DB {
		return &keyChangerDB{
			MockDB: &acme.MockDB{},
			changeAccountKey: func(context.Context, *acme.Account, *jose.JSONWebKey) error {
				t.Error("unexpected call to ChangeAccountKey")
				return nil
			},
		}
	}
	tests := map[string]func(t *testing.T) test{
		"ok": func(t *testing.T) test {
			return test{
				db: &keyChangerDB{
					MockDB: &acme.MockDB{},
					changeAccountKey: func(_ context.Context, acc *acme.Account, key *jose.JSONWebKey) error {
						assert.Equal(t, "accID", acc.ID)
						kid, err := acme.KeyToID(key)
						require.NoError(t, err)
						assert.Equal(t, newKID, kid)
						assert.True(t, key.IsPublic(), "private key passed to ChangeAccountKey")
						acc.Key = key
						return nil
					},
				},
				body:       okBody,
				statusCode: 200,
				location:   accURL,
			}
		},
		"fail/not-implemented": func(t *testing.T) test {
			return test{
				db:         &acme.MockDB{},
				body:       okBody,
				statusCode: 501,
				errType:    acme.ErrorNotImplementedType,
			}
		},
		"fail/not-a-jws": func(t *testing.T) test {
			return test{
				db:         noChange(t),
				body:       []byte(`{"account":"foo"}`),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/unsuitable-algorithm": func(t *testing.T) test {
			return test{
				db: noChange(t),
				body: rawKeyChange(t, map[string]any{
					"alg": "HS256", "jwk": publicJWK(newKey), "url": keyChangeURL,
				}, okPayload),
				statusCode: 400,
				errType:    acme.ErrorBadSignatureAlgorithmType,
			}
		},
		"fail/missing-jwk": func(t *testing.T) test {
			return test{
				db: noChange(t),
				body: rawKeyChange(t, map[string]any{
					"alg": "ES256", "kid": accURL, "url": keyChangeURL,
				}, okPayload),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/nonce": func(t *testing.T) test {
			return test{
				db: noChange(t),
				body: rawKeyChange(t, map[string]any{
					"alg": "ES256", "jwk": publicJWK(newKey), "url": keyChangeURL, "nonce": "abc",
				}, okPayload),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/bad-signature": func(t *testing.T) test {
			return test{
				db: noChange(t),
				body: rawKeyChange(t, map[string]any{
					"alg": "ES256", "jwk": publicJWK(newKey), "url": keyChangeURL,
				}, okPayload),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/payload-not-json": func(t *testing.T) test {
			return test{
				db:         noChange(t),
				body:       signKeyChange(t, newKey, keyChangeURL, "foo"),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/url-mismatch": func(t *testing.T) test {
			return test{
				db:         noChange(t),
				body:       signKeyChange(t, newKey, accURL, okPayload),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/account-mismatch": func(t *testing.T) test {
			return test{
				db:         noChange(t),
				body:       signKeyChange(t, newKey, keyChangeURL, keyChangeRequest{Account: otherURL, OldKey: oldKey}),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/old-key-mismatch": func(t *testing.T) test {
			return test{
				db: noChange(t),
				body: signKeyChange(t, newKey, keyChangeURL, keyChangeRequest{
					Account: accURL, OldKey: publicJWK(generateJWK(t)),
				}),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/missing-old-key": func(t *testing.T) test {
			return test{
				db:         noChange(t),
				body:       signKeyChange(t, newKey, keyChangeURL, keyChangeRequest{Account: accURL}),
				statusCode: 400,
				errType:    acme.ErrorMalformedType,
			}
		},
		"fail/key-in-use": func(t *testing.T) test {
			return test{
				db: &keyChangerDB{
					MockDB: &acme.MockDB{
						MockGetAccountByKeyID: func(_ context.Context, kid string) (*acme.Account, error) {
							assert.Equal(t, newKID, kid)
							return &acme.Account{ID: "otherID"}, nil
						},
					},
					changeAccountKey: func(context.Context, *acme.Account, *jose.JSONWebKey) error {
						return acme.ErrAccountKeyInUse
					},
				},
				body:       okBody,
				statusCode: 409,
				errType:    acme.ErrorMalformedType,
				location:   otherURL,
			}
		},
		"fail/db-error": func(t *testing.T) test {
			return test{
				db: &keyChangerDB{
					MockDB: &acme.MockDB{},
					changeAccountKey: func(context.Context, *acme.Account, *jose.JSONWebKey) error {
						return errors.New("force")
					},
				},
				body:       okBody,
				statusCode: 500,
				errType:    acme.ErrorServerInternalType,
			}
		},
	}
	for name, run := range tests {
		t.Run(name, func(t *testing.T) {
			tc := run(t)
			outer := &jose.JSONWebSignature{
				Signatures: []jose.Signature{{
					Protected: jose.Header{
						Algorithm:    jose.ES256,
						KeyID:        accURL,
						ExtraHeaders: map[jose.HeaderKey]any{"url": keyChangeURL},
					},
				}},
			}
			acc := newAccount()
			ctx := acme.NewContext(baseCtx, tc.db, nil, linker, nil)
			ctx = context.WithValue(ctx, accContextKey, acc)
			ctx = context.WithValue(ctx, jwsContextKey, outer)
			ctx = context.WithValue(ctx, payloadContextKey, &payloadInfo{value: tc.body})
			req := httptest.NewRequest("POST", keyChangeURL, http.NoBody).WithContext(ctx)
			w := httptest.NewRecorder()

			KeyChange(w, req)

			res := w.Result()
			defer res.Body.Close()
			assert.Equal(t, tc.statusCode, res.StatusCode, w.Body.String())
			if tc.location != "" {
				assert.Equal(t, tc.location, res.Header.Get("Location"))
			}
			if tc.statusCode >= 400 {
				var ae acme.Error
				require.NoError(t, json.NewDecoder(res.Body).Decode(&ae))
				assert.Equal(t, acme.NewError(tc.errType, "").Type, ae.Type)
				assert.Equal(t, oldKey, acc.Key)
				return
			}
			var got acme.Account
			require.NoError(t, json.NewDecoder(res.Body).Decode(&got))
			assert.Equal(t, acme.StatusValid, got.Status)
		})
	}
}

// TestKeyChange_rollover runs key-change requests through the JWS middleware
// and a real database, and checks which key the account accepts afterwards.
func TestKeyChange_rollover(t *testing.T) {
	ndb, err := nosql.New("badgerv2", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { ndb.Close() })
	db, err := acmenosql.New(ndb)
	require.NoError(t, err)

	prov := newProv()
	linker := acme.NewLinker("test.ca.smallstep.com", "acme")
	baseCtx := acme.NewContext(acme.NewProvisionerContext(context.Background(), prov), db, nil, linker, nil)
	keyChangeURL := linker.GetLink(baseCtx, acme.KeyChangeLinkType)

	oldKey, newKey := generateJWK(t), generateJWK(t)
	acc := &acme.Account{
		Key:             publicJWK(oldKey),
		Status:          acme.StatusValid,
		LocationPrefix:  linker.GetLink(baseCtx, acme.AccountLinkType, ""),
		ProvisionerID:   prov.GetID(),
		ProvisionerName: prov.GetName(),
	}
	require.NoError(t, db.CreateAccount(baseCtx, acc))
	accURL := acc.GetLocation()

	// post sends a request signed by key, identifying the account by kid.
	post := func(t *testing.T, key *jose.JSONWebKey, url string, payload []byte) *httptest.ResponseRecorder {
		t.Helper()
		nonce, err := db.CreateNonce(baseCtx)
		require.NoError(t, err)
		opts := new(jose.SignerOptions).
			WithHeader("kid", accURL).
			WithHeader("nonce", string(nonce)).
			WithHeader("url", url)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key.Key}, opts)
		require.NoError(t, err)
		jws, err := signer.Sign(payload)
		require.NoError(t, err)

		// Flattened JSON serialization; FullSerialize omits an empty payload.
		compact, err := jws.CompactSerialize()
		require.NoError(t, err)
		parts := strings.Split(compact, ".")
		b, err := json.Marshal(map[string]string{"protected": parts[0], "payload": parts[1], "signature": parts[2]})
		require.NoError(t, err)

		req := httptest.NewRequest("POST", url, bytes.NewReader(b)).WithContext(baseCtx)
		w := httptest.NewRecorder()
		handler := func(w http.ResponseWriter, r *http.Request) {
			if url == keyChangeURL {
				KeyChange(w, r)
			} else {
				GetOrUpdateAccount(w, r)
			}
		}
		parseJWS(validateJWS(lookupJWK(verifyAndExtractJWSPayload(handler))))(w, req)
		return w
	}

	// The account is used with its current key.
	w := post(t, oldKey, accURL, nil)
	require.Equal(t, 200, w.Code, w.Body.String())

	// The key-change request must be signed by the current key.
	body := signKeyChange(t, newKey, keyChangeURL, keyChangeRequest{Account: accURL, OldKey: publicJWK(oldKey)})
	w = post(t, newKey, keyChangeURL, body)
	require.Equal(t, 400, w.Code, w.Body.String())

	w = post(t, oldKey, keyChangeURL, body)
	require.Equal(t, 200, w.Code, w.Body.String())
	assert.Equal(t, accURL, w.Header().Get("Location"))

	// Only the new key works now.
	w = post(t, oldKey, accURL, nil)
	assert.Equal(t, 400, w.Code, w.Body.String())
	w = post(t, newKey, accURL, nil)
	assert.Equal(t, 200, w.Code, w.Body.String())

	// Replaying the key change with the new key is rejected: the old key in
	// it is no longer the key of the account.
	w = post(t, newKey, keyChangeURL, body)
	assert.Equal(t, 400, w.Code, w.Body.String())
}
