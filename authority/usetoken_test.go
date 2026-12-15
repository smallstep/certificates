package authority

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/jose"

	"github.com/smallstep/certificates/api/render"
	"github.com/smallstep/certificates/authority/provisioner"
	"github.com/smallstep/certificates/db"
)

// jsonSpellings returns the compact token and its flattened and general JWS
// JSON serializations, which the JOSE parser accepts as the same token.
func jsonSpellings(t *testing.T, claims any) []string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		new(jose.SignerOptions).WithType("JWT"))
	require.NoError(t, err)
	token, err := jose.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	spellings := []string{
		token,
		fmt.Sprintf(`{"protected":%q,"payload":%q,"signature":%q}`, parts[0], parts[1], parts[2]),
		fmt.Sprintf(`{"payload":%q,"signatures":[{"protected":%q,"signature":%q}]}`, parts[1], parts[0], parts[2]),
	}
	for _, s := range spellings {
		_, err := jose.ParseSigned(s)
		require.NoError(t, err, "spelling %q must be accepted by the parser", s)
	}
	return spellings
}

// memoryTokenDB returns an AuthDB that records used tokens in memory.
func memoryTokenDB() (*db.MockAuthDB, map[string]string) {
	used := map[string]string{}
	return &db.MockAuthDB{
		MUseToken: func(id, tok string) (bool, error) {
			if _, ok := used[id]; ok {
				return false, nil
			}
			used[id] = tok
			return true, nil
		},
	}, used
}

func TestAuthority_UseToken_equivalentSpellings(t *testing.T) {
	claims := map[string]any{"sub": "instance-1", "iss": "https://accounts.google.com"}
	withNonce := map[string]any{"sub": "user-1", "iss": "https://idp.example.com", "nonce": "8f4e2c"}
	errUnexpected := errors.New("cannot parse token")

	tests := []struct {
		name    string
		prov    provisioner.Interface
		claims  map[string]any
		wantKey string
	}{
		{"GCP without trust on first use", &provisioner.GCP{Name: "gcp", DisableTrustOnFirstUse: true}, claims, ""},
		{"OIDC token without nonce", &provisioner.OIDC{Name: "oidc"}, claims, ""},
		// The nonce is a signed claim, so it is the same for every spelling.
		{"OIDC token with nonce", &provisioner.OIDC{Name: "oidc"}, withNonce, "8f4e2c"},
		{"unexpected GetTokenID error", &provisioner.MockProvisioner{Merr: errUnexpected}, claims, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := testAuthority(t)
			mockDB, used := memoryTokenDB()
			a.db = mockDB
			ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.SignMethod)

			spellings := jsonSpellings(t, tt.claims)
			require.NoError(t, a.UseToken(ctx, spellings[0], tt.prov))
			for _, s := range spellings[1:] {
				err := a.UseToken(ctx, s, tt.prov)
				require.Error(t, err, "spelling %q must not get a new reuse key", s)
				var sc render.StatusCodedError
				require.ErrorAs(t, err, &sc)
				assert.Equal(t, http.StatusUnauthorized, sc.StatusCode())
				assert.Contains(t, err.Error(), "token already used")
			}
			assert.Len(t, used, 1)
			if tt.wantKey != "" {
				assert.Contains(t, used, tt.wantKey)
			}
		})
	}
}

func TestAuthority_UseToken_getTokenIDErrors(t *testing.T) {
	token := jsonSpellings(t, map[string]any{"sub": "instance-1"})[0]
	signCtx := provisioner.NewContextWithMethod(context.Background(), provisioner.SignMethod)
	renewCtx := provisioner.NewContextWithMethod(context.Background(), provisioner.RenewMethod)

	tests := []struct {
		name     string
		ctx      context.Context
		token    string
		err      error
		wantCode int
		wantUsed int
	}{
		{"allow token reuse", signCtx, token, provisioner.ErrAllowTokenReuse, 0, 0},
		{"not implemented", signCtx, token, provisioner.ErrNotImplemented, 0, 0},
		{"token flow not supported on renew", renewCtx, token, provisioner.ErrTokenFlowNotSupported, 0, 0},
		{"token flow not supported on sign", signCtx, token, provisioner.ErrTokenFlowNotSupported, http.StatusBadRequest, 0},
		{"unexpected error falls back to token hash", signCtx, token, errors.New("cannot parse token"), 0, 1},
		{"unexpected error with malformed token", signCtx, "not.a-token", errors.New("cannot parse token"), http.StatusUnauthorized, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := testAuthority(t)
			mockDB, used := memoryTokenDB()
			a.db = mockDB

			err := a.UseToken(tt.ctx, tt.token, &provisioner.MockProvisioner{Merr: tt.err})
			if tt.wantCode == 0 {
				require.NoError(t, err)
			} else {
				var sc render.StatusCodedError
				require.ErrorAs(t, err, &sc)
				assert.Equal(t, tt.wantCode, sc.StatusCode())
			}
			assert.Len(t, used, tt.wantUsed)
		})
	}
}
