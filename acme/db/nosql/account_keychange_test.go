package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/smallstep/certificates/acme"
	certificatesdb "github.com/smallstep/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/jose"
)

var _ acme.KeyChangerDB = (*DB)(nil)

func newTestDB(t *testing.T) *DB {
	t.Helper()
	ndb, err := nosql.New("badgerv2", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { ndb.Close() })
	d, err := New(ndb)
	require.NoError(t, err)
	return d
}

func newTestJWK(t *testing.T) *jose.JSONWebKey {
	t.Helper()
	jwk, err := jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0)
	require.NoError(t, err)
	pub := jwk.Public()
	return &pub
}

func keyID(t *testing.T, jwk *jose.JSONWebKey) string {
	t.Helper()
	kid, err := acme.KeyToID(jwk)
	require.NoError(t, err)
	return kid
}

func createTestAccount(t *testing.T, d *DB) *acme.Account {
	t.Helper()
	acc := &acme.Account{
		Key:     newTestJWK(t),
		Contact: []string{"mailto:foo@example.com"},
		Status:  acme.StatusValid,
	}
	require.NoError(t, d.CreateAccount(context.Background(), acc))
	return acc
}

func TestDB_ChangeAccountKey(t *testing.T) {
	ctx := context.Background()

	t.Run("ok", func(t *testing.T) {
		d := newTestDB(t)
		acc := createTestAccount(t, d)
		oldKey, newKey := acc.Key, newTestJWK(t)

		require.NoError(t, d.ChangeAccountKey(ctx, acc, newKey))
		assert.Equal(t, newKey, acc.Key)

		got, err := d.GetAccountByKeyID(ctx, keyID(t, newKey))
		require.NoError(t, err)
		assert.Equal(t, acc.ID, got.ID)
		assert.Equal(t, keyID(t, newKey), keyID(t, got.Key))
		assert.Equal(t, acc.Contact, got.Contact)

		_, err = d.GetAccountByKeyID(ctx, keyID(t, oldKey))
		assert.True(t, acme.IsErrNotFound(err), "old key still resolves: %v", err)

		// The old key is free to be used by a new account.
		assert.NoError(t, d.CreateAccount(ctx, &acme.Account{Key: oldKey, Status: acme.StatusValid}))
	})

	t.Run("ok/back-to-previous-key", func(t *testing.T) {
		d := newTestDB(t)
		acc := createTestAccount(t, d)
		oldKey := acc.Key

		require.NoError(t, d.ChangeAccountKey(ctx, acc, newTestJWK(t)))
		require.NoError(t, d.ChangeAccountKey(ctx, acc, oldKey))

		got, err := d.GetAccountByKeyID(ctx, keyID(t, oldKey))
		require.NoError(t, err)
		assert.Equal(t, acc.ID, got.ID)
	})

	t.Run("ok/takes-over-stale-index-entry", func(t *testing.T) {
		d := newTestDB(t)
		acc := createTestAccount(t, d)
		other := createTestAccount(t, d)

		// An index entry for a key that the other account no longer has.
		newKey := newTestJWK(t)
		require.NoError(t, d.db.Set(accountByKeyIDTable, []byte(keyID(t, newKey)), []byte(other.ID)))

		require.NoError(t, d.ChangeAccountKey(ctx, acc, newKey))
		got, err := d.GetAccountByKeyID(ctx, keyID(t, newKey))
		require.NoError(t, err)
		assert.Equal(t, acc.ID, got.ID)
	})

	t.Run("fail/key-in-use-by-other-account", func(t *testing.T) {
		d := newTestDB(t)
		acc := createTestAccount(t, d)
		other := createTestAccount(t, d)
		oldKey := acc.Key

		err := d.ChangeAccountKey(ctx, acc, other.Key)
		assert.ErrorIs(t, err, acme.ErrAccountKeyInUse)
		assert.Equal(t, oldKey, acc.Key)

		// Nothing changed.
		got, err := d.GetAccountByKeyID(ctx, keyID(t, oldKey))
		require.NoError(t, err)
		assert.Equal(t, acc.ID, got.ID)
		got, err = d.GetAccountByKeyID(ctx, keyID(t, other.Key))
		require.NoError(t, err)
		assert.Equal(t, other.ID, got.ID)
	})

	t.Run("fail/same-key", func(t *testing.T) {
		d := newTestDB(t)
		acc := createTestAccount(t, d)

		err := d.ChangeAccountKey(ctx, acc, acc.Key)
		assert.ErrorIs(t, err, acme.ErrAccountKeyInUse)

		got, err := d.GetAccountByKeyID(ctx, keyID(t, acc.Key))
		require.NoError(t, err)
		assert.Equal(t, acc.ID, got.ID)
	})

	t.Run("fail/stale-old-key", func(t *testing.T) {
		d := newTestDB(t)
		acc := createTestAccount(t, d)
		stale := *acc

		// A concurrent rollover changed the key after acc was loaded.
		require.NoError(t, d.ChangeAccountKey(ctx, acc, newTestJWK(t)))

		newKey := newTestJWK(t)
		assert.Error(t, d.ChangeAccountKey(ctx, &stale, newKey))
		_, err := d.GetAccountByKeyID(ctx, keyID(t, newKey))
		assert.True(t, acme.IsErrNotFound(err), "new key resolves: %v", err)
	})

	t.Run("fail/account-not-found", func(t *testing.T) {
		d := newTestDB(t)
		acc := &acme.Account{ID: "missing", Key: newTestJWK(t)}
		err := d.ChangeAccountKey(ctx, acc, newTestJWK(t))
		assert.True(t, acme.IsErrNotFound(err), "unexpected error: %v", err)
	})

	t.Run("fail/account-update-error-releases-new-key", func(t *testing.T) {
		oldKey, newKey := newTestJWK(t), newTestJWK(t)
		dbacc := &dbAccount{ID: "accID", Key: oldKey, Status: acme.StatusValid}
		b, err := json.Marshal(dbacc)
		require.NoError(t, err)

		var deleted []string
		d := &DB{db: &certificatesdb.MockNoSQLDB{
			MGet: func(bucket, key []byte) ([]byte, error) {
				return b, nil
			},
			MCmpAndSwap: func(bucket, key, old, nu []byte) ([]byte, bool, error) {
				if bytes.Equal(bucket, accountTable) {
					return nil, false, errors.New("force")
				}
				return nu, true, nil
			},
			MDel: func(bucket, key []byte) error {
				assert.Equal(t, string(accountByKeyIDTable), string(bucket))
				deleted = append(deleted, string(key))
				return nil
			},
		}}

		acc := &acme.Account{ID: "accID", Key: oldKey}
		assert.Error(t, d.ChangeAccountKey(ctx, acc, newKey))
		assert.Equal(t, []string{keyID(t, newKey)}, deleted)
		assert.Equal(t, oldKey, acc.Key)
	})
}

func TestDB_GetAccountByKeyID_staleIndex(t *testing.T) {
	ctx := context.Background()
	d := newTestDB(t)
	acc := createTestAccount(t, d)

	// An index entry left behind for a key the account no longer has must
	// not resolve to the account.
	staleKey := newTestJWK(t)
	require.NoError(t, d.db.Set(accountByKeyIDTable, []byte(keyID(t, staleKey)), []byte(acc.ID)))

	_, err := d.GetAccountByKeyID(ctx, keyID(t, staleKey))
	assert.True(t, acme.IsErrNotFound(err), "stale index resolves: %v", err)
}
