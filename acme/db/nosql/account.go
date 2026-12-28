package nosql

import (
	"context"
	"encoding/json"
	"time"

	"github.com/pkg/errors"
	"github.com/smallstep/certificates/acme"
	nosqlDB "github.com/smallstep/nosql"
	"go.step.sm/crypto/jose"
)

// dbAccount represents an ACME account.
type dbAccount struct {
	ID              string           `json:"id"`
	Key             *jose.JSONWebKey `json:"key"`
	Contact         []string         `json:"contact,omitempty"`
	Status          acme.Status      `json:"status"`
	LocationPrefix  string           `json:"locationPrefix"`
	ProvisionerID   string           `json:"provisionerID,omitempty"`
	ProvisionerName string           `json:"provisionerName"`
	CreatedAt       time.Time        `json:"createdAt"`
	DeactivatedAt   time.Time        `json:"deactivatedAt"`
}

func (dba *dbAccount) clone() *dbAccount {
	nu := *dba
	return &nu
}

func (db *DB) getAccountIDByKeyID(_ context.Context, kid string) (string, error) {
	id, err := db.db.Get(accountByKeyIDTable, []byte(kid))
	if err != nil {
		if nosqlDB.IsErrNotFound(err) {
			return "", acme.ErrNotFound
		}
		return "", errors.Wrapf(err, "error loading key-account index for key %s", kid)
	}
	return string(id), nil
}

// getDBAccount retrieves and unmarshals dbAccount.
func (db *DB) getDBAccount(_ context.Context, id string) (*dbAccount, error) {
	data, err := db.db.Get(accountTable, []byte(id))
	if err != nil {
		if nosqlDB.IsErrNotFound(err) {
			return nil, acme.ErrNotFound
		}
		return nil, errors.Wrapf(err, "error loading account %s", id)
	}

	dbacc := new(dbAccount)
	if err = json.Unmarshal(data, dbacc); err != nil {
		return nil, errors.Wrapf(err, "error unmarshaling account %s into dbAccount", id)
	}
	return dbacc, nil
}

// GetAccount retrieves an ACME account by ID.
func (db *DB) GetAccount(ctx context.Context, id string) (*acme.Account, error) {
	dbacc, err := db.getDBAccount(ctx, id)
	if err != nil {
		return nil, err
	}

	return &acme.Account{
		Status:          dbacc.Status,
		Contact:         dbacc.Contact,
		Key:             dbacc.Key,
		ID:              dbacc.ID,
		LocationPrefix:  dbacc.LocationPrefix,
		ProvisionerID:   dbacc.ProvisionerID,
		ProvisionerName: dbacc.ProvisionerName,
	}, nil
}

// GetAccountByKeyID retrieves an ACME account by KeyID (thumbprint of the Account Key -- JWK).
func (db *DB) GetAccountByKeyID(ctx context.Context, kid string) (*acme.Account, error) {
	id, err := db.getAccountIDByKeyID(ctx, kid)
	if err != nil {
		return nil, err
	}
	acc, err := db.GetAccount(ctx, id)
	if err != nil {
		return nil, err
	}
	// The index may still hold an entry for a key the account no longer has,
	// if removing it after a key change failed.
	if akid, err := acme.KeyToID(acc.Key); err != nil || akid != kid {
		return nil, acme.ErrNotFound
	}
	return acc, nil
}

// CreateAccount implements the AcmeDB.CreateAccount interface.
func (db *DB) CreateAccount(ctx context.Context, acc *acme.Account) error {
	var err error
	acc.ID, err = randID()
	if err != nil {
		return err
	}

	dba := &dbAccount{
		ID:              acc.ID,
		Key:             acc.Key,
		Contact:         acc.Contact,
		Status:          acc.Status,
		CreatedAt:       clock.Now(),
		LocationPrefix:  acc.LocationPrefix,
		ProvisionerID:   acc.ProvisionerID,
		ProvisionerName: acc.ProvisionerName,
	}

	kid, err := acme.KeyToID(dba.Key)
	if err != nil {
		return err
	}
	kidB := []byte(kid)

	// Set the jwkID -> acme account ID index
	_, swapped, err := db.db.CmpAndSwap(accountByKeyIDTable, kidB, nil, []byte(acc.ID))
	switch {
	case err != nil:
		return errors.Wrap(err, "error storing keyID to accountID index")
	case !swapped:
		return errors.Errorf("key-id to account-id index already exists")
	default:
		if err = db.save(ctx, acc.ID, dba, nil, "account", accountTable); err != nil {
			db.db.Del(accountByKeyIDTable, kidB)
			return err
		}
		return nil
	}
}

// UpdateAccount implements the AcmeDB.UpdateAccount interface.
func (db *DB) UpdateAccount(ctx context.Context, acc *acme.Account) error {
	old, err := db.getDBAccount(ctx, acc.ID)
	if err != nil {
		return err
	}

	nu := old.clone()
	nu.Contact = acc.Contact
	nu.Status = acc.Status

	// If the status has changed to 'deactivated', then set deactivatedAt timestamp.
	if acc.Status == acme.StatusDeactivated && old.Status != acme.StatusDeactivated {
		nu.DeactivatedAt = clock.Now()
	}

	return db.save(ctx, old.ID, nu, old, "account", accountTable)
}

// ChangeAccountKey implements the acme.KeyChangerDB interface.
//
// The new key is claimed in the key-account index first, then the account
// is updated, and finally the entry of the old key is removed. The account
// update is the commit point: if it fails, the claim is released.
func (db *DB) ChangeAccountKey(ctx context.Context, acc *acme.Account, newKey *jose.JSONWebKey) error {
	old, err := db.getDBAccount(ctx, acc.ID)
	if err != nil {
		return err
	}
	oldKID, err := acme.KeyToID(old.Key)
	if err != nil {
		return err
	}
	accKID, err := acme.KeyToID(acc.Key)
	if err != nil {
		return err
	}
	if accKID != oldKID {
		return errors.Errorf("key of account %s has changed", acc.ID)
	}
	newKID, err := acme.KeyToID(newKey)
	if err != nil {
		return err
	}
	if newKID == oldKID {
		return acme.ErrAccountKeyInUse
	}

	newKIDB := []byte(newKID)
	if err := db.claimKeyID(ctx, newKIDB, acc.ID); err != nil {
		return err
	}

	nu := old.clone()
	nu.Key = newKey
	if err := db.save(ctx, old.ID, nu, old, "account", accountTable); err != nil {
		db.db.Del(accountByKeyIDTable, newKIDB)
		return err
	}
	acc.Key = newKey

	// The change is committed. GetAccountByKeyID ignores the entry of the old
	// key if removing it fails.
	db.db.Del(accountByKeyIDTable, []byte(oldKID))
	return nil
}

// claimKeyID points the key-account index entry for kid to the account. An
// entry left behind for a key that its account no longer has is taken over.
func (db *DB) claimKeyID(ctx context.Context, kid []byte, accID string) error {
	cur, swapped, err := db.db.CmpAndSwap(accountByKeyIDTable, kid, nil, []byte(accID))
	switch {
	case err != nil:
		return errors.Wrap(err, "error storing keyID to accountID index")
	case swapped, string(cur) == accID:
		return nil
	}

	_, err = db.GetAccountByKeyID(ctx, string(kid))
	switch {
	case err == nil:
		return acme.ErrAccountKeyInUse
	case !acme.IsErrNotFound(err):
		return err
	}
	_, swapped, err = db.db.CmpAndSwap(accountByKeyIDTable, kid, cur, []byte(accID))
	switch {
	case err != nil:
		return errors.Wrap(err, "error storing keyID to accountID index")
	case !swapped:
		return acme.ErrAccountKeyInUse
	}
	return nil
}
