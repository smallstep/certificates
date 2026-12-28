package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
	"go.step.sm/crypto/jose"

	"github.com/smallstep/certificates/acme"
	"github.com/smallstep/certificates/api/render"
	"github.com/smallstep/certificates/logging"
)

// NewAccountRequest represents the payload for a new account request.
type NewAccountRequest struct {
	Contact                []string                `json:"contact"`
	OnlyReturnExisting     bool                    `json:"onlyReturnExisting"`
	TermsOfServiceAgreed   bool                    `json:"termsOfServiceAgreed"`
	ExternalAccountBinding *ExternalAccountBinding `json:"externalAccountBinding,omitempty"`
}

func validateContacts(cs []string) error {
	if slices.Contains(cs, "") {
		return acme.NewError(acme.ErrorMalformedType, "contact cannot be empty string")
	}
	return nil
}

// Validate validates a new-account request body.
func (n *NewAccountRequest) Validate() error {
	if n.OnlyReturnExisting && len(n.Contact) > 0 {
		return acme.NewError(acme.ErrorMalformedType, "incompatible input; onlyReturnExisting must be alone")
	}
	return validateContacts(n.Contact)
}

// UpdateAccountRequest represents an update-account request.
type UpdateAccountRequest struct {
	Contact []string    `json:"contact"`
	Status  acme.Status `json:"status"`
}

// Validate validates a update-account request body.
func (u *UpdateAccountRequest) Validate() error {
	switch {
	case len(u.Status) > 0 && len(u.Contact) > 0:
		return acme.NewError(acme.ErrorMalformedType, "incompatible input; contact and "+
			"status updates are mutually exclusive")
	case len(u.Contact) > 0:
		if err := validateContacts(u.Contact); err != nil {
			return err
		}
		return nil
	case len(u.Status) > 0:
		if u.Status != acme.StatusDeactivated {
			return acme.NewError(acme.ErrorMalformedType, "cannot update account "+
				"status to %s, only deactivated", u.Status)
		}
		return nil
	default:
		// According to the ACME spec (https://tools.ietf.org/html/rfc8555#section-7.3.2)
		// accountUpdate should ignore any fields not recognized by the server.
		return nil
	}
}

// getAccountLocationPath returns the current account URL location.
// Returned location will be of the form: https://<ca-url>/acme/<provisioner>/account/<accID>
func getAccountLocationPath(ctx context.Context, linker acme.Linker, accID string) string {
	return linker.GetLink(ctx, acme.AccountLinkType, accID)
}

// NewAccount is the handler resource for creating new ACME accounts.
func NewAccount(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	var nar NewAccountRequest
	if err := json.Unmarshal(payload.value, &nar); err != nil {
		render.Error(w, r, acme.WrapError(acme.ErrorMalformedType, err,
			"failed to unmarshal new-account request payload"))
		return
	}
	if err := nar.Validate(); err != nil {
		render.Error(w, r, err)
		return
	}

	prov, err := acmeProvisionerFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	httpStatus := http.StatusCreated
	acc, err := accountFromContext(ctx)
	if err != nil {
		var acmeErr *acme.Error
		if !errors.As(err, &acmeErr) || acmeErr.Status != http.StatusBadRequest {
			// Something went wrong ...
			render.Error(w, r, err)
			return
		}

		// Account does not exist //
		if nar.OnlyReturnExisting {
			render.Error(w, r, acme.NewError(acme.ErrorAccountDoesNotExistType,
				"account does not exist"))
			return
		}

		jwk, err := jwkFromContext(ctx)
		if err != nil {
			render.Error(w, r, err)
			return
		}

		eak, err := validateExternalAccountBinding(ctx, &nar)
		if err != nil {
			render.Error(w, r, err)
			return
		}

		acc = &acme.Account{
			Key:             jwk,
			Contact:         nar.Contact,
			Status:          acme.StatusValid,
			LocationPrefix:  getAccountLocationPath(ctx, linker, ""),
			ProvisionerID:   prov.ID,
			ProvisionerName: prov.Name,
		}
		if err := db.CreateAccount(ctx, acc); err != nil {
			render.Error(w, r, acme.WrapErrorISE(err, "error creating account"))
			return
		}

		if eak != nil { // means that we have a (valid) External Account Binding key that should be bound, updated and sent in the response
			if err := eak.BindTo(acc); err != nil {
				render.Error(w, r, err)
				return
			}
			if err := db.UpdateExternalAccountKey(ctx, prov.ID, eak); err != nil {
				render.Error(w, r, acme.WrapErrorISE(err, "error updating external account binding key"))
				return
			}
			acc.ExternalAccountBinding = nar.ExternalAccountBinding
		}
	} else {
		// Account exists
		httpStatus = http.StatusOK
	}

	linker.LinkAccount(ctx, acc)

	w.Header().Set("Location", getAccountLocationPath(ctx, linker, acc.ID))
	render.JSONStatus(w, r, acc, httpStatus)
}

// GetOrUpdateAccount is the api for updating an ACME account.
func GetOrUpdateAccount(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	// If PostAsGet just respond with the account, otherwise process like a
	// normal Post request.
	if !payload.isPostAsGet {
		var uar UpdateAccountRequest
		if err := json.Unmarshal(payload.value, &uar); err != nil {
			render.Error(w, r, acme.WrapError(acme.ErrorMalformedType, err,
				"failed to unmarshal new-account request payload"))
			return
		}
		if err := uar.Validate(); err != nil {
			render.Error(w, r, err)
			return
		}
		if len(uar.Status) > 0 || len(uar.Contact) > 0 {
			if len(uar.Status) > 0 {
				acc.Status = uar.Status
			} else if len(uar.Contact) > 0 {
				acc.Contact = uar.Contact
			}

			if err := db.UpdateAccount(ctx, acc); err != nil {
				render.Error(w, r, acme.WrapErrorISE(err, "error updating account"))
				return
			}
		}
	}

	linker.LinkAccount(ctx, acc)

	w.Header().Set("Location", linker.GetLink(ctx, acme.AccountLinkType, acc.ID))
	render.JSON(w, r, acc)
}

func logOrdersByAccount(w http.ResponseWriter, oids []string) {
	if rl, ok := w.(logging.ResponseLogger); ok {
		m := map[string]any{
			"orders": oids,
		}
		rl.WithFields(m)
	}
}

// GetOrdersByAccountID ACME api for retrieving the list of order urls belonging to an account.
func GetOrdersByAccountID(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	accID := chi.URLParam(r, "accID")
	if acc.ID != accID {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType, "account ID '%s' does not match url param '%s'", acc.ID, accID))
		return
	}

	orders, err := db.GetOrdersByAccountID(ctx, acc.ID)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	linker.LinkOrdersByAccountID(ctx, orders)

	render.JSON(w, r, orders)
	logOrdersByAccount(w, orders)
}

// keyChangeRequest is the payload of the inner JWS of a key-change request.
type keyChangeRequest struct {
	Account string           `json:"account"`
	OldKey  *jose.JSONWebKey `json:"oldKey"`
}

// KeyChange is the handler resource for rolling over the key of an account
// (RFC 8555, Section 7.3.5). The request is signed by the current key of the
// account, and its payload is a JWS signed by the new key.
func KeyChange(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	kdb, ok := db.(acme.KeyChangerDB)
	if !ok {
		NotImplemented(w, r)
		return
	}

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	jws, err := jwsFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	outer := jws.Signatures[0].Protected
	newKey, kcr, err := parseKeyChange(outer, payload.value)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	if kcr.Account != outer.KeyID {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"key-change account %q does not match the kid of the request", kcr.Account))
		return
	}
	if kcr.OldKey == nil {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType, "key-change oldKey is missing"))
		return
	}
	oldKID, err := acme.KeyToID(kcr.OldKey)
	if err != nil {
		render.Error(w, r, acme.WrapError(acme.ErrorMalformedType, err, "invalid key-change oldKey"))
		return
	}
	accKID, err := acme.KeyToID(acc.Key)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error getting KeyID from account key"))
		return
	}
	if oldKID != accKID {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"key-change oldKey does not match the key of the account"))
		return
	}

	if err := kdb.ChangeAccountKey(ctx, acc, newKey); err != nil {
		if errors.Is(err, acme.ErrAccountKeyInUse) {
			// RFC 8555 requires the Location of the account that has the key.
			if other, err := db.GetAccountByKeyID(ctx, newKey.KeyID); err == nil {
				w.Header().Set("Location", linker.GetLink(ctx, acme.AccountLinkType, other.ID))
			}
			e := acme.NewError(acme.ErrorMalformedType, "new key is already in use by an account")
			e.Status = http.StatusConflict
			render.Error(w, r, e)
			return
		}
		render.Error(w, r, acme.WrapErrorISE(err, "error changing account key"))
		return
	}

	linker.LinkAccount(ctx, acc)

	w.Header().Set("Location", linker.GetLink(ctx, acme.AccountLinkType, acc.ID))
	render.JSON(w, r, acc)
}

// parseKeyChange parses and verifies the inner JWS of a key-change request,
// returning the new key and the payload. The inner JWS must be signed by the
// new key, carried in its "jwk" header, and have the "url" of the outer one.
func parseKeyChange(outer jose.Header, body []byte) (*jose.JSONWebKey, *keyChangeRequest, error) {
	jws, err := jose.ParseJWS(string(body))
	if err != nil {
		return nil, nil, acme.WrapError(acme.ErrorMalformedType, err, "error parsing key-change jws")
	}
	if len(jws.Signatures) != 1 {
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jws must have exactly one signature")
	}
	sig := jws.Signatures[0]
	if hasUnprotectedHeader(sig) {
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jws unprotected header must not be used")
	}
	hdr := sig.Protected
	if err := validateAlgorithm(hdr); err != nil {
		return nil, nil, err
	}
	switch {
	case hdr.JSONWebKey == nil:
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jws must have a jwk")
	case hdr.KeyID != "":
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jws must not have a kid")
	case hdr.Nonce != "":
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jws must not have a nonce")
	case !hdr.JSONWebKey.Valid() || !hdr.JSONWebKey.IsPublic():
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jws has an invalid jwk")
	case hdr.JSONWebKey.Algorithm != "" && hdr.JSONWebKey.Algorithm != hdr.Algorithm:
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jwk and signature algorithm do not match")
	}
	if url, ok := hdr.ExtraHeaders["url"].(string); !ok || url != outer.ExtraHeaders["url"] {
		return nil, nil, acme.NewError(acme.ErrorMalformedType, "key-change jws url does not match the url of the request")
	}

	newKey := hdr.JSONWebKey
	b, err := jws.Verify(newKey)
	if err != nil {
		return nil, nil, acme.WrapError(acme.ErrorMalformedType, err, "error verifying key-change jws")
	}
	var kcr keyChangeRequest
	if err := json.Unmarshal(b, &kcr); err != nil {
		return nil, nil, acme.WrapError(acme.ErrorMalformedType, err, "error unmarshaling key-change payload")
	}

	// Like for new accounts, the KeyID of a stored account key is its thumbprint.
	if newKey.KeyID, err = acme.KeyToID(newKey); err != nil {
		return nil, nil, acme.WrapErrorISE(err, "error getting KeyID from JWK")
	}
	return newKey, &kcr, nil
}
