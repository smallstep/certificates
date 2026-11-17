package scep

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smallstep/linkedca"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	scepx509util "github.com/smallstep/scep/x509util"
	"go.step.sm/crypto/keyutil"
	"go.step.sm/crypto/minica"
	"go.step.sm/crypto/randutil"
	"go.step.sm/crypto/x509util"

	"github.com/smallstep/certificates/authority/config"
	"github.com/smallstep/certificates/authority/provisioner"
)

func generateContent(t *testing.T, size int) []byte {
	t.Helper()
	b, err := randutil.Bytes(size)
	require.NoError(t, err)
	return b
}

func generateRecipients(t *testing.T) []*x509.Certificate {
	ca, err := minica.New()
	require.NoError(t, err)
	s, err := keyutil.GenerateSigner("RSA", "", 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		PublicKey: s.Public(),
		Subject:   pkix.Name{CommonName: "Test PKCS#7 Encryption"},
	}
	cert, err := ca.Sign(tmpl)
	require.NoError(t, err)
	return []*x509.Certificate{cert}
}

// csrWithUPN returns a CSR with an email and a UserPrincipalName SAN.
func csrWithUPN(t *testing.T, email, upn string) *x509.CertificateRequest {
	t.Helper()
	signer, err := keyutil.GenerateDefaultSigner()
	require.NoError(t, err)
	csr, err := (&x509util.CertificateRequest{
		Subject:        x509util.Subject{CommonName: "test-device"},
		EmailAddresses: []string{email},
		SANs:           []x509util.SubjectAlternativeName{{Type: x509util.UserPrincipalNameType, Value: upn}},
		Signer:         signer,
	}).GetCertificateRequest()
	require.NoError(t, err)
	return csr
}

// certUPNs returns the UserPrincipalName SANs in the certificate.
func certUPNs(t *testing.T, cert *x509.Certificate) []string {
	t.Helper()
	return x509util.NewCertificateRequestFromX509(&x509.CertificateRequest{Extensions: cert.Extensions}).UserPrincipalNames
}

func TestAuthority_encrypt(t *testing.T) {
	t.Parallel()
	a := &Authority{}
	recipients := generateRecipients(t)
	type args struct {
		content    []byte
		recipients []*x509.Certificate
		algorithm  int
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{"alg-0", args{generateContent(t, 32), recipients, pkcs7.EncryptionAlgorithmDESCBC}, false},
		{"alg-1", args{generateContent(t, 32), recipients, pkcs7.EncryptionAlgorithmAES128CBC}, false},
		{"alg-2", args{generateContent(t, 32), recipients, pkcs7.EncryptionAlgorithmAES256CBC}, false},
		{"alg-3", args{generateContent(t, 32), recipients, pkcs7.EncryptionAlgorithmAES128GCM}, false},
		{"alg-4", args{generateContent(t, 32), recipients, pkcs7.EncryptionAlgorithmAES256GCM}, false},
		{"alg-unknown", args{generateContent(t, 32), recipients, 42}, true},
	}
	for _, tt := range tests {
		tc := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := a.encrypt(tc.args.content, tc.args.recipients, tc.args.algorithm)
			if tc.wantErr {
				assert.Error(t, err)
				assert.Nil(t, got)
				return
			}

			assert.NoError(t, err)
			assert.NotEmpty(t, got)
		})
	}
}

type signAuthority struct {
	ca       *minica.CA
	webhooks []*provisioner.Webhook
	template string
}

func (s *signAuthority) SignWithContext(ctx context.Context, cr *x509.CertificateRequest, opts provisioner.SignOptions, signOpts ...provisioner.SignOption) ([]*x509.Certificate, error) {
	var certOptions []x509util.Option
	for _, so := range signOpts {
		if co, ok := so.(provisioner.CertificateOptions); ok {
			certOptions = append(certOptions, co.Options(opts)...)
		}
	}
	c, err := x509util.NewCertificate(cr, certOptions...)
	if err != nil {
		return nil, err
	}
	crt, err := s.ca.Sign(c.GetCertificate())
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{crt, s.ca.Intermediate}, nil
}

func (s *signAuthority) LoadProvisionerByName(string) (provisioner.Interface, error) {
	p := &provisioner.SCEP{
		Name:              "scep",
		Type:              "SCEP",
		ChallengePassword: "password",
		DecrypterCertificate: pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: s.ca.Intermediate.Raw,
		}),
		DecrypterKeyPEM: pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(s.ca.Signer.(*rsa.PrivateKey)),
		}),
		Options: &provisioner.Options{
			Webhooks: s.webhooks,
			X509: &provisioner.X509Options{
				Template: s.template,
			},
		},
	}
	if err := p.Init(provisioner.Config{
		Claims: config.GlobalProvisionerClaims,
	}); err != nil {
		return nil, err
	}
	return p, nil
}

func TestAuthority_SignCSR(t *testing.T) {
	ca, err := minica.New(minica.WithGetSignerFunc(func() (crypto.Signer, error) {
		return rsa.GenerateKey(rand.Reader, 2048)
	}))
	require.NoError(t, err)

	sa := &signAuthority{
		ca: ca,
		webhooks: []*provisioner.Webhook{{
			ID:       "1f81b7ed-62c4-4dd5-b63a-348e92b2e25d",
			Name:     "ScepChallenge",
			Kind:     linkedca.Webhook_SCEPCHALLENGE.String(),
			CertType: linkedca.Webhook_X509.String(),
			URL:      "https://not.used",
			Secret:   "MTIzNAo=",
		}},
		template: `{
{{- with .Webhooks.ScepChallenge.CommonName }}
	"subject": {"commonName" : {{ . | toJson }}},
{{- else }}
	"subject": {{ toJson .Subject }},
{{- end }}
{{- with .Webhooks.ScepChallenge.Email }}
	"emailAddresses" : [ {{ . | toJson }} ],
{{- else }}
	"sans": {{ toJson .SANs }},
{{- end }}
{{- if typeIs "*rsa.PublicKey" .Insecure.CR.PublicKey }}
	"keyUsage": ["keyEncipherment", "digitalSignature"],
{{- else }}
	"keyUsage": ["digitalSignature"],
{{- end }}
	"extKeyUsage": ["serverAuth", "clientAuth"]
}`,
	}

	a1, err := New(sa, Options{
		Roots:                []*x509.Certificate{ca.Root},
		Intermediates:        []*x509.Certificate{ca.Intermediate},
		SignerCert:           ca.Intermediate,
		Signer:               ca.Signer,
		Decrypter:            ca.Signer.(*rsa.PrivateKey),
		DecrypterCert:        ca.Intermediate,
		SCEPProvisionerNames: []string{"scep"},
	})
	require.NoError(t, err)

	p1, err := a1.LoadProvisionerByName("scep")
	require.NoError(t, err)

	ctx := NewProvisionerContext(context.Background(), p1.(*provisioner.SCEP))

	signer, err := keyutil.GenerateDefaultSigner()
	require.NoError(t, err)
	csr, err := x509util.CreateCertificateRequest("jane@example.com", []string{"urn:uuid:81d19787-cfe8-4a04-82b2-8827f3727235"}, signer)
	require.NoError(t, err)

	// A template that opts in to the requested UPNs, which are only available
	// as .Insecure.CR.UserPrincipalNames.
	a2, err := New(&signAuthority{
		ca: ca,
		template: `{{- $sans := .SANs }}
{{- range .Insecure.CR.UserPrincipalNames }}{{ $sans = append $sans (dict "type" "userPrincipalName" "value" .) }}{{ end -}}
{
	"subject": {{ toJson .Subject }},
	"sans": {{ toJson $sans }},
	"keyUsage": ["digitalSignature"],
	"extKeyUsage": ["clientAuth"]
}`,
	}, Options{
		Roots:                []*x509.Certificate{ca.Root},
		Intermediates:        []*x509.Certificate{ca.Intermediate},
		SignerCert:           ca.Intermediate,
		Signer:               ca.Signer,
		Decrypter:            ca.Signer.(*rsa.PrivateKey),
		DecrypterCert:        ca.Intermediate,
		SCEPProvisionerNames: []string{"scep"},
	})
	require.NoError(t, err)

	p2, err := a2.LoadProvisionerByName("scep")
	require.NoError(t, err)

	ctx2 := NewProvisionerContext(context.Background(), p2.(*provisioner.SCEP))

	// The UPN is an otherName SAN, which Go's CSR parser does not expose.
	upnCSR := csrWithUPN(t, "john@example.com", "john@corp.example.com")

	type args struct {
		ctx         context.Context
		csr         *x509.CertificateRequest
		msg         *PKIMessage
		signCSROpts []provisioner.SignCSROption
	}
	tests := []struct {
		name      string
		authority *Authority
		args      args
		validate  func(*testing.T, *PKIMessage)
		assertion assert.ErrorAssertionFunc
	}{
		{"ok", a1, args{ctx, csr, &PKIMessage{
			CSRReqMessage: &scep.CSRReqMessage{CSR: csr},
			P7: &pkcs7.PKCS7{
				Certificates: []*x509.Certificate{ca.Intermediate},
			},
		}, []provisioner.SignCSROption{
			provisioner.TemplateDataModifierFunc(func(data x509util.TemplateData) {
				data.SetWebhook("ScepChallenge", map[string]any{
					"CommonName": "Jane C.",
					"Email":      "jane@example.com",
				})
			}),
		}}, func(t *testing.T, p *PKIMessage) {
			require.NotNil(t, p.CertRepMessage)
			cert, err := x509.ParseCertificate(p.Certificate.Raw)
			require.NoError(t, err)
			assert.Equal(t, "Jane C.", cert.Subject.CommonName)
			assert.Equal(t, []string{"jane@example.com"}, cert.EmailAddresses)
			assert.Nil(t, cert.URIs)
		}, assert.NoError},
		{"ok no sign options", a1, args{ctx, csr, &PKIMessage{
			CSRReqMessage: &scep.CSRReqMessage{CSR: csr},
			P7: &pkcs7.PKCS7{
				Certificates: []*x509.Certificate{ca.Intermediate},
			},
		}, []provisioner.SignCSROption{}}, func(t *testing.T, p *PKIMessage) {
			require.NotNil(t, p.CertRepMessage)
			cert, err := x509.ParseCertificate(p.Certificate.Raw)
			require.NoError(t, err)
			assert.Equal(t, "jane@example.com", cert.Subject.CommonName)
			assert.Nil(t, cert.EmailAddresses)
			assert.Equal(t, []*url.URL{{Scheme: "urn", Opaque: "uuid:81d19787-cfe8-4a04-82b2-8827f3727235"}}, cert.URIs)
		}, assert.NoError},
		{"ok UPN not in .SANs", a1, args{ctx, upnCSR, &PKIMessage{
			CSRReqMessage: &scep.CSRReqMessage{CSR: upnCSR},
			P7: &pkcs7.PKCS7{
				Certificates: []*x509.Certificate{ca.Intermediate},
			},
		}, []provisioner.SignCSROption{}}, func(t *testing.T, p *PKIMessage) {
			require.NotNil(t, p.CertRepMessage)
			cert, err := x509.ParseCertificate(p.Certificate.Raw)
			require.NoError(t, err)
			assert.Equal(t, "test-device", cert.Subject.CommonName)
			assert.Equal(t, []string{"john@example.com"}, cert.EmailAddresses)
			// The requested UPN is not verified, so it is only issued when
			// the template opts in.
			assert.Empty(t, certUPNs(t, cert))
		}, assert.NoError},
		{"ok UPN with template opt-in", a2, args{ctx2, upnCSR, &PKIMessage{
			CSRReqMessage: &scep.CSRReqMessage{CSR: upnCSR},
			P7: &pkcs7.PKCS7{
				Certificates: []*x509.Certificate{ca.Intermediate},
			},
		}, []provisioner.SignCSROption{}}, func(t *testing.T, p *PKIMessage) {
			require.NotNil(t, p.CertRepMessage)
			cert, err := x509.ParseCertificate(p.Certificate.Raw)
			require.NoError(t, err)
			assert.Equal(t, "test-device", cert.Subject.CommonName)
			assert.Equal(t, []string{"john@example.com"}, cert.EmailAddresses)
			assert.Equal(t, []string{"john@corp.example.com"}, certUPNs(t, cert))
		}, assert.NoError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.authority.SignCSR(tt.args.ctx, tt.args.csr, tt.args.msg, tt.args.signCSROpts...)
			tt.assertion(t, err)
			tt.validate(t, got)
		})
	}
}

func newTestAuthority(t *testing.T, ca *minica.CA) *Authority {
	t.Helper()

	sa := &signAuthority{ca: ca}
	authority, err := New(sa, Options{
		Roots:                []*x509.Certificate{ca.Root},
		Intermediates:        []*x509.Certificate{ca.Intermediate},
		SignerCert:           ca.Intermediate,
		Signer:               ca.Signer,
		Decrypter:            ca.Signer.(*rsa.PrivateKey),
		DecrypterCert:        ca.Intermediate,
		SCEPProvisionerNames: []string{"scep"},
	})
	require.NoError(t, err)

	return authority
}

func TestAuthorityDecryptsPKIEnvelope(t *testing.T) {
	ca, err := minica.New(minica.WithGetSignerFunc(func() (crypto.Signer, error) {
		return rsa.GenerateKey(rand.Reader, 2048)
	}))
	require.NoError(t, err)

	authority := newTestAuthority(t, ca)
	prov, err := authority.LoadProvisionerByName("scep")
	require.NoError(t, err)

	scepProv := prov.(*provisioner.SCEP)
	ctx := NewProvisionerContext(t.Context(), scepProv)

	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	csr, err := x509util.CreateCertificateRequest("test", []string{"test.example.com"}, signer)
	require.NoError(t, err)

	t.Run("ok", func(t *testing.T) {
		msg := createPKIMessage(t, signer, csr, ca.Intermediate, nil)
		err := authority.DecryptPKIEnvelope(ctx, msg)
		assert.NoError(t, err)
	})

	t.Run("fail-parsing-pkcs7", func(t *testing.T) {
		msg := &PKIMessage{P7: &pkcs7.PKCS7{Content: []byte("fake-content")}}
		err := authority.DecryptPKIEnvelope(ctx, msg)
		assert.ErrorContains(t, err, "failed parsing pkcs7 content: ber2der:")
	})

	t.Run("fail-decrypting-pkcs7", func(t *testing.T) {
		msg := createPKIMessage(t, signer, csr, ca.Root, nil) // invalid recipient; can't decrypt against this cert
		err := authority.DecryptPKIEnvelope(ctx, msg)
		assert.EqualError(t, err, "failed processing pkcs7 message")
	})

	t.Run("fail-parsing-csr", func(t *testing.T) {
		msg := createPKIMessage(t, signer, csr, ca.Intermediate, func(cr *x509.CertificateRequest) {
			cr.Raw = []byte("invalid-csr-bytes") // invalid raw CSR bytes
		})

		err = authority.DecryptPKIEnvelope(ctx, msg)
		assert.EqualError(t, err, "failed processing pkcs7 message")
	})

	t.Run("fail-invalid-signature-csr", func(t *testing.T) {
		msg := createPKIMessage(t, signer, csr, ca.Intermediate, func(cr *x509.CertificateRequest) {
			cr.Raw[len(csr.Raw)-1] += 1 // invalidate the signature
		})

		err = authority.DecryptPKIEnvelope(ctx, msg)
		assert.EqualError(t, err, "failed processing pkcs7 message")
	})

	t.Run("fail-parse-challenge", func(t *testing.T) {
		msg := createPKIMessage(t, signer, csr, ca.Intermediate, func(cr *x509.CertificateRequest) {
			hashFunc := crypto.SHA256
			sigAlgo := pkix.AlgorithmIdentifier{
				Algorithm:  oidSignatureSHA256WithRSA,
				Parameters: asn1NullRawValue,
			}
			der, err := addInvalidChallenge(rand.Reader, hashFunc, sigAlgo, cr.Raw, signer)
			require.NoError(t, err)
			patched, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			*cr = *patched
		})

		err = authority.DecryptPKIEnvelope(ctx, msg)
		assert.EqualError(t, err, "failed processing pkcs7 message")
	})

	t.Run("fail-invalid-message-type", func(t *testing.T) {
		msg := createPKIMessage(t, signer, csr, ca.Intermediate, nil)
		msg.MessageType = scep.CertRep

		err = authority.DecryptPKIEnvelope(ctx, msg)
		assert.EqualError(t, err, "invalid message type: CertRep (3)")
	})

	t.Run("message-type-rejected-before-decrypt", func(t *testing.T) {
		msg := createPKIMessage(t, signer, csr, ca.Intermediate, nil)
		msg.MessageType = scep.CertRep
		err := authority.DecryptPKIEnvelope(ctx, msg)
		assert.EqualError(t, err, "invalid message type: CertRep (3)")

		msg = createPKIMessage(t, signer, csr, ca.Root, nil) // wrong recipient; won't decrypt
		msg.MessageType = scep.CertRep
		err = authority.DecryptPKIEnvelope(ctx, msg)
		assert.EqualError(t, err, "invalid message type: CertRep (3)")
	})
}

func createPKIMessage(t *testing.T, signer crypto.Signer, csr *x509.CertificateRequest, recipient *x509.Certificate, csrModifier func(csr *x509.CertificateRequest)) *PKIMessage {
	t.Helper()

	tmpl := &x509.Certificate{
		Subject:        csr.Subject,
		PublicKey:      signer.Public(),
		SerialNumber:   big.NewInt(1),
		NotBefore:      time.Now().Add(-1 * time.Hour),
		NotAfter:       time.Now().Add(1 * time.Hour),
		DNSNames:       csr.DNSNames,
		IPAddresses:    csr.IPAddresses,
		EmailAddresses: csr.EmailAddresses,
		URIs:           csr.URIs,
	}

	selfSigned, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	require.NoError(t, err)

	selfSignedCertificate, err := x509.ParseCertificate(selfSigned)
	require.NoError(t, err)

	csrTmpl := &scepx509util.CertificateRequest{
		CertificateRequest: *csr,
		ChallengePassword:  "the-secret-challenge",
	}

	newCSR, err := scepx509util.CreateCertificateRequest(rand.Reader, csrTmpl, signer)
	require.NoError(t, err)

	cr, err := x509.ParseCertificateRequest(newCSR)
	require.NoError(t, err)

	if csrModifier != nil {
		csrModifier(cr)
	}

	msgTmpl := &scep.PKIMessage{
		TransactionID: "test-1",
		MessageType:   scep.PKCSReq,
		SenderNonce:   []byte("test-nonce-1"),
		Recipients:    []*x509.Certificate{recipient},
		SignerCert:    selfSignedCertificate,
		SignerKey:     signer,
	}

	pkiMsg, err := scep.NewCSRRequest(cr, msgTmpl)
	require.NoError(t, err)

	microMsg, err := scep.ParsePKIMessage(pkiMsg.Raw)
	require.NoError(t, err)

	p7, err := pkcs7.Parse(microMsg.Raw)
	require.NoError(t, err)

	msg := &PKIMessage{
		TransactionID: microMsg.TransactionID,
		MessageType:   microMsg.MessageType,
		SenderNonce:   microMsg.SenderNonce,
		Raw:           microMsg.Raw,
		P7:            p7,
	}

	return msg
}

func TestPKCS7ProcessingError(t *testing.T) {
	err := &pkcs7ProcessingError{cause: errors.New("the cause")}

	assert.EqualError(t, err, "failed processing pkcs7 message")
	assert.EqualError(t, err.Unwrap(), "the cause")
}

type invalidPasswordChallengeAttribute struct {
	Type  asn1.ObjectIdentifier
	Value []int `asn1:"set"` // in a valid attribute, this would be a string slice
}

// addInvalidChallenge takes a raw CSR created by x509.CreateCertificateRequest,
// adds an invalid passwordChallengeAttribute and re-signs the raw CSR bytes.
//
// This function was adapted from github.com/smallstep/scep/x509util/x509util.go
func addInvalidChallenge(
	reader io.Reader,
	hashFunc crypto.Hash,
	sigAlgo pkix.AlgorithmIdentifier,
	derBytes []byte,
	key crypto.Signer,
) (csr []byte, err error) {
	var req certificateRequest
	rest, err := asn1.Unmarshal(derBytes, &req)
	if err != nil {
		return nil, err
	} else if len(rest) != 0 {
		err = asn1.SyntaxError{Msg: "trailing data"}
		return nil, err
	}

	passwordAttribute := invalidPasswordChallengeAttribute{
		Type:  oidChallengePassword,
		Value: []int{-1}, // invalid challenge attribute value
	}
	b, err := asn1.Marshal(passwordAttribute)
	if err != nil {
		return nil, err
	}

	var rawAttribute asn1.RawValue
	rest, err = asn1.Unmarshal(b, &rawAttribute)
	if err != nil {
		return nil, err
	} else if len(rest) != 0 {
		err = asn1.SyntaxError{Msg: "trailing data"}
		return nil, err
	}

	// append attribute
	req.TBSCSR.RawAttributes = append(req.TBSCSR.RawAttributes, rawAttribute)

	// recreate request
	tbsCSR := tbsCertificateRequest{
		Version:       0,
		Subject:       req.TBSCSR.Subject,
		PublicKey:     req.TBSCSR.PublicKey,
		RawAttributes: req.TBSCSR.RawAttributes,
	}

	tbsCSRContents, err := asn1.Marshal(tbsCSR)
	if err != nil {
		return nil, err
	}
	tbsCSR.Raw = tbsCSRContents

	h := hashFunc.New()
	if _, err := h.Write(tbsCSRContents); err != nil {
		return nil, err
	}

	var signature []byte
	signature, err = key.Sign(reader, h.Sum(nil), hashFunc)
	if err != nil {
		return nil, err
	}

	return asn1.Marshal(certificateRequest{
		TBSCSR:             tbsCSR,
		SignatureAlgorithm: sigAlgo,
		SignatureValue: asn1.BitString{
			Bytes:     signature,
			BitLength: len(signature) * 8,
		},
	})
}

var (
	oidSignatureSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidChallengePassword      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
	asn1NullRawValue          = asn1.RawValue{
		Tag: 5, /* ASN.1 NULL */
	}
)

type publicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}
type tbsCertificateRequest struct {
	Raw           asn1.RawContent
	Version       int
	Subject       asn1.RawValue
	PublicKey     publicKeyInfo
	RawAttributes []asn1.RawValue `asn1:"tag:0"`
}
type certificateRequest struct {
	Raw                asn1.RawContent
	TBSCSR             tbsCertificateRequest
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

func TestDecrypt(t *testing.T) {
	ca, err := minica.New(minica.WithGetSignerFunc(func() (crypto.Signer, error) {
		return rsa.GenerateKey(rand.Reader, 2048)
	}))
	require.NoError(t, err)

	authority := newTestAuthority(t, ca)
	prov, err := authority.LoadProvisionerByName("scep")
	require.NoError(t, err)

	scepProv := prov.(*provisioner.SCEP)
	cert, decrypter := scepProv.GetDecrypter()

	t.Run("ok", func(t *testing.T) {
		encrypted, err := pkcs7.Encrypt([]byte("content"), []*x509.Certificate{cert})
		require.NoError(t, err)

		p7, err := pkcs7.Parse(encrypted)
		require.NoError(t, err)

		data, err := decrypt(p7, cert, decrypter)
		assert.NoError(t, err)
		assert.Equal(t, []byte("content"), data)
	})

	t.Run("recover-panic", func(t *testing.T) {
		data, err := decrypt(nil, cert, decrypter)
		assert.EqualError(t, err, "decryption error")
		assert.Empty(t, data)
	})
}
