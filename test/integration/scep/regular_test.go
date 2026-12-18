package sceptest

import (
	"bytes"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smallstep/scep"
)

func TestIssuesCertificateUsingRegularSCEPConfiguration(t *testing.T) {
	c := newTestCA(t, "Step E2E | SCEP Regular")

	var wg sync.WaitGroup

	wg.Go(func() {
		err := c.run()
		require.ErrorIs(t, err, http.ErrServerClosed)
	})

	// instantiate a client for the CA running at the random address
	caClient := newCAClient(t, c.caURL, c.rootFilepath)
	requireHealthyCA(t, caClient)

	scepClient := createSCEPClient(t, c.caURL, c.root)
	cert, err := scepClient.requestCertificate(t)
	require.NoError(t, err)
	require.NotNil(t, cert)

	assert.Equal(t, "test.localhost", cert.Subject.CommonName)
	assert.Equal(t, "Step E2E | SCEP Regular Intermediate CA", cert.Issuer.CommonName)

	// done testing; stop and wait for the server to quit
	err = c.stop()
	require.NoError(t, err)

	wg.Wait()
}

func TestBlocksCertificateRequestUsingInvalidRecipient(t *testing.T) {
	c := newTestCA(t, "Step E2E | SCEP Regular w/ invalid recipient")

	var wg sync.WaitGroup
	wg.Go(func() {
		err := c.run()
		require.ErrorIs(t, err, http.ErrServerClosed)
	})

	// instantiate a client for the CA running at the random address
	caClient := newCAClient(t, c.caURL, c.rootFilepath)
	requireHealthyCA(t, caClient)

	scepClient := createSCEPClient(t, c.caURL, c.root)
	scepClient.caCert = c.root // override the recipient
	cert, err := scepClient.requestCertificate(t, withResponseValidator(func(t *testing.T, resp *http.Response, body []byte) bool {
		t.Helper()

		assert.Equal(t, "scep get request failed: failed processing pkcs7 message", string(bytes.TrimSpace(body)))

		return false
	}))
	assert.EqualError(t, err, "returning early after response validation")
	assert.Nil(t, cert)

	// done testing; stop and wait for the server to quit
	err = c.stop()
	require.NoError(t, err)

	wg.Wait()
}

func TestBlocksCertificateRequestUsingInvalidChallenge(t *testing.T) {
	c := newTestCA(t, "Step E2E | SCEP Regular w/ invalid challenge")

	var wg sync.WaitGroup

	wg.Go(func() {
		err := c.run()
		require.ErrorIs(t, err, http.ErrServerClosed)
	})

	// instantiate a client for the CA running at the random address
	caClient := newCAClient(t, c.caURL, c.rootFilepath)
	requireHealthyCA(t, caClient)

	scepClient := createSCEPClient(t, c.caURL, c.root)
	cert, err := scepClient.requestCertificate(t, withChallenge("an-invalid-challenge"))
	require.Error(t, err)
	require.Nil(t, cert)

	// done testing; stop and wait for the server to quit
	err = c.stop()
	require.NoError(t, err)

	wg.Wait()
}

func TestBlocksUnsupportedMessageType(t *testing.T) {
	c := newTestCA(t, "Step E2E | SCEP Regular w/ unsupported message type")

	var wg sync.WaitGroup

	wg.Go(func() {
		err := c.run()
		require.ErrorIs(t, err, http.ErrServerClosed)
	})

	// instantiate a client for the CA running at the random address
	caClient := newCAClient(t, c.caURL, c.rootFilepath)
	requireHealthyCA(t, caClient)

	scepClient := createSCEPClient(t, c.caURL, c.root)
	cert, err := scepClient.requestCertificate(t, withMessageType(scep.CertPoll), withResponseValidator(func(t *testing.T, resp *http.Response, body []byte) bool {
		t.Helper()

		assert.Equal(t, "scep get request failed: failed parsing SCEP request: scep: not implemented", string(bytes.TrimSpace(body)))

		return false
	}))
	assert.EqualError(t, err, "returning early after response validation")
	assert.Nil(t, cert)

	// done testing; stop and wait for the server to quit
	err = c.stop()
	require.NoError(t, err)

	wg.Wait()
}
