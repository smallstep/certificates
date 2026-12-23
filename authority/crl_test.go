package authority

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"

	"github.com/smallstep/certificates/authority/config"
	"github.com/smallstep/certificates/db"
)

func TestAuthority_startCRLGenerator_retry(t *testing.T) {
	var (
		stored   atomic.Pointer[db.CertificateRevocationListInfo]
		attempts atomic.Int32
		failing  atomic.Bool
	)
	a := testAuthority(t, WithDatabase(&db.MockAuthDB{
		MGetCRL: func() (*db.CertificateRevocationListInfo, error) {
			if crl := stored.Load(); crl != nil {
				return crl, nil
			}
			return nil, database.ErrNotFound
		},
		MGetRevokedCertificates: func() (*[]db.RevokedCertificateInfo, error) {
			attempts.Add(1)
			if failing.Load() {
				return nil, errors.New("database is not available")
			}
			return &[]db.RevokedCertificateInfo{}, nil
		},
		MStoreCRL: func(i *db.CertificateRevocationListInfo) error {
			stored.Store(i)
			return nil
		},
	}))
	a.config.CRL = &config.CRLConfig{
		Enabled:       true,
		CacheDuration: config.DefaultCRLCacheDuration,
	}

	synctest.Test(t, func(t *testing.T) {
		require.NoError(t, a.startCRLGenerator())
		defer func() {
			a.crlTicker.Stop()
			close(a.crlStopper)
		}()

		sleep := func(d time.Duration) {
			time.Sleep(d)
			synctest.Wait()
		}

		// The database is not available for one minute, at the first renewal.
		renewPeriod := a.config.CRL.TickerDuration()
		sleep(renewPeriod - 30*time.Second)
		failing.Store(true)
		sleep(time.Minute)
		failing.Store(false)
		require.Equal(t, int32(2), attempts.Load())
		require.Equal(t, int64(0), stored.Load().Number)

		// The CRL is renewed before it expires.
		expiresAt := stored.Load().ExpiresAt
		sleep(a.config.CRL.RetryDuration())
		require.True(t, time.Now().Before(expiresAt))
		require.Equal(t, int32(3), attempts.Load())
		require.Equal(t, int64(1), stored.Load().Number)

		// The next renewal comes after the normal period.
		sleep(renewPeriod - time.Minute)
		require.Equal(t, int32(3), attempts.Load())
		sleep(time.Minute)
		require.Equal(t, int32(4), attempts.Load())
		require.Equal(t, int64(2), stored.Load().Number)
	})
}
