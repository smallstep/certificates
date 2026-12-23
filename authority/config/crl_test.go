package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/smallstep/certificates/authority/provisioner"
)

func TestCRLConfig_RetryDuration(t *testing.T) {
	d := func(v time.Duration) *provisioner.Duration { return &provisioner.Duration{Duration: v} }
	tests := []struct {
		name string
		crl  *CRLConfig
		want time.Duration
	}{
		{"disabled", &CRLConfig{}, 0},
		{"default", &CRLConfig{Enabled: true, CacheDuration: DefaultCRLCacheDuration}, 48 * time.Minute},
		{"at least a minute", &CRLConfig{Enabled: true, CacheDuration: d(24 * time.Hour), RenewPeriod: d(24 * time.Hour)}, time.Minute},
		{"at most the renew period", &CRLConfig{Enabled: true, CacheDuration: d(24 * time.Hour), RenewPeriod: d(time.Hour)}, time.Hour},
		{"short cache", &CRLConfig{Enabled: true, CacheDuration: d(30 * time.Second)}, 20 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.crl.RetryDuration())
		})
	}
}
