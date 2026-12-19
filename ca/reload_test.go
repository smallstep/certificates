package ca

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/certificates/authority/config"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free TCP port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func writeTestConfig(t *testing.T, path string, mutate func(m map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile("testdata/ca.json")
	if err != nil {
		t.Fatalf("read testdata/ca.json: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal testdata/ca.json: %v", err)
	}
	mutate(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func waitTCPReachable(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to accept connections", addr)
}

func waitTCPClosed(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to close", addr)
}

func TestCAReloadOptionalServers(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "ca.json")

	mainAddr := freeTCPAddr(t)
	metricsAddr := freeTCPAddr(t)
	insecureAddr := freeTCPAddr(t)

	dbPath := filepath.Join(tmpDir, "db")
	dbCfg := map[string]any{"type": "badgerv2", "dataSource": dbPath}

	writeTestConfig(t, cfgPath, func(m map[string]any) {
		m["address"] = mainAddr
		m["metricsAddress"] = metricsAddr
		m["insecureAddress"] = insecureAddr
		m["crl"] = map[string]any{"enabled": true}
		m["db"] = dbCfg
	})

	cfg, err := config.LoadConfiguration(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	ca, err := New(cfg, WithConfigFile(cfgPath), WithQuiet(true))
	if err != nil {
		t.Fatalf("New CA: %v", err)
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- ca.Run()
	}()
	t.Cleanup(func() {
		_ = ca.Stop()
		<-runDone
	})

	waitTCPReachable(t, mainAddr)
	waitTCPReachable(t, metricsAddr)
	waitTCPReachable(t, insecureAddr)

	// Case 1: removing metricsAddress and insecureAddress must not panic and
	// must shut down both optional listeners.
	writeTestConfig(t, cfgPath, func(m map[string]any) {
		m["address"] = mainAddr
		m["crl"] = map[string]any{"enabled": true}
		m["db"] = dbCfg
		delete(m, "metricsAddress")
		delete(m, "insecureAddress")
	})
	if err := ca.Reload(); err != nil {
		t.Fatalf("reload removing optional servers failed: %v", err)
	}
	if ca.metricsSrv != nil || ca.insecureSrv != nil {
		t.Fatalf("expected optional servers to be nil after removal, got metrics=%v insecure=%v", ca.metricsSrv, ca.insecureSrv)
	}
	waitTCPClosed(t, metricsAddr)
	waitTCPClosed(t, insecureAddr)
	waitTCPReachable(t, mainAddr)

	// Case 2: adding metricsAddress and insecureAddress on reload starts both listeners.
	newMetricsAddr := freeTCPAddr(t)
	newInsecureAddr := freeTCPAddr(t)
	writeTestConfig(t, cfgPath, func(m map[string]any) {
		m["address"] = mainAddr
		m["metricsAddress"] = newMetricsAddr
		m["insecureAddress"] = newInsecureAddr
		m["crl"] = map[string]any{"enabled": true}
		m["db"] = dbCfg
	})
	if err := ca.Reload(); err != nil {
		t.Fatalf("reload adding optional servers failed: %v", err)
	}
	if ca.metricsSrv == nil || ca.insecureSrv == nil {
		t.Fatalf("expected optional servers to be non nil after addition")
	}
	waitTCPReachable(t, mainAddr)
	waitTCPReachable(t, newMetricsAddr)
	waitTCPReachable(t, newInsecureAddr)

	// Verify metrics listener serves HTTP requests.
	resp, err := http.Get("http://" + newMetricsAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET metrics failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	// Case 3: changing metricsAddress while main address fails to bind must
	// leave the original configuration running without moving metrics.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen busy port: %v", err)
	}
	defer busyLn.Close()
	unusedMetricsAddr := freeTCPAddr(t)
	writeTestConfig(t, cfgPath, func(m map[string]any) {
		m["address"] = busyLn.Addr().String()
		m["metricsAddress"] = unusedMetricsAddr
		m["insecureAddress"] = newInsecureAddr
		m["crl"] = map[string]any{"enabled": true}
		m["db"] = dbCfg
	})
	if err := ca.Reload(); err == nil {
		t.Fatal("expected reload error when main address is already in use")
	}
	waitTCPReachable(t, mainAddr)
	waitTCPReachable(t, newMetricsAddr)
	waitTCPReachable(t, newInsecureAddr)
	waitTCPClosed(t, unusedMetricsAddr)

	// Case 4: removing metricsAddress while main address fails to bind keeps
	// the existing metrics server alive.
	writeTestConfig(t, cfgPath, func(m map[string]any) {
		m["address"] = busyLn.Addr().String()
		m["crl"] = map[string]any{"enabled": true}
		m["db"] = dbCfg
		delete(m, "metricsAddress")
		m["insecureAddress"] = newInsecureAddr
	})
	if err := ca.Reload(); err == nil {
		t.Fatal("expected reload error when main address is already in use")
	}
	if ca.metricsSrv == nil {
		t.Fatal("expected metricsSrv to stay non nil after failed reload")
	}
	waitTCPReachable(t, mainAddr)
	waitTCPReachable(t, newMetricsAddr)

	// Main HTTPS listener remains healthy throughout.
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	healthResp, err := client.Get("https://" + mainAddr + "/health")
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d, want %d", healthResp.StatusCode, http.StatusOK)
	}
}
