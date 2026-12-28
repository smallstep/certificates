package ca

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/smallstep/certificates/server"
)

func startReloadTestServer(t *testing.T, body string) (*server.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	addr := ln.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})
	srv := server.New(addr, mux, nil)
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	waitForHTTP(t, addr, body)
	return srv, addr
}

func waitForHTTP(t *testing.T, addr, want string) {
	t.Helper()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + "/ping")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) == want {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for http://%s/ping to return %q", addr, want)
}

func getFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func newTestHandler(body string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})
	return mux
}

func TestReloadServers_RemoveOptionalServerDoesNotPanic(t *testing.T) {
	mainSrv, _ := startReloadTestServer(t, "main-v1")
	metricsSrv, metricsAddr := startReloadTestServer(t, "metrics-v1")
	newMainAddr := getFreeAddr(t)

	ca := &CA{
		srv:        mainSrv,
		metricsSrv: metricsSrv,
	}
	newCA := &CA{
		srv:        server.New(newMainAddr, newTestHandler("main-v2"), nil),
		metricsSrv: nil, // removed metricsAddress on reload
	}

	if err := ca.reloadServers(newCA); err != nil {
		t.Fatalf("reloadServers failed when removing metricsSrv: %v", err)
	}
	if ca.metricsSrv != nil {
		t.Fatal("expected ca.metricsSrv to be nil after removal")
	}
	waitForHTTP(t, newMainAddr, "main-v2")

	// Removed metrics server should no longer accept connections.
	conn, err := net.DialTimeout("tcp", metricsAddr, 300*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatalf("expected removed metrics listener %s to be closed", metricsAddr)
	}
}

func TestReloadServers_AddOptionalServerStartsListener(t *testing.T) {
	mainSrv, _ := startReloadTestServer(t, "main-v1")
	newMainAddr := getFreeAddr(t)
	newMetricsAddr := getFreeAddr(t)

	ca := &CA{
		srv:        mainSrv,
		metricsSrv: nil,
	}
	newCA := &CA{
		srv:        server.New(newMainAddr, newTestHandler("main-v2"), nil),
		metricsSrv: server.New(newMetricsAddr, newTestHandler("metrics-v2"), nil),
	}

	if err := ca.reloadServers(newCA); err != nil {
		t.Fatalf("reloadServers failed when adding metricsSrv: %v", err)
	}
	t.Cleanup(func() {
		if ca.metricsSrv != nil {
			_ = ca.metricsSrv.Shutdown()
		}
	})
	if ca.metricsSrv == nil {
		t.Fatal("expected ca.metricsSrv to be non-nil after addition")
	}
	waitForHTTP(t, newMainAddr, "main-v2")
	waitForHTTP(t, newMetricsAddr, "metrics-v2")
}

func TestReloadServers_FailedMainReloadPreservesOptionalServer(t *testing.T) {
	mainSrv, mainAddr := startReloadTestServer(t, "main-v1")
	metricsSrv, metricsAddr := startReloadTestServer(t, "metrics-v1")

	// Occupy a port so main server reload fails.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer blocker.Close()

	newMetricsAddr := getFreeAddr(t)
	ca := &CA{
		srv:        mainSrv,
		metricsSrv: metricsSrv,
	}
	newCA := &CA{
		srv:        server.New(blocker.Addr().String(), newTestHandler("main-v2"), nil),
		metricsSrv: server.New(newMetricsAddr, newTestHandler("metrics-v2"), nil),
	}

	if err := ca.reloadServers(newCA); err == nil {
		t.Fatal("expected reloadServers to fail when new main address is occupied")
	}

	// Both main and metrics servers must remain running on their original addresses.
	waitForHTTP(t, mainAddr, "main-v1")
	waitForHTTP(t, metricsAddr, "metrics-v1")
}

func TestReloadServers_FailedMetricsReloadRollsBackMain(t *testing.T) {
	mainSrv, mainAddr := startReloadTestServer(t, "main-v1")
	metricsSrv, metricsAddr := startReloadTestServer(t, "metrics-v1")

	// Occupy a port so metrics server reload fails after main reloads.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer blocker.Close()

	newMainAddr := getFreeAddr(t)
	ca := &CA{
		srv:        mainSrv,
		metricsSrv: metricsSrv,
	}
	newCA := &CA{
		srv:        server.New(newMainAddr, newTestHandler("main-v2"), nil),
		metricsSrv: server.New(blocker.Addr().String(), newTestHandler("metrics-v2"), nil),
	}

	if err := ca.reloadServers(newCA); err == nil {
		t.Fatal("expected reloadServers to fail when new metrics address is occupied")
	}

	// Main server should have rolled back to mainAddr / main-v1, and metrics stays on metricsAddr.
	waitForHTTP(t, mainAddr, "main-v1")
	waitForHTTP(t, metricsAddr, "metrics-v1")
}
