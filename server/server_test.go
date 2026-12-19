package server

import (
	"io"
	"net"
	"net/http"
	"testing"
)

func reserveFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func httpGetBody(t *testing.T, addr string) string {
	t.Helper()
	resp, err := http.Get("http://" + addr)
	if err != nil {
		t.Fatalf("GET http://%s failed: %v", addr, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body failed: %v", err)
	}
	return string(b)
}

func TestServerReloadNil(t *testing.T) {
	addr := reserveFreeAddr(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv := New(addr, handler, nil)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	errCh := srv.ServeAsync(ln)
	defer func() {
		_ = srv.Shutdown()
		<-errCh
	}()

	if err := srv.Reload(nil); err == nil {
		t.Fatal("expected error when reloading with nil server")
	}

	if got := httpGetBody(t, addr); got != "ok" {
		t.Fatalf("expected server to stay healthy, got %q", got)
	}
}

func TestServerPrepareCommitAndSnapshotRollback(t *testing.T) {
	addr1 := reserveFreeAddr(t)
	addr2 := reserveFreeAddr(t)
	handlerV1 := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("v1"))
	})
	handlerV2 := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("v2"))
	})

	srv := New(addr1, handlerV1, nil)
	ln, err := net.Listen("tcp", addr1)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	errCh := srv.ServeAsync(ln)
	defer func() {
		_ = srv.Shutdown()
		<-errCh
	}()

	if got := httpGetBody(t, addr1); got != "v1" {
		t.Fatalf("got %q, want v1", got)
	}

	// Preparing a reload onto an occupied port leaves the running server intact.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen busy failed: %v", err)
	}
	defer busy.Close()
	if _, err := srv.PrepareReload(New(busy.Addr().String(), handlerV2, nil)); err == nil {
		t.Fatal("expected PrepareReload error for occupied address")
	}
	if got := httpGetBody(t, addr1); got != "v1" {
		t.Fatalf("got %q after failed PrepareReload, want v1", got)
	}

	// Snapshot before committing lets rollback restore the previous HTTP server.
	snapshot := srv.Snapshot()
	next := New(addr2, handlerV2, nil)
	preparedLn, err := srv.PrepareReload(next)
	if err != nil {
		t.Fatalf("PrepareReload failed: %v", err)
	}
	if err := srv.CommitReload(next, preparedLn); err != nil {
		t.Fatalf("CommitReload failed: %v", err)
	}
	if got := httpGetBody(t, addr2); got != "v2" {
		t.Fatalf("got %q on new address, want v2", got)
	}

	if err := srv.Reload(snapshot); err != nil {
		t.Fatalf("rollback Reload failed: %v", err)
	}
	if got := httpGetBody(t, addr1); got != "v1" {
		t.Fatalf("got %q after rollback, want v1", got)
	}
}

func TestServerServeAsyncImmediateReloadSameAddr(t *testing.T) {
	addr := reserveFreeAddr(t)
	srv := New(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("first"))
	}), nil)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	errCh := srv.ServeAsync(ln)
	defer func() {
		_ = srv.Shutdown()
		<-errCh
	}()

	// Reload immediately after ServeAsync without waiting for goroutine scheduling.
	next := New(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("second"))
	}), nil)
	if err := srv.Reload(next); err != nil {
		t.Fatalf("immediate Reload failed: %v", err)
	}
	if got := httpGetBody(t, addr); got != "second" {
		t.Fatalf("got %q, want second", got)
	}
}
