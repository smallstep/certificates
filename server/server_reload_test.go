package server

import (
	"net/http"
	"testing"
)

func TestServerReloadNil(t *testing.T) {
	srv := New("127.0.0.1:0", http.NewServeMux(), nil)
	if err := srv.Reload(nil); err == nil {
		t.Fatal("expected error when reloading server with nil configuration, got nil")
	}
}
