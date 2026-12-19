package server

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/pkg/errors"
)

// ServerShutdownTimeout is the default time to wait before closing
// connections on shutdown.
const ServerShutdownTimeout = 60 * time.Second

type reloadRequest struct {
	server   *http.Server
	listener net.Listener
}

// Server is a incomplete component that implements a basic HTTP/HTTPS
// server.
type Server struct {
	*http.Server
	mu         sync.Mutex
	listener   *net.TCPListener
	reloadCh   chan reloadRequest
	shutdownCh chan struct{}
}

// New creates a new HTTP/HTTPS server configured with the passed
// address, http.Handler and tls.Config.
func New(addr string, handler http.Handler, tlsConfig *tls.Config) *Server {
	return &Server{
		reloadCh:   make(chan reloadRequest),
		shutdownCh: make(chan struct{}),
		Server:     newHTTPServer(addr, handler, tlsConfig),
	}
}

// newHTTPServer creates a new http.Server with the TCP address, handler and
// tls.Config.
func newHTTPServer(addr string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		WriteTimeout:      15 * time.Second,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       15 * time.Second,
		ErrorLog:          log.New(os.Stderr, "", log.Ldate|log.Ltime|log.Llongfile),
	}
}

// ListenAndServe listens on the TCP network address srv.Addr and then calls
// Serve to handle requests on incoming connections.
func (srv *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}

	return srv.Serve(ln)
}

// Serve runs Serve or ServeTLS on the underlying http.Server and listen to
// channels to reload or shutdown the server.
func (srv *Server) Serve(ln net.Listener) error {
	srv.mu.Lock()
	// Store the current listener.
	// In reloads we'll create a copy of the underlying os.File so the close of the server one does not affect the copy.
	srv.listener = ln.(*net.TCPListener)
	cur := srv.Server
	srv.mu.Unlock()

	return srv.serveLoop(ln, cur)
}

func (srv *Server) serveLoop(ln net.Listener, cur *http.Server) error {
	for {
		var err error
		// Start server
		if cur.TLSConfig == nil || (len(cur.TLSConfig.Certificates) == 0 && cur.TLSConfig.GetCertificate == nil) {
			log.Printf("Serving HTTP on %s ...", cur.Addr)
			err = cur.Serve(ln)
		} else {
			log.Printf("Serving HTTPS on %s ...", cur.Addr)
			err = cur.ServeTLS(ln, "", "")
		}

		// log unexpected errors
		if err != http.ErrServerClosed {
			log.Println(errors.Wrap(err, "unexpected error"))
		}

		select {
		case req := <-srv.reloadCh:
			ln = req.listener
			cur = req.server
		case <-srv.shutdownCh:
			return http.ErrServerClosed
		}
	}
}

// Shutdown gracefully shuts down the server without interrupting any active
// connections.
func (srv *Server) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
	defer cancel()              // release resources if Shutdown ends before the timeout
	defer close(srv.shutdownCh) // close shutdown channel
	srv.mu.Lock()
	cur := srv.Server
	srv.mu.Unlock()
	return cur.Shutdown(ctx)
}

func (srv *Server) reloadShutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
	defer cancel() // release resources if Shutdown ends before the timeout
	srv.mu.Lock()
	cur := srv.Server
	srv.mu.Unlock()
	return cur.Shutdown(ctx)
}

// ServeAsync stores ln on srv and launches Serve in a goroutine so subsequent
// Reload or Shutdown calls observe the listener immediately.
func (srv *Server) ServeAsync(ln net.Listener) <-chan error {
	srv.mu.Lock()
	srv.listener = ln.(*net.TCPListener)
	cur := srv.Server
	srv.mu.Unlock()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.serveLoop(ln, cur)
	}()
	return errCh
}

// Snapshot returns a Server carrying a fresh copy of srv's HTTP server config
// so it can be passed to Reload when rolling back a failed reload.
func (srv *Server) Snapshot() *Server {
	srv.mu.Lock()
	s := srv.Server
	srv.mu.Unlock()
	return &Server{
		Server: &http.Server{
			Addr:              s.Addr,
			Handler:           s.Handler,
			TLSConfig:         s.TLSConfig,
			ReadTimeout:       s.ReadTimeout,
			ReadHeaderTimeout: s.ReadHeaderTimeout,
			WriteTimeout:      s.WriteTimeout,
			IdleTimeout:       s.IdleTimeout,
			ErrorLog:          s.ErrorLog,
			BaseContext:       s.BaseContext,
		},
	}
}

// PrepareReload allocates the listener required to reload srv with ns without
// shutting down srv. Callers must either pass the returned listener to
// CommitReload or close it.
func (srv *Server) PrepareReload(ns *Server) (net.Listener, error) {
	if ns == nil {
		return nil, errors.New("cannot reload server with nil configuration")
	}

	srv.mu.Lock()
	curAddr := srv.Server.Addr
	curListener := srv.listener
	srv.mu.Unlock()

	if curListener == nil {
		return nil, errors.New("cannot reload server that is not serving")
	}

	if curAddr != ns.Addr {
		// Open new address
		ln, err := net.Listen("tcp", ns.Addr)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		return ln, nil
	}

	// Get a copy of the underlying os.File
	fd, err := curListener.File()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	// Make sure to close the copy
	defer fd.Close()

	// Creates a new listener copying fd
	ln, err := net.FileListener(fd)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return ln, nil
}

// CommitReload shuts down the current HTTP server and swaps in ns using a
// listener returned by PrepareReload. If Shutdown fails, ln is closed.
func (srv *Server) CommitReload(ns *Server, ln net.Listener) error {
	if ns == nil {
		if ln != nil {
			_ = ln.Close()
		}
		return errors.New("cannot reload server with nil configuration")
	}
	if ln == nil {
		return errors.New("cannot reload server with nil listener")
	}

	// Close old server without sending a signal
	if err := srv.reloadShutdown(); err != nil {
		_ = ln.Close()
		return err
	}

	// Publish new server state before handing off to the serving goroutine
	// so callers immediately observe it after CommitReload returns.
	srv.mu.Lock()
	srv.listener = ln.(*net.TCPListener)
	srv.Server = ns.Server
	srv.mu.Unlock()

	srv.reloadCh <- reloadRequest{server: ns.Server, listener: ln}
	return nil
}

// Reload reloads the current server with the configuration of the passed
// server.
func (srv *Server) Reload(ns *Server) error {
	ln, err := srv.PrepareReload(ns)
	if err != nil {
		return err
	}
	return srv.CommitReload(ns, ln)
}

// Forbidden writes on the http.ResponseWriter a text/plain forbidden
// response.
func (srv *Server) Forbidden(w http.ResponseWriter) {
	header := w.Header()
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Content-Length", "11")
	w.WriteHeader(http.StatusForbidden)
	w.Write([]byte("Forbidden.\n"))
}
