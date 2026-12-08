package xhttp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justinwoo280/sing-xhttp/xhttp"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

// reloadHandler echoes until the server it belongs to is closed, then behaves
// like a closed sing-box inbound: every new stream is dropped at once, which
// the client sees as EOF.
type reloadHandler struct {
	closed *atomic.Bool
}

func (h reloadHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, dest M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.closed.Load() {
		_ = conn.Close()
		if onClose != nil {
			onClose(io.EOF)
		}
		return
	}
	echoHandler{}.NewConnectionEx(ctx, conn, source, dest, onClose)
}

func reloadEchoOnce(ctx context.Context, client *xhttp.Client) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	payload := []byte("ping-after-reload")
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

// TestServerCloseDropsClientConnections reproduces a sing-box reload
// (SIGHUP): the old inbound's XHTTP server is closed and a new one is started
// on the same address while a client keeps running. Close must tear down every
// connection the old server accepted, including HTTP/2 connections taken over
// from net/http (TLS ALPN h2 and h2c prior knowledge are hijacked and are not
// closed by http.Server.Close). Otherwise the client keeps reusing a
// connection still served by the old, closed handler and fails forever.
func TestServerCloseDropsClientConnections(t *testing.T) {
	modes := []string{xhttp.ModePacketUp, xhttp.ModeStreamUp, xhttp.ModeStreamOne, xhttp.ModeAuto}
	for _, useTLS := range []bool{true, false} {
		for _, mode := range modes {
			if !useTLS && (mode == xhttp.ModeStreamUp || mode == xhttp.ModeStreamOne) {
				continue // the library client needs TLS for HTTP/2; see the h2c test below
			}
			name := mode + "/h2c"
			if useTLS {
				name = mode + "/tls"
			}
			t.Run(name, func(t *testing.T) {
				testServerReload(t, mode, useTLS)
			})
		}
	}
}

func testServerReload(t *testing.T, mode string, useTLS bool) {
	ctx := context.Background()
	opts := xhttp.Options{Mode: mode, Path: "/xhttp"}
	var (
		sTLS *serverTLS
		cTLS *clientTLS
	)
	if useTLS {
		sTLS, cTLS = makeTLSPair(t)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port

	var oldClosed atomic.Bool
	oldServer, err := xhttp.NewServer(ctx, logger.NOP(), opts, anyServerTLS(sTLS), reloadHandler{closed: &oldClosed})
	if err != nil {
		t.Fatal(err)
	}
	go oldServer.Serve(listener)

	client, err := xhttp.NewClient(ctx, directDialer{}, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), opts, anyClientTLS(cTLS))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if err := reloadEchoOnce(ctx, client); err != nil {
		t.Fatalf("before reload: %v", err)
	}

	// Reload: close the old server (its handler now drops everything) and
	// start a new one on the same address.
	oldClosed.Store(true)
	if err := oldServer.Close(); err != nil {
		t.Fatalf("close old server: %v", err)
	}
	var newListener net.Listener
	for i := 0; i < 50; i++ {
		newListener, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("re-listen: %v", err)
	}
	var newClosed atomic.Bool
	newServer, err := xhttp.NewServer(ctx, logger.NOP(), opts, anyServerTLS(sTLS), reloadHandler{closed: &newClosed})
	if err != nil {
		t.Fatal(err)
	}
	defer newServer.Close()
	go newServer.Serve(newListener)

	// Allow the client one attempt to notice the dropped connection (an
	// in-flight request may race the close), then it must work.
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if lastErr = reloadEchoOnce(ctx, client); lastErr == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("same client still fails after server reload: %v", lastErr)
}

// TestServerCloseDropsH2CConnections covers the plaintext HTTP/2 path: an h2c
// prior-knowledge connection is hijacked from net/http, so Close has to close
// it itself. After Close the client's pooled connection must be gone, so a
// request on it cannot reach the closed server any more.
func TestServerCloseDropsH2CConnections(t *testing.T) {
	ctx := context.Background()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Bool
	server, err := xhttp.NewServer(ctx, logger.NOP(), xhttp.Options{Mode: xhttp.ModeAuto, Path: "/xhttp"}, nil, reloadHandler{closed: &closed})
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)

	var dials atomic.Int32
	transport := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	url := "http://" + listener.Addr().String() + "/xhttp/"
	resp, err := httpClient.Get(url)
	if err != nil {
		t.Fatalf("h2c request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}

	closed.Store(true)
	if err := server.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	resp, err = httpClient.Get(url)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("closed server still answered on the old h2c connection (%s, dials=%d)", resp.Status, dials.Load())
	}
}
