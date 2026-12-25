// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/cryptotest"
	"time"
)

// A challenge that points the person at plain HTTP is refused before anything is
// shown or opened.
func TestLoginRefusesHTTPVerificationURL(t *testing.T) {
	for _, field := range []string{"verification_uri", "verification_uri_complete"} {
		t.Run(field, func(t *testing.T) {
			cfg, _ := loginFixture(t)
			cfg.Show = func(context.Context, Challenge, string) error {
				t.Fatal("downgraded verification URL shown")
				return nil
			}
			challenge := map[string]any{"device_code": "abcdefghijklmnopqrstuvwxyz0123456789", "user_code": "BCDF-GHJK", "verification_uri": "https://example.com/device", "verification_uri_complete": "https://example.com/device?user_code=BCDF-GHJK", "interval": 5, "expires_in": 600}
			challenge[field] = strings.Replace(challenge[field].(string), "https:", "http:", 1)
			cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/device-auth/start" {
					t.Fatal("polled after a downgraded challenge")
				}
				_ = json.NewEncoder(w).Encode(challenge)
			})}
			if _, err := Login(t.Context(), cfg); err == nil {
				t.Fatal("HTTP verification URL accepted")
			}
		})
	}
}

// closeSignalConn is the connection below a tls.Conn. tls.Conn.Close closes it last, after the
// close alert is written, so closed tells that the TLS client is finished.
type closeSignalConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeSignalConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

// TestLoginTLS uses TLS over in-memory pipes: certificate and hostname checks
// run in the real HTTP transport, without sockets or a wall-clock dependency.
func TestLoginTLS(t *testing.T) {
	for _, tc := range []struct {
		name     string
		trust    bool
		hostname string
		success  bool
	}{
		{"trusted", true, "example.com", true},
		{"untrusted", false, "example.com", false},
		{"wrong-host", true, "other.example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cryptotest.SetGlobalRandom(t, 11)
			cfg, _ := loginFixture(t)
			loginServer(t, &cfg, func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, loginResult()) })
			application := cfg.Transport
			at := cfg.Now()
			clock := func() time.Time { return at }
			template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, err := x509.CreateCertificate(bytes.NewReader(bytes.Repeat([]byte{9}, 1024)), template, template, testKey().Public(), testKey())
			if err != nil {
				t.Fatal(err)
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if tc.trust {
				roots.AddCert(certificate)
			}
			transport := &http.Transport{DisableKeepAlives: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				pipe, server := net.Pipe()
				client := &closeSignalConn{Conn: pipe, closed: make(chan struct{})}
				done := make(chan struct{})
				stop := context.AfterFunc(ctx, func() { _ = pipe.Close(); _ = server.Close() })
				go func() {
					defer close(done)
					defer stop()
					defer func() { _ = server.Close() }()
					conn := tls.Server(server, &tls.Config{MinVersion: tls.VersionTLS12, Time: clock, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: testKey()}}})
					request, e := http.ReadRequest(bufio.NewReader(conn))
					if e != nil {
						return
					}
					defer func() { _ = request.Body.Close() }()
					response, e := application.RoundTrip(request)
					if e != nil {
						return
					}
					defer func() { _ = response.Body.Close() }()
					_ = response.Write(conn)
				}()
				// The transport closes its connection after Login has returned, and that close reads
				// the global random source, which must not be restored before.
				t.Cleanup(func() { _ = server.Close(); <-client.closed; <-done })
				conn := tls.Client(client, &tls.Config{MinVersion: tls.VersionTLS12, Time: clock, RootCAs: roots, ServerName: tc.hostname})
				if err := conn.HandshakeContext(ctx); err != nil {
					_ = client.Close()
					return nil, err
				}
				return conn, nil
			}}
			t.Cleanup(transport.CloseIdleConnections)
			cfg.Transport = transport
			_, err = Login(t.Context(), cfg)
			if (err == nil) != tc.success {
				t.Fatalf("login TLS result: %v", err)
			}
		})
	}
}
