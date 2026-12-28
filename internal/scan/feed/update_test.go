// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/feed"
)

// Feed update (scan-engine §8.8 "secruna feed update protocol"; FR-1.14, SEC-10, SEC-18). Every test runs a
// local TLS server and a transport that dials it for every host name, so that the update URL and its redirects
// keep their real host names (github.com, release-assets.githubusercontent.com, ...) without a connection
// leaving the machine. The server's certificate is for example.com; the transport verifies it under that name.

const (
	updatePath = "/secruna/feed/releases/latest/download/feed.dsse.json"
	updateNow  = "2026-11-25T08:00:00.000Z"
)

// server records the requests per host and answers them with handler.
type server struct {
	mu    sync.Mutex
	hosts []string
}

func (s *server) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.hosts)
}

// pipeListener is an in-memory listener: dial hands the server one end of a net.Pipe. No port is opened, so the
// tests need no network (and run where binding a local port is not permitted).
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	client, srv := net.Pipe()
	select {
	case l.conns <- srv:
		return client, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// serve starts the server and returns the update options that reach it: embedded test keys, the embedded
// example feed (version 3), a fresh SECRUNA_HOME and the fixed time updateNow.
func serve(t *testing.T, handler http.HandlerFunc) (feed.UpdateOptions, *server) {
	t.Helper()

	rec := &server{}
	ln := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{
		ReadHeaderTimeout: time.Minute,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec.mu.Lock()
			rec.hosts = append(rec.hosts, r.Host)
			rec.mu.Unlock()
			handler(w, r)
		}),
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	transport := &http.Transport{
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return ln.dial(ctx) },
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(transport.CloseIdleConnections)

	now, err := time.Parse(time.RFC3339, updateNow)
	if err != nil {
		t.Fatal(err)
	}

	return feed.UpdateOptions{
		Keys: testKeys(t), Embedded: embedded(t), Home: t.TempDir(), Now: now, Transport: transport,
	}, rec
}

// body answers every request with data.
func body(data []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }
}

func localPath(home string) string { return filepath.Join(home, filepath.FromSlash(feed.LocalFile)) }

// files lists the names in the feed directory below home; nil when the directory does not exist.
func files(t *testing.T, home string) []string {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join(home, "feed"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		t.Fatal(err)
	}

	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}

	return names
}

// putLocal writes data as the current updated feed below home.
func putLocal(t *testing.T, home string, data []byte) {
	t.Helper()

	if err := os.MkdirAll(filepath.Join(home, "feed"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(localPath(home), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestUpdateFollowsTheAllowedRedirects: the GitHub chain (github.com, then release-assets, then objects) is
// followed, the verified feed is written with mode 0600 in a directory 0700, the result names the new version,
// date and entry count, and the next selection uses it as the updated feed.
func TestUpdateFollowsTheAllowedRedirects(t *testing.T) {
	newer := signedFeed(t, 4, "2026-11-24T10:00:00.000Z")
	o, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "github.com":
			if r.URL.Path == updatePath {
				http.Redirect(w, r, "https://github.com/secruna/feed/releases/download/v4/feed.dsse.json", http.StatusFound)
				return
			}

			http.Redirect(w, r, "https://release-assets.githubusercontent.com/a?x=1", http.StatusFound)
		case "release-assets.githubusercontent.com":
			http.Redirect(w, r, "https://objects.githubusercontent.com/b", http.StatusFound)
		default:
			_, _ = w.Write(newer)
		}
	})

	res, err := feed.Update(t.Context(), o)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	if diff := cmp.Diff(feed.UpdateResult{Version: 4, PublishedAt: "2026-11-24T10:00:00.000Z", Date: "2026-11-24", Entries: 1}, res); diff != "" {
		t.Errorf("result (-want +got):\n%s", diff)
	}

	wantHosts := []string{"github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
	if diff := cmp.Diff(wantHosts, rec.seen()); diff != "" {
		t.Errorf("hosts contacted (-want +got):\n%s", diff)
	}

	written, err := os.ReadFile(localPath(o.Home))
	if err != nil || !bytes.Equal(written, newer) {
		t.Fatalf("written feed differs from the served one (err %v)", err)
	}

	checkModes(t, o.Home)

	if st := selectFeed(t, feed.Options{Keys: o.Keys, Embedded: o.Embedded, Home: o.Home, Today: "2026-11-25"}); st.Source != feed.SourceUpdated || st.Version != 4 {
		t.Errorf("selection after the update: %+v; want the updated feed of version 4", st)
	}
}

func checkModes(t *testing.T, home string) {
	t.Helper()

	if runtime.GOOS == "windows" {
		return // POSIX modes only
	}

	for path, want := range map[string]os.FileMode{filepath.Join(home, "feed"): 0o700, localPath(home): 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}

		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s: mode %v, want %v", filepath.Base(path), got, want)
		}
	}
}

// TestUpdateRefusesAnUnlistedRedirect checks the redirect allow-list (security): a redirect to any
// host other than github.com, objects.githubusercontent.com and release-assets.githubusercontent.com, or to a
// URL that is not https, aborts with an error naming the host; that host is never contacted and nothing is
// written. The subtests "connections" check every address that the default transport dials, without a proxy and
// through HTTPS_PROXY.
func TestUpdateRefusesAnUnlistedRedirect(t *testing.T) {
	if len(os.Args) >= 3 && os.Args[len(os.Args)-2] == connectionsArg {
		updateConnections(t, os.Args[len(os.Args)-1])
		return
	}

	for name, proxy := range map[string]string{"direct": "", "proxy": "proxy.example.com:3128"} {
		t.Run("connections "+name, func(t *testing.T) { runUpdateConnections(t, proxy) })
	}

	for _, target := range []string{
		"https://evil.example.com/feed.dsse.json",
		"https://objects.githubusercontent.com.evil.test/feed.dsse.json",
		"https://githubusercontent.com/feed.dsse.json",
		"https://raw.githubusercontent.com/feed.dsse.json",
		"https://gist.github.com/feed.dsse.json",
		"https://acme.objects.githubusercontent.com/feed.dsse.json",
		"https://acme.release-assets.githubusercontent.com/feed.dsse.json",
		"https://127.0.0.1/feed.dsse.json",
		"http://objects.githubusercontent.com/feed.dsse.json",
	} {
		host := strings.Split(strings.SplitN(target, "//", 2)[1], "/")[0]

		o, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "github.com" {
				http.Redirect(w, r, target, http.StatusFound)
				return
			}

			_, _ = w.Write(signedFeed(t, 4, "2026-11-24T10:00:00.000Z"))
		})

		_, err := feed.Update(t.Context(), o)
		if !errors.Is(err, feed.ErrRedirect) || !strings.Contains(err.Error(), host) {
			t.Errorf("redirect to %s: error %v; want ErrRedirect naming %s", target, err, host)
		}

		if diff := cmp.Diff([]string{"github.com"}, rec.seen()); diff != "" {
			t.Errorf("redirect to %s: hosts contacted (-want +got):\n%s", target, diff)
		}

		if names := files(t, o.Home); names != nil {
			t.Errorf("redirect to %s: files written %v; want none", target, names)
		}
	}
}

// TestUpdateRedirectLimit: a chain of five redirects between allowed hosts is followed; a sixth is refused and
// nothing is written.
func TestUpdateRedirectLimit(t *testing.T) {
	newer := signedFeed(t, 4, "2026-11-24T10:00:00.000Z")

	for redirects, want := range map[int]error{5: nil, 6: feed.ErrRedirect} {
		sent := 0
		o, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if sent < redirects {
				sent++
				http.Redirect(w, r, fmt.Sprintf("https://github.com/hop/%d", sent), http.StatusFound)

				return
			}

			_, _ = w.Write(newer)
		})

		if _, err := feed.Update(t.Context(), o); !errors.Is(err, want) {
			t.Errorf("%d redirects: error %v; want %v", redirects, err, want)
		}

		if got := len(rec.seen()); got != 6 {
			t.Errorf("%d redirects: %d requests, want 6", redirects, got)
		}

		if names := files(t, o.Home); (names == nil) != (want != nil) {
			t.Errorf("%d redirects: files %v", redirects, names)
		}
	}
}

// TestUpdateRedirectAuthority: a redirect to an allowed host is refused when its URL carries user information or
// a port other than 443. The error names the host but not the user information, which may be a credential.
func TestUpdateRedirectAuthority(t *testing.T) {
	const host = "objects.githubusercontent.com"

	for authority, want := range map[string]error{
		host + ":443":            nil,
		host + ":8443":           feed.ErrRedirect,
		host + ":80":             feed.ErrRedirect,
		"alice@" + host:          feed.ErrRedirect,
		"alice:hunter2@" + host:  feed.ErrRedirect,
		"github.com@" + host:     feed.ErrRedirect,
		host + "@evil.test":      feed.ErrRedirect,
		host + ":443@evil.test":  feed.ErrRedirect,
		"alice@" + host + ":443": feed.ErrRedirect,
	} {
		o, rec := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "github.com" {
				w.Header().Set("Location", "https://"+authority+"/feed.dsse.json")
				w.WriteHeader(http.StatusFound)

				return
			}

			_, _ = w.Write(signedFeed(t, 4, "2026-11-24T10:00:00.000Z"))
		})

		_, err := feed.Update(t.Context(), o)
		if !errors.Is(err, want) {
			t.Errorf("redirect to %s: error %v; want %v", authority, err, want)
		}

		if want == nil {
			continue
		}

		target := authority[strings.LastIndex(authority, "@")+1:]
		if name, _, _ := strings.Cut(target, ":"); err != nil && !strings.Contains(err.Error(), strconv.Quote(name)) {
			t.Errorf("redirect to %s: error %q does not name the host %s", authority, err, name)
		}

		if err != nil && (strings.Contains(err.Error(), "alice") || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("redirect to %s: error %q repeats the user information", authority, err)
		}

		if diff := cmp.Diff([]string{"github.com"}, rec.seen()); diff != "" {
			t.Errorf("redirect to %s: hosts contacted (-want +got):\n%s", authority, diff)
		}

		if names := files(t, o.Home); names != nil {
			t.Errorf("redirect to %s: files written %v; want none", authority, names)
		}
	}
}

// TestUpdateSizeLimit: a body above 5 MiB aborts, with and without a Content-Length. The server that declares
// the length sends no body byte, so only the check of the declared length can give ErrTooLarge.
func TestUpdateSizeLimit(t *testing.T) {
	const size = 6 << 20

	for name, handler := range map[string]http.HandlerFunc{
		"declared length": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(size))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		},
		"chunked": func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush() // the headers leave without a length
			_, _ = w.Write(bytes.Repeat([]byte(" "), size))
		},
	} {
		t.Run(name, func(t *testing.T) {
			o, _ := serve(t, handler)
			o.Timeout = 10 * time.Second

			if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrTooLarge) {
				t.Errorf("6 MiB body: error %v; want ErrTooLarge", err)
			}

			if names := files(t, o.Home); names != nil {
				t.Errorf("6 MiB body: files written %v; want none", names)
			}
		})
	}
}

// Outer JSON whitespace preserves the signed payload while setting the exact HTTP body size.
func TestUpdateSizeBoundary(t *testing.T) {
	valid := signedFeed(t, 4, "2026-11-24T10:00:00.000Z")
	for _, size := range []int{5<<20 - 1, 5 << 20, 5<<20 + 1} {
		for _, chunked := range []bool{false, true} {
			t.Run(fmt.Sprintf("bytes=%d/chunked=%v", size, chunked), func(t *testing.T) {
				data := append(bytes.Clone(valid), bytes.Repeat([]byte(" "), size-len(valid))...)
				o, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) {
					if chunked {
						w.(http.Flusher).Flush()
					} else {
						w.Header().Set("Content-Length", fmt.Sprint(len(data)))
					}
					_, _ = w.Write(data)
				})
				_, err := feed.Update(t.Context(), o)
				if size > 5<<20 {
					if !errors.Is(err, feed.ErrTooLarge) || files(t, o.Home) != nil {
						t.Fatalf("oversized update: error %v, files %v", err, files(t, o.Home))
					}
					return
				}
				if err != nil {
					t.Fatalf("valid boundary update: %v", err)
				}
				written, err := os.ReadFile(localPath(o.Home))
				if err != nil || !bytes.Equal(written, data) {
					t.Fatalf("boundary body not installed intact: %v", err)
				}
			})
		}
	}
}

// synctest advances a fake clock: the default 30-second deadline is exercised without wall-clock waits.
func TestUpdateTotalTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{0, 200 * time.Millisecond} {
		for _, trickle := range []bool{false, true} {
			t.Run(fmt.Sprintf("timeout=%v/trickle=%v", timeout, trickle), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					want := timeout
					if want == 0 {
						want = 30 * time.Second
					}
					release := make(chan struct{})
					o, _ := serve(t, func(w http.ResponseWriter, _ *http.Request) {
						if trickle {
							w.(http.Flusher).Flush()
						}
						tick := time.NewTicker(want / 4)
						defer tick.Stop()
						for {
							select {
							case <-release:
								return
							case <-tick.C:
								if trickle {
									_, _ = w.Write([]byte(" "))
									w.(http.Flusher).Flush()
								}
							}
						}
					})
					t.Cleanup(func() { close(release) })
					o.Timeout = timeout
					// The watchdog bounds a broken client too; it cannot satisfy the elapsed-time assertion.
					ctx, cancel := context.WithTimeout(t.Context(), 2*want)
					defer cancel()
					start := time.Now()
					_, err := feed.Update(ctx, o)
					if elapsed := time.Since(start); !errors.Is(err, feed.ErrDownload) || elapsed != want {
						t.Errorf("download: error %v, elapsed %v; want ErrDownload at %v", err, elapsed, want)
					}
					if names := files(t, o.Home); names != nil {
						t.Errorf("timed-out update wrote files: %v", names)
					}
				})
			})
		}
	}
}

// NFR-0.1: check the actual per-command table, including commands added in future.
func TestUpdatePrivacyHosts(t *testing.T) {
	data, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	// Only the host table of "## Hosts per command" is checked: later tables of the same section (enrolled-device
	// destinations) start their rows with a command too but have other columns.
	_, hosts, found := strings.Cut(string(data), "\n## Hosts per command\n")
	if !found {
		t.Fatal("PRIVACY.md has no section \"Hosts per command\"")
	}
	if end := strings.Index(hosts, "\n#"); end >= 0 {
		hosts = hosts[:end]
	}
	for _, line := range strings.Split(hosts, "\n") {
		if !strings.HasPrefix(line, "| `secruna") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) != 7 {
			t.Fatalf("invalid privacy table row: %q", line)
		}
		// Rows of CI wrappers (component with a slash, e.g. `secruna/scan-pipe`) list the reporting hosts of
		// the wrapper, not of a binary command; the egress job checks those.
		if strings.Contains(strings.TrimSpace(cols[1]), "/") {
			continue
		}
		command := strings.TrimSpace(cols[2])
		if seen[command] {
			t.Errorf("duplicate command row: %s", command)
		}
		seen[command] = true
		want := "none"
		switch command {
		case "`secruna feed update`":
			want = "`github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`"
		case "`secruna login`", "`secruna logout`", "`secruna sync`", "`secruna scan --upload`":
			want = "configured Control origin"
		// The CI identity contacts the token service of the job as well as Control; the cell is pinned word for word.
		case "`secruna scan --upload --workload-identity …`, `secruna login --workload-identity …`":
			want = "the host of `ACTIONS_ID_TOKEN_REQUEST_URL` (the GitHub Actions token service; only with the GitHub identity); configured Control origin, here the value of `--control-url` (default `https://app.secruna.com`)"
		// Guard's doctor runs its Control check only on an enrolled device; the cell is pinned word for word.
		case "`secruna guard doctor`":
			want = "none on a device that is not enrolled; on an enrolled device the configured Control origin"
		// The network switches of Scan v0.2: each hosts cell is pinned word for word, so a host added to one fails here.
		case "`secruna scan --github-org ORG`, `secruna scan --github-repo OWNER/REPO`":
			want = "`api.github.com`, or instead the one host of `--github-api-url https://HOST/api/v3` (GitHub Enterprise Server)"
		case "`secruna scan --mcp-introspect`":
			want = "the host of each selected remote MCP server: the host of the `https` URL of every server of the inventory, or only of those named with `--mcp-server`"
		case "`secruna scan --mcp-introspect --allow-exec`":
			want = "none from `secruna` for a stdio server (remote servers as in the row above). The container runtime that it starts contacts image registries: see [Introspection with `--allow-exec`](#introspection-with---allow-exec)"
		case "`secruna evidence verify --fetch-keyset`":
			want = "`app.secruna.com`"
		}
		if diff := cmp.Diff(want, strings.TrimSpace(cols[3])); diff != "" {
			t.Errorf("%s hosts (-want +got):\n%s", command, diff)
		}
	}
	for _, command := range []string{"`secruna feed update`", "`secruna scan`", "`secruna rules`", "`secruna version`", "`secruna login`", "`secruna logout`", "`secruna guard doctor`", "`secruna scan --upload --workload-identity …`, `secruna login --workload-identity …`"} {
		if !seen[command] {
			t.Errorf("missing command row: %s", command)
		}
	}
}

func TestUpdateRefusesInvalidPublishedAt(t *testing.T) {
	current := signedFeed(t, 4, "2026-11-20T10:00:00.000Z")
	for _, published := range []string{"2026-13-40T10:00:00.000Z", "2026-02-30T10:00:00.000Z", "2026-11-24T25:00:00.000Z"} {
		t.Run(published, func(t *testing.T) {
			o, _ := serve(t, body(signedFeed(t, 5, published)))
			putLocal(t, o.Home, current)
			if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrInvalid) {
				t.Errorf("invalid timestamp: error %v; want ErrInvalid", err)
			}
			data, err := os.ReadFile(localPath(o.Home))
			if err != nil || !bytes.Equal(data, current) {
				t.Errorf("existing feed changed: %v", err)
			}
			if diff := cmp.Diff([]string{"feed.dsse.json"}, files(t, o.Home)); diff != "" {
				t.Errorf("files (-want +got):\n%s", diff)
			}
		})
	}
}

// TestUpdateTimeout: a server that does not answer within the total timeout aborts the update. The timeout is
// shortened from 30 seconds for the test and passes on the fake clock of synctest.
func TestUpdateTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		// The handler does not end with the request: a handler that returns then sends an empty 200, which can reach
		// the client before it has closed the connection.
		o, _ := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
		t.Cleanup(func() { close(release) })

		o.Timeout = 200 * time.Millisecond

		if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrDownload) {
			t.Errorf("silent server: error %v; want ErrDownload", err)
		}

		if names := files(t, o.Home); names != nil {
			t.Errorf("silent server: files written %v; want none", names)
		}
	})

	if feed.UpdateTimeout != 30*time.Second {
		t.Errorf("UpdateTimeout %v, want 30s", feed.UpdateTimeout)
	}
}

// TestUpdateVerifiesBeforeWriting checks "nothing written before verification" (security): a body
// that is not a feed signed by a certified feed key, or whose payload is not a feed, or an HTTP error, leaves
// the existing file untouched and adds no file.
func TestUpdateVerifiesBeforeWriting(t *testing.T) {
	current := signedFeed(t, 4, "2026-11-20T10:00:00.000Z")
	tampered := bytes.Replace(signedFeed(t, 5, "2026-11-24T10:00:00.000Z"), []byte(`"payload":"`), []byte(`"payload":"AA`), 1)

	for name, handler := range map[string]http.HandlerFunc{
		"other key":  body(envelope(t, "application/vnd.secruna.feed.v1+json", payload(t, version(5, "2026-11-24T10:00:00.000Z")), otherKey(), feedKeyID)),
		"root key":   body(envelope(t, "application/vnd.secruna.feed.v1+json", payload(t, version(5, "2026-11-24T10:00:00.000Z")), rootKey(), rootKeyID)),
		"altered":    body(tampered),
		"not dsse":   body([]byte(`{"feed_version":9}`)),
		"bad schema": body(envelope(t, "application/vnd.secruna.feed.v1+json", []byte(`{"feed_version":9}`), feedKey(), feedKeyID)),
		"empty":      body(nil),
		"http 404":   func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "not found", http.StatusNotFound) },
		"http 500 ok": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write(current)
		},
	} {
		o, _ := serve(t, handler)
		putLocal(t, o.Home, current)

		_, err := feed.Update(t.Context(), o)
		if err == nil {
			t.Errorf("%s: no error", name)
		}

		if data, _ := os.ReadFile(localPath(o.Home)); !bytes.Equal(data, current) {
			t.Errorf("%s: the existing feed changed", name)
		}

		if diff := cmp.Diff([]string{"feed.dsse.json"}, files(t, o.Home)); diff != "" {
			t.Errorf("%s: files (-want +got):\n%s", name, diff)
		}
	}
}

// TestUpdateRefusesDowngrade: a lower feed_version than the current one (the higher of the
// embedded and the updated feed) is refused with feed_downgrade_refused; an equal one is "already up to date"
// without an error; neither writes.
func TestUpdateRefusesDowngrade(t *testing.T) {
	for _, tc := range []struct {
		name     string
		local    []byte
		served   int
		downgr   bool
		upToDate bool
	}{
		{"below embedded", nil, 2, true, false},
		{"equal to embedded", nil, 3, false, true},
		{"below local", signedFeed(t, 6, "2026-11-20T10:00:00.000Z"), 5, true, false},
		{"equal to local", signedFeed(t, 6, "2026-11-20T10:00:00.000Z"), 6, false, true},
	} {
		o, _ := serve(t, body(signedFeed(t, tc.served, "2026-11-24T10:00:00.000Z")))

		var want []string
		if tc.local != nil {
			putLocal(t, o.Home, tc.local)
			want = []string{"feed.dsse.json"}
		}

		res, err := feed.Update(t.Context(), o)

		switch {
		case tc.downgr && (!errors.Is(err, feed.ErrDowngrade) || !strings.Contains(err.Error(), "feed_downgrade_refused")):
			t.Errorf("%s: error %v; want feed_downgrade_refused", tc.name, err)
		case !tc.downgr && err != nil:
			t.Errorf("%s: error %v", tc.name, err)
		case res.UpToDate != tc.upToDate:
			t.Errorf("%s: up to date %v, want %v", tc.name, res.UpToDate, tc.upToDate)
		}

		if diff := cmp.Diff(want, files(t, o.Home)); diff != "" {
			t.Errorf("%s: files (-want +got):\n%s", tc.name, diff)
		}

		if tc.local != nil {
			if data, _ := os.ReadFile(localPath(o.Home)); !bytes.Equal(data, tc.local) {
				t.Errorf("%s: the existing feed changed", tc.name)
			}
		}
	}
}

// TestUpdateRefusesAFutureDate: a published_at more than one day after the time of the update is refused; one
// day exactly is accepted.
func TestUpdateRefusesAFutureDate(t *testing.T) {
	for published, wantErr := range map[string]bool{
		"2026-11-26T08:00:00.000Z": false,
		"2026-11-26T08:00:00.001Z": true,
		"2026-12-25T08:00:00.000Z": true,
	} {
		o, _ := serve(t, body(signedFeed(t, 4, published)))

		_, err := feed.Update(t.Context(), o)
		if got := errors.Is(err, feed.ErrFuture); got != wantErr || !wantErr && err != nil {
			t.Errorf("published_at %s: error %v; want ErrFuture %v", published, err, wantErr)
		}

		if wantErr && files(t, o.Home) != nil {
			t.Errorf("published_at %s: a file was written", published)
		}
	}
}

// TestCheckPublishedRefusesAnUnparsableDate: the date check itself refuses a published_at that does not parse, so
// that it does not depend on the verification before it.
func TestCheckPublishedRefusesAnUnparsableDate(t *testing.T) {
	now, err := time.Parse(time.RFC3339, updateNow)
	if err != nil {
		t.Fatal(err)
	}

	for published, want := range map[string]error{
		"":                         feed.ErrInvalid,
		"2099-13-40T10:00:00.000Z": feed.ErrInvalid,
		"2026-13-45T99:99:99.000Z": feed.ErrInvalid,
		"2026-11-24":               feed.ErrInvalid,
		"2099-01-01T00:00:00.000Z": feed.ErrFuture,
		"2026-11-24T10:00:00.000Z": nil,
	} {
		if err := feed.CheckPublished(published, now); !errors.Is(err, want) {
			t.Errorf("published_at %q: error %v, want %v", published, err, want)
		}
	}
}

// TestUpdateWritesAtomically: an existing directory and file with wider modes end at 0700 and
// 0600; a write that cannot complete (here: the rename onto the target fails) leaves no partial or temporary
// file behind.
func TestUpdateWritesAtomically(t *testing.T) {
	newer := signedFeed(t, 4, "2026-11-24T10:00:00.000Z")

	t.Run("modes", func(t *testing.T) {
		o, _ := serve(t, body(newer))
		putLocal(t, o.Home, []byte("old"))

		if err := os.Chmod(localPath(o.Home), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(filepath.Join(o.Home, "feed"), 0o755); err != nil {
			t.Fatal(err)
		}

		if _, err := feed.Update(t.Context(), o); err != nil {
			t.Fatalf("Update: %v", err)
		}

		checkModes(t, o.Home)

		if diff := cmp.Diff([]string{"feed.dsse.json"}, files(t, o.Home)); diff != "" {
			t.Errorf("files (-want +got):\n%s", diff)
		}
	})

	t.Run("interrupted", func(t *testing.T) {
		o, _ := serve(t, body(newer))
		// The target is a non-empty directory: the final rename fails after the temporary file is complete.
		if err := os.MkdirAll(filepath.Join(localPath(o.Home), "keep"), 0o700); err != nil {
			t.Fatal(err)
		}

		if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrWrite) {
			t.Fatalf("Update onto a directory: error %v; want ErrWrite", err)
		}

		if diff := cmp.Diff([]string{"feed.dsse.json"}, files(t, o.Home)); diff != "" {
			t.Errorf("files (-want +got):\n%s", diff)
		}

		if fi, err := os.Stat(localPath(o.Home)); err != nil || !fi.IsDir() {
			t.Errorf("the target was replaced (err %v)", err)
		}
	})
}

// TestUpdateRemovesLeftoverTemporaryFiles: an update that installs a feed removes the temporary files that a
// killed update left in the feed directory. A recent one may belong to an update that is still running and
// stays, as does everything that is not a temporary file of the update.
func TestUpdateRemovesLeftoverTemporaryFiles(t *testing.T) {
	o, _ := serve(t, body(signedFeed(t, 4, "2026-11-24T10:00:00.000Z")))
	putLocal(t, o.Home, signedFeed(t, 3, "2026-11-20T10:00:00.000Z"))

	dir := filepath.Join(o.Home, "feed")
	put := func(name string, age time.Duration) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.Chtimes(path, o.Now.Add(-age), o.Now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}

	put(".feed-1.tmp", 2*time.Hour)
	put(".state-1.tmp", 2*time.Hour)
	put(".feed-2.tmp", time.Minute)
	put(".state-2.tmp", time.Minute)
	put("state.json", 2*time.Hour)
	put("notes.tmp", 2*time.Hour)

	if err := os.Mkdir(filepath.Join(dir, ".feed-3.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Chtimes(filepath.Join(dir, ".feed-3.tmp"), o.Now.Add(-2*time.Hour), o.Now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, err := feed.Update(t.Context(), o); err != nil {
		t.Fatalf("Update: %v", err)
	}

	want := []string{".feed-2.tmp", ".feed-3.tmp", ".state-2.tmp", "feed.dsse.json", "notes.tmp", "state.json"}
	if diff := cmp.Diff(want, files(t, o.Home)); diff != "" {
		t.Errorf("files (-want +got):\n%s", diff)
	}
}

// TestUpdateWithoutHomeRequestsNothing: without a home directory the result could not be written, so neither the
// key set nor the feed is requested.
func TestUpdateWithoutHomeRequestsNothing(t *testing.T) {
	for name, update := range map[string]func(feed.UpdateOptions) error{
		"feed": func(o feed.UpdateOptions) error { _, err := feed.Update(t.Context(), o); return err },
		"keys": func(o feed.UpdateOptions) error { _, err := feed.RotateKeys(t.Context(), o); return err },
	} {
		o, rec := serve(t, body(signedFeed(t, 4, "2026-11-24T10:00:00.000Z")))
		o.Home = ""

		if err := update(o); !errors.Is(err, feed.ErrWrite) {
			t.Errorf("%s: error %v; want ErrWrite", name, err)
		}

		if hosts := rec.seen(); len(hosts) != 0 {
			t.Errorf("%s: hosts contacted %v; want none", name, hosts)
		}
	}
}

// TestUpdateWithoutKeysFailsClosed: a build without certified feed keys verifies nothing and writes nothing.
func TestUpdateWithoutKeysFailsClosed(t *testing.T) {
	o, _ := serve(t, body(signedFeed(t, 4, "2026-11-24T10:00:00.000Z")))
	o.Keys = nil

	if _, err := feed.Update(t.Context(), o); !errors.Is(err, feed.ErrInvalid) {
		t.Errorf("no keys: error %v; want ErrInvalid", err)
	}

	if names := files(t, o.Home); names != nil {
		t.Errorf("no keys: files written %v", names)
	}
}
