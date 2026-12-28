// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/secruna/secruna/pkg/mcpid"
)

// CodeUnavailable is the diagnostic (warning) of a stdio server that is not introspected
// because it could not run in a container without something of the host (scan-engine §8.6).
const CodeUnavailable = "introspection_unavailable"

// The details of stdio introspection; like the others they are a closed set of constants.
const (
	DetailHostProgram  = "direct binary or script"
	DetailLocal        = "repository-local server"
	DetailRedacted     = "needs a credential"
	DetailHostPath     = "argument references a host path"
	DetailNoImage      = "no pinned image for the launcher"
	DetailNeedsNetwork = "requires --sandbox-network bridge"
	DetailUnsupported  = "launch definition not supported"
	DetailStartLimit   = "container start time limit exceeded (an image download counts)"
	DetailRuntime      = "container runtime failed"
	DetailCanceled     = "introspection canceled by the caller"
	DetailKillFailed   = "container kill failed or timed out"
)

// StdioTarget is one stdio MCP server of the inventory.
type StdioTarget struct {
	Name     string
	LaunchID string // sl1:…
	// Canonical is the canonical launch object of the entry (mcpid.Launch.Canonical). The
	// command in the container is built from it and from nothing else.
	Canonical []byte
}

// StdioOptions are the inputs of RunStdio. The flags are those of scan-engine §8.6.
type StdioOptions struct {
	Enabled   bool          // --mcp-introspect
	AllowExec bool          // --allow-exec
	Network   string        // --sandbox-network: "" or "none", or "bridge"
	Servers   []StdioTarget // the selected stdio servers
	// Images are the entry values of the data list introspect_images, "<launcher> <image>".
	Images []string
	Host   Host // nil is a machine without a container runtime
	// Roots is required: the absolute path of every scanned root. A container runtime found
	// inside one is a file of the scanned tree and is not started (ErrUntrustedRuntime).
	Roots []string
	// Limits: Connect is the time the container has for the handshake (60 s when not
	// positive), Total the time for everything (90 s); the others are as for remote servers.
	Limits Limits
	// Timeout is required and has no default: the two time limits are waited for through it
	// only, so that the timer comes from the caller's clock. RunStdio refuses nil (ErrNoTimer).
	Timeout func(context.Context, time.Duration) (context.Context, context.CancelFunc)
	// NewID returns the unique part of a container name; nil draws it at random.
	NewID         func() string
	ClientVersion string // sent as clientInfo.version
}

// StdioResult is what RunStdio recorded. Like Result, it holds no text of a server.
type StdioResult struct {
	Servers     []ServerRecord `json:"servers"`
	Diagnostics []Diagnostic   `json:"diagnostics"`
	Executed    []string       `json:"executed"` // every program that was run, for run.executed
	Flags       []string       `json:"flags"`    // for run.flags: --sandbox-network=bridge when it was used
}

// RunStdio introspects the stdio servers of the inventory, one after the other, each inside a
// container without a host directory and without a variable of the configuration
// (scan-engine §8.6). The network is none, or bridge for a package launcher when Network is
// bridge. It does nothing unless both flags are set. A server is never started on the host:
// without docker or podman RunStdio returns ErrNoRuntime before it looks at a server, with one
// that is a file of a scanned tree it returns ErrUntrustedRuntime, and a server that cannot run
// in a container is recorded as not introspected with an introspection_unavailable diagnostic.
// A container gets the handshake and tools/list and no other call, and is killed when its time
// limit passes; a kill that fails or does not end within 10 s gives a diagnostic of its own
// (DetailKillFailed).
func RunStdio(ctx context.Context, o StdioOptions) (StdioResult, error) {
	res := StdioResult{Servers: []ServerRecord{}, Diagnostics: []Diagnostic{}, Executed: []string{}, Flags: []string{}}
	if !o.Enabled || !o.AllowExec {
		return res, nil
	}
	if o.Timeout == nil {
		return res, ErrNoTimer
	}
	network := "none"
	switch o.Network {
	case "", "none":
	case "bridge":
		network = "bridge"
		res.Flags = append(res.Flags, "--sandbox-network=bridge")
	default:
		return res, ErrSandboxNetwork
	}
	if len(o.Roots) == 0 || slices.ContainsFunc(o.Roots, func(r string) bool { return !rooted(r) }) {
		return res, ErrNoRoots
	}
	runtime, podman, err := findRuntime(o.Host, o.Roots)
	if err != nil {
		return res, err
	}
	if o.Limits.Connect <= 0 {
		o.Limits.Connect = 60 * time.Second
	}
	if o.Limits.Total <= 0 {
		o.Limits.Total = 90 * time.Second
	}
	o.Limits = o.Limits.withDefaults()
	if o.NewID == nil {
		o.NewID = func() string {
			var b [8]byte
			_, _ = rand.Read(b[:]) // never fails

			return hex.EncodeToString(b[:])
		}
	}

	images := pinnedImages(o.Images)
	for _, t := range o.Servers {
		s := ServerRecord{Name: clip(t.Name), LaunchID: t.LaunchID, Status: StatusNotIntrospected}
		code := CodeUnavailable
		image, command, net, detail := plan(t.Canonical, images, network == "bridge")
		killFailed := false
		if detail == "" {
			code = CodeFailed
			name := "secruna-introspect-" + o.NewID()
			res.Executed = append(res.Executed, runtime+" run "+image)
			var killed bool
			s, detail, killed, killFailed = inContainer(ctx, o, runtime, name, sandboxArgs(podman, name, net, image, command), s)
			if killed {
				res.Executed = append(res.Executed, runtime+" kill")
			}
		}
		if s.Status == StatusIntrospected && detail != "" { // a tool name occurs twice
			res.Diagnostics = append(res.Diagnostics, Diagnostic{Code: CodeFailed, Class: "warning", Server: s.Name, Detail: detail})
		} else if detail != "" {
			s.Reason = detail
			res.Diagnostics = append(res.Diagnostics, Diagnostic{Code: code, Class: "warning", Server: s.Name, Detail: detail})
		}
		if killFailed { // nothing confirms that the container stopped
			res.Diagnostics = append(res.Diagnostics, Diagnostic{Code: CodeFailed, Class: "warning", Server: s.Name, Detail: DetailKillFailed})
		}
		res.Servers = append(res.Servers, s)
	}

	return res, nil
}

// killLimit is the time the runtime has to kill a container. It bounds RunStdio when the
// runtime's client or daemon does not answer.
const killLimit = 10 * time.Second

// inContainer starts one container, lists the server's tools and kills the container. It
// returns the record, the detail of a failure or of a doubtful listing ("" for none), whether
// the kill was run, and whether it failed or did not end within killLimit.
func inContainer(ctx context.Context, o StdioOptions, runtime, name string, args []string, s ServerRecord) (rec ServerRecord, detail string, killed, killFailed bool) {
	proc, err := o.Host.Start(ctx, runtime, args)
	if err != nil {
		s.Status = StatusFailed

		return s, DetailRuntime, false, false
	}
	out := &limitedStream{r: proc}
	out.left.Store(o.Limits.Bytes)
	transport := &mcp.IOTransport{Reader: io.NopCloser(out), Writer: nopCloser{proc}}
	conn, _ := transport.Connect(ctx) // never fails

	type outcome struct {
		l   listing
		err error
	}
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var started atomic.Bool
	done := make(chan outcome, 1)
	go func() {
		l, err := listStdio(lctx, &session{conn: conn}, o.Limits, o.ClientVersion, func() { started.Store(true) })
		done <- outcome{l, err}
	}()

	// The limits do not end with ctx: a caller that gives up is told apart from a limit.
	startCtx, stopStart := o.Timeout(context.WithoutCancel(ctx), o.Limits.Connect)
	defer stopStart()
	totalCtx, stopTotal := o.Timeout(context.WithoutCancel(ctx), o.Limits.Total)
	defer stopTotal()
	start, total := startCtx.Done(), totalCtx.Done()
	var got outcome
	limit, listed := "", false
	for wait := true; wait; {
		select {
		case got = <-done:
			listed, wait = true, false
			// The listing runs under a context derived from ctx: when the caller gives up, both
			// channels can be ready at once and select picks one at random. A listing that ended on
			// the caller's cancel is the caller giving up, not a protocol error.
			if got.err != nil && ctx.Err() != nil {
				limit = DetailCanceled
			}
		case <-start:
			start = nil // the limit counts only until the handshake is answered
			if !started.Load() {
				limit, wait = DetailStartLimit, false
			}
		case <-total:
			limit, wait = DetailTimeLimit, false
		case <-ctx.Done():
			limit, wait = DetailCanceled, false
		}
	}
	// The container is killed in every case: closing its input does not end a server that
	// hangs, and ending the runtime's client does not end the container. The kill has a limit
	// of its own, so that a runtime that does not answer cannot hold the run.
	cancel()
	killCtx, stopKill := o.Timeout(context.WithoutCancel(ctx), killLimit)
	killFailed = o.Host.Run(killCtx, runtime, []string{"kill", name}) != nil
	stopKill()
	_ = proc.Close()
	_ = conn.Close()

	s.Status = StatusFailed
	switch {
	case limit != "":
		if !listed {
			<-done
		}

		return s, limit, true, killFailed
	case out.over.Load():
		return s, DetailByteLimit, true, killFailed
	case got.err != nil:
		return s, DetailProtocol, true, killFailed
	}
	rec, duplicates, err := record(s.Name, got.l)
	if err != nil {
		return s, DetailInvalidTool, true, killFailed
	}
	rec.Name, rec.LaunchID, rec.Status = s.Name, s.LaunchID, StatusIntrospected
	switch {
	case got.l.cut != "":
		rec.Status, rec.SurfaceHash = StatusTruncated, ""

		return rec, got.l.cut, true, killFailed
	case duplicates:
		return rec, mcpid.DuplicateToolName, true, killFailed
	}

	return rec, "", true, killFailed
}

// limitedStream counts what a container writes against the byte limit.
type limitedStream struct {
	r    io.Reader
	left atomic.Int64
	over atomic.Bool
}

func (l *limitedStream) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.left.Add(-int64(n)) < 0 {
		l.over.Store(true)

		return 0, errors.New("introspect: output size limit exceeded")
	}

	return n, err
}

// nopCloser keeps the transport from closing the container's input; inContainer closes it.
type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// listStdio is list over standard input and output: server/discover, or initialize and
// notifications/initialized on the same stream when the server does not answer it with a
// discover result, then tools/list until nextCursor is absent or a limit cuts the listing.
// started is called when the handshake is answered. Its errors are never reported.
func listStdio(ctx context.Context, s *session, lim Limits, version string, started func()) (listing, error) {
	var l listing
	info := map[string]string{"name": "secruna", "version": version}
	params := map[string]any{"_meta": map[string]any{
		mcp.MetaKeyProtocolVersion: modernVersion, mcp.MetaKeyClientInfo: info, mcp.MetaKeyClientCapabilities: map[string]any{},
	}}
	var discovered struct {
		SupportedVersions []string                   `json:"supportedVersions"`
		Instructions      *string                    `json:"instructions"`
		Meta              map[string]json.RawMessage `json:"_meta"`
	}
	var server serverInfo
	raw, err := s.call(ctx, "server/discover", params)
	if err == nil {
		err = json.Unmarshal(raw, &discovered)
	}
	if err == nil && slices.Contains(discovered.SupportedVersions, modernVersion) {
		if meta, ok := discovered.Meta[mcp.MetaKeyServerInfo]; ok && json.Unmarshal(meta, &server) != nil {
			return l, errors.New("introspect: discover result is not readable")
		}
		l.version, l.instructions = modernVersion, discovered.Instructions
	} else {
		var initialized struct {
			ProtocolVersion string     `json:"protocolVersion"`
			ServerInfo      serverInfo `json:"serverInfo"`
			Instructions    *string    `json:"instructions"`
		}
		raw, err = s.call(ctx, "initialize", map[string]any{"protocolVersion": legacyVersion, "capabilities": map[string]any{}, "clientInfo": info})
		if err == nil {
			err = json.Unmarshal(raw, &initialized)
		}
		if err == nil && !isVersion(initialized.ProtocolVersion) {
			err = errors.New("introspect: unsupported protocol version")
		}
		if err != nil {
			return l, err
		}
		if err := s.conn.Write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
			return l, fmt.Errorf("introspect: send notifications/initialized: %w", err)
		}
		l.version, l.instructions, server = initialized.ProtocolVersion, initialized.Instructions, initialized.ServerInfo
		params = map[string]any{}
	}
	started()
	l.name, l.release = server.Name, server.Version

	for page := 0; ; page++ {
		if page == lim.Pages {
			l.cut = DetailPageLimit

			return l, nil
		}
		raw, err := s.call(ctx, "tools/list", params)
		if err != nil {
			return l, err
		}
		var result struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor *string           `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &result); err != nil || result.Tools == nil {
			return l, errors.New("introspect: tools/list result is not a tool list")
		}
		l.tools = append(l.tools, result.Tools...)
		if len(l.tools) > lim.Tools {
			l.tools, l.cut = l.tools[:lim.Tools], DetailToolLimit

			return l, nil
		}
		if result.NextCursor == nil || *result.NextCursor == "" {
			return l, nil
		}
		params["cursor"] = *result.NextCursor
	}
}
