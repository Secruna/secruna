// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package introspect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/mcpid"
)

// The protocol revisions of the handshake: server/discover is sent with modernVersion, and
// the initialize fallback with legacyVersion (scan-engine §8.6, row "Protocol").
const (
	modernVersion = "2026-07-28"
	legacyVersion = "2025-06-18"
)

// wellKnownResource is the path of an OAuth protected-resource document (RFC 9728).
const wellKnownResource = "/.well-known/oauth-protected-resource"

// Status is the outcome of the introspection of one server.
type Status string

// The outcomes. Only StatusIntrospected carries a surface_hash.
const (
	StatusIntrospected    Status = "introspected"
	StatusTruncated       Status = "truncated" // the listing was cut at a limit
	StatusFailed          Status = "failed"
	StatusNotIntrospected Status = "not_introspected"
)

// Diagnostic codes (scan-engine §3.3, §8.6).
const (
	CodeRefused       = "introspection_refused" // warning: the server was not contacted
	CodeFailed        = "introspection_failed"  // warning: the record is absent, partial or doubtful
	CodeHeaderNotSent = "header_withheld"       // info: a configured header was not sent (Run)
)

// The details of diagnostics and the reasons of servers. They are a closed set of constants:
// no detail carries text from a server, a URL, a header value or an error message.
const (
	DetailNeedsAllowExec = "requires --allow-exec"
	DetailStdio          = "stdio introspection is not available"
	DetailTransport      = "transport not supported"
	DetailNeedsHTTPS     = "requires an https URL"
	DetailBadURL         = "URL cannot be resolved"
	DetailNoMatch        = "--mcp-server matches no server"
	DetailTimeLimit      = "time limit exceeded"
	DetailByteLimit      = "response size limit exceeded"
	DetailPageLimit      = "tools/list cut at the page limit"
	DetailToolLimit      = "tools/list cut at the tool limit"
	DetailRedirect       = "redirect to another host refused"
	DetailAuthRequired   = "authentication required"
	DetailAccessRefused  = "access refused (HTTP 403)"
	DetailConnect        = "connection failed"
	DetailProtocol       = "protocol error"
	DetailInvalidTool    = "invalid tool object"
	DetailHeaderWithheld = "configured header not sent"
)

// maxRecordedText is the longest recorded form, in bytes, of a string that a server or a
// configuration file controls (server name and version, tool name, header name).
const maxRecordedText = 128

// parallelServers is the number of servers that Run introspects at the same time.
const parallelServers = 8

// Target is one MCP server of the inventory.
type Target struct {
	Name      string
	LaunchID  string            // sl1:…
	Transport string            // stdio, http, sse, ws
	Scope     string            // user, managed, project, local
	URL       string            // as configured
	Headers   map[string]string // configured header values, unredacted; never recorded or output
}

// Options are the inputs of Run. The flags are those of scan-engine §8.6.
type Options struct {
	Enabled           bool     // --mcp-introspect
	AllowExec         bool     // --allow-exec
	Select            []string // --mcp-server NAME|sl1:…; empty selects every server
	WithConfigHeaders bool     // --introspect-with-config-headers
	AllowHeaderHosts  []string // --allow-header-host HOST
	Servers           []Target // the inventory
	// Env resolves the variable references in configured header values (see ApplyConfigHeaders);
	// nil resolves nothing. It is called for several servers at the same time.
	Env func(name string) (value string, ok bool)
	// Transport is the HTTP transport; nil is the default one: TLS 1.2 or later, system
	// roots, the proxy of the environment. Limits.Connect applies to any transport.
	Transport     http.RoundTripper
	Limits        Limits // fields that are not positive take DefaultLimits
	ClientVersion string // sent as clientInfo.version
}

// Result is what Run recorded. Every member can be written to a report: it holds no
// description or instruction text and no header value.
type Result struct {
	Servers      []ServerRecord `json:"servers"`
	NetworkHosts []string       `json:"network_hosts"` // every host a request was sent to; sorted
	Diagnostics  []Diagnostic   `json:"diagnostics"`
}

// ServerRecord is the record of one selected server (scan-engine §8.6, row "Recorded").
type ServerRecord struct {
	Name               string `json:"name"`
	LaunchID           string `json:"launch_id"`
	Status             Status `json:"status"`
	Reason             string `json:"reason,omitempty"`       // one of the Detail constants
	AuthPosture        string `json:"auth_posture,omitempty"` // oauth, static_header, none, unknown
	ProtocolVersion    string `json:"protocol_version,omitempty"`
	ServerName         string `json:"server_name,omitempty"`
	ServerVersion      string `json:"server_version,omitempty"`
	InstructionsLength int    `json:"instructions_length"`
	SurfaceHash        string `json:"surface_hash,omitempty"` // ss1:…; only for a complete listing
	Tools              []Tool `json:"tools,omitempty"`        // sorted by name, then by tool_hash

	texts []model.MCPTool // in memory only; see Texts
}

// Tool is the record of one tool.
type Tool struct {
	Name              string          `json:"name"`
	ToolHash          string          `json:"tool_hash"`          // st1:…
	DescriptionLength *int            `json:"description_length"` // code points; nil when the input schema could not be read
	Annotations       map[string]bool `json:"annotations,omitempty"`
	AnnotationsTrust  string          `json:"annotations_trust"` // always self_declared
	HiddenChars       []string        `json:"hidden_chars"`      // classes of invisible characters in the tool's texts
}

// Diagnostic is one diagnostic of Run. Detail is one of the Detail constants.
type Diagnostic struct {
	Code   string `json:"code"`
	Class  string `json:"class"`
	Server string `json:"server,omitempty"`
	Header string `json:"header,omitempty"` // header name, for header_withheld
	Select string `json:"select,omitempty"` // the --mcp-server value, for DetailNoMatch
	Detail string `json:"detail"`
}

// Listing returns the line that lists the server in a report, for example
// "not introspected (requires --allow-exec)".
func (s ServerRecord) Listing() string {
	switch s.Status {
	case StatusIntrospected:
		return "introspected"
	case StatusTruncated:
		return "introspected in part (" + s.Reason + ")"
	case StatusFailed:
		return "introspection failed (" + s.Reason + ")"
	case StatusNotIntrospected:
	}

	return "not introspected (" + s.Reason + ")"
}

// Texts returns what the server said, for the tool-description rules: one model.MCPTool per
// tool, in the order of Tools. The texts are kept in memory only and are never encoded or
// printed with the record.
func (s ServerRecord) Texts() []model.MCPTool { return s.texts }

// Format implements fmt.Formatter: every verb prints the record without the texts.
func (s ServerRecord) Format(f fmt.State, verb rune) {
	type printed ServerRecord // no methods, so no recursion
	p := printed(s)
	p.texts = nil
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), p)
}

// Run introspects the selected servers of the inventory, up to parallelServers at the same
// time, and returns one record per selected server in inventory order. It does nothing unless
// o.Enabled. A remote server gets the handshake and tools/list and no other method; besides,
// the SDK transport ends a session the server opened with an HTTP DELETE, and after a 401
// without a challenge up to two GETs ask the same host for its protected-resource document. A
// server that is not contacted is recorded with the reason. Run returns no text that a server
// sent, except the bounded server name, server version and tool names.
func Run(ctx context.Context, o Options) Result {
	res := Result{Servers: []ServerRecord{}, NetworkHosts: []string{}, Diagnostics: []Diagnostic{}}
	if !o.Enabled {
		return res
	}
	lim := o.Limits.withDefaults()
	if o.Transport == nil {
		o.Transport = defaultTransport()
	}
	if tr, ok := o.Transport.(interface{ CloseIdleConnections() }); ok {
		defer tr.CloseIdleConnections()
	}

	matched := make([]bool, len(o.Select))
	var picked []Target
	for _, t := range o.Servers {
		pick := len(o.Select) == 0
		for i, sel := range o.Select {
			if sel == t.Name || sel == t.LaunchID {
				matched[i], pick = true, true
			}
		}
		if pick {
			picked = append(picked, t)
		}
	}

	type outcome struct {
		server ServerRecord
		host   string
		diags  []Diagnostic
	}
	outcomes := make([]outcome, len(picked))
	slots := make(chan struct{}, parallelServers)
	var wg sync.WaitGroup
	for i, t := range picked {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			s, host, diags := introspectOne(ctx, t, o, lim)
			outcomes[i] = outcome{s, host, diags}
		})
	}
	wg.Wait()
	for _, out := range outcomes {
		res.Servers = append(res.Servers, out.server)
		res.Diagnostics = append(res.Diagnostics, out.diags...)
		if out.host != "" && !slices.Contains(res.NetworkHosts, out.host) {
			res.NetworkHosts = append(res.NetworkHosts, out.host)
		}
	}
	for i, m := range matched {
		if !m {
			res.Diagnostics = append(res.Diagnostics, Diagnostic{Code: CodeRefused, Class: "warning", Select: clip(o.Select[i]), Detail: DetailNoMatch})
		}
	}
	slices.Sort(res.NetworkHosts)

	return res
}

// introspectOne returns the record of t, the host that was contacted ("" for none) and the
// diagnostics.
func introspectOne(ctx context.Context, t Target, o Options, lim Limits) (s ServerRecord, host string, diags []Diagnostic) {
	// The name comes from a configuration file, maybe a repository's: it is recorded clipped.
	label := clip(t.Name)
	s = ServerRecord{Name: label, LaunchID: t.LaunchID, Status: StatusNotIntrospected}
	end := func(status Status, code, detail string) (ServerRecord, string, []Diagnostic) {
		s.Status, s.Reason = status, detail

		return s, host, append(diags, Diagnostic{Code: code, Class: "warning", Server: label, Detail: detail})
	}

	u, err := url.Parse(t.URL)
	switch {
	case t.Transport == "stdio" && !o.AllowExec:
		return end(StatusNotIntrospected, CodeRefused, DetailNeedsAllowExec)
	case t.Transport == "stdio":
		return end(StatusNotIntrospected, CodeRefused, DetailStdio)
	case t.Transport != "http":
		return end(StatusNotIntrospected, CodeRefused, DetailTransport)
	case err != nil || u.Host == "" || strings.Contains(t.URL, "${"):
		return end(StatusNotIntrospected, CodeRefused, DetailBadURL)
	case u.Scheme != "https":
		return end(StatusNotIntrospected, CodeRefused, DetailNeedsHTTPS)
	}

	configured, diags := remoteHeaders(u, t, o)

	// Credentials in the URL are never sent: the HTTP client would send them as Basic
	// authorization, and requests are unauthenticated unless configured headers are sent.
	u.User = nil

	ctx, cancel := context.WithTimeoutCause(ctx, lim.Total, errTotalLimit)
	defer cancel()
	g := newGuard(ctx, o.Transport, u, configured, lim)
	client := &http.Client{Transport: g}

	l, err := list(ctx, g, client, u.String(), lim, o.ClientVersion)
	if g.contacted.Load() {
		host = u.Hostname()
		if p := u.Port(); p != "" && p != "443" {
			host = net.JoinHostPort(host, p)
		}
	}
	switch {
	case g.challenge.Load(), g.unauthorized.Load() && protectedResource(ctx, client, u):
		s.AuthPosture = "oauth"
	case len(t.Headers) > 0:
		s.AuthPosture = "static_header"
	case err == nil:
		s.AuthPosture = "none"
	default:
		s.AuthPosture = "unknown"
	}
	if err != nil {
		return end(StatusFailed, CodeFailed, g.failure())
	}

	rec, duplicates, err := record(label, l)
	if err != nil {
		return end(StatusFailed, CodeFailed, DetailInvalidTool)
	}
	rec.Name, rec.LaunchID, rec.AuthPosture = s.Name, s.LaunchID, s.AuthPosture
	s = rec
	if duplicates {
		diags = append(diags, Diagnostic{Code: CodeFailed, Class: "warning", Server: label, Detail: mcpid.DuplicateToolName})
	}
	if l.cut != "" {
		s.SurfaceHash = ""

		return end(StatusTruncated, CodeFailed, l.cut)
	}
	s.Status = StatusIntrospected

	return s, host, diags
}

// remoteHeaders reserves transport headers before applying the shared credential policy.
// A configured session or protocol header must never replace the SDK's negotiated value,
// even on requests where the SDK intentionally leaves that header absent.
func remoteHeaders(u *url.URL, t Target, o Options) (http.Header, []Diagnostic) {
	headers := maps.Clone(t.Headers)
	var withheld []string
	if o.WithConfigHeaders {
		for name := range headers {
			if isTransportHeader(name) {
				delete(headers, name)
				withheld = append(withheld, name)
			}
		}
	}
	configured := &http.Request{URL: u, Header: http.Header{}}
	for _, d := range ApplyConfigHeaders(configured, Server{Name: t.Name, Scope: t.Scope, Headers: headers}, HeaderOptions{
		WithConfigHeaders: o.WithConfigHeaders, AllowHeaderHosts: o.AllowHeaderHosts, LookupEnv: o.Env,
	}) {
		withheld = append(withheld, d.Header)
	}
	slices.Sort(withheld)
	var diags []Diagnostic
	for _, name := range withheld {
		diags = append(diags, Diagnostic{Code: CodeHeaderNotSent, Class: "info", Server: clip(t.Name), Header: clip(name), Detail: DetailHeaderWithheld})
	}

	return configured.Header, diags
}

// protectedResource reports whether the server's host publishes an OAuth protected-resource
// document. The request carries no configured header and counts against the limits.
func protectedResource(ctx context.Context, client *http.Client, u *url.URL) bool {
	for _, p := range slices.Compact([]string{wellKnownResource + strings.TrimSuffix(u.Path, "/"), wellKnownResource}) {
		probe := url.URL{Scheme: "https", Host: u.Host, Path: p}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.String(), nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		var doc struct {
			Resource string `json:"resource"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc)
		_ = resp.Body.Close()
		if err == nil && resp.StatusCode == http.StatusOK && doc.Resource != "" {
			return true
		}
	}

	return false
}

// listing is what one server answered: the handshake result and the tool objects as received.
type listing struct {
	version      string
	name         *string
	release      *string
	instructions *string
	tools        []json.RawMessage
	cut          string // DetailPageLimit or DetailToolLimit when the listing was cut
}

// serverInfo is serverInfo of an initialize result or of the _meta of a discover result.
type serverInfo struct {
	Name    *string `json:"name"`
	Version *string `json:"version"`
}

// session sends requests over one connection of the SDK's streamable HTTP transport. The
// methods it is given are the only messages this package sends: a request or a notification
// from the server is read past and never answered.
type session struct {
	conn mcp.Connection
	next int64
}

func (s *session) call(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("introspect: encode %s: %w", method, err)
	}
	s.next++
	id, err := jsonrpc.MakeID(float64(s.next))
	if err != nil {
		return nil, fmt.Errorf("introspect: request id: %w", err)
	}
	if err := s.conn.Write(ctx, &jsonrpc.Request{ID: id, Method: method, Params: raw}); err != nil {
		return nil, fmt.Errorf("introspect: send %s: %w", method, err)
	}
	for {
		msg, err := s.conn.Read(ctx)
		if err != nil {
			return nil, fmt.Errorf("introspect: answer to %s: %w", method, err)
		}
		if resp, ok := msg.(*jsonrpc.Response); ok && resp.ID == id {
			if resp.Error != nil {
				return nil, fmt.Errorf("introspect: %s refused: %w", method, resp.Error)
			}

			return resp.Result, nil
		}
	}
}

// list runs the handshake (server/discover, or initialize and notifications/initialized when
// the server does not answer it with a discover result) and reads tools/list until nextCursor
// is absent or a limit cuts the listing. Its errors are never reported: the detail of a
// failure comes from the guard.
func list(ctx context.Context, g *guard, client *http.Client, endpoint string, lim Limits, version string) (listing, error) {
	var l listing
	transport := &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: client, MaxRetries: -1, DisableStandaloneSSE: true}
	conn, err := transport.Connect(ctx)
	if err != nil {
		return l, fmt.Errorf("introspect: connect: %w", err)
	}
	s := &session{conn: conn}
	defer func() { _ = s.conn.Close() }()

	info := map[string]string{"name": "secruna", "version": version}
	params := map[string]any{"_meta": map[string]any{
		mcp.MetaKeyProtocolVersion: modernVersion, mcp.MetaKeyClientInfo: info, mcp.MetaKeyClientCapabilities: map[string]any{},
	}}
	var discovered struct {
		SupportedVersions []string                   `json:"supportedVersions"`
		Instructions      *string                    `json:"instructions"`
		Meta              map[string]json.RawMessage `json:"_meta"`
	}
	raw, err := s.call(ctx, "server/discover", params)
	if err == nil {
		err = json.Unmarshal(raw, &discovered)
	}
	var server serverInfo
	if err == nil && slices.Contains(discovered.SupportedVersions, modernVersion) {
		if meta, ok := discovered.Meta[mcp.MetaKeyServerInfo]; ok {
			err = json.Unmarshal(meta, &server)
		}
		if err != nil {
			return l, fmt.Errorf("introspect: discover result: %w", err)
		}
		l.version, l.instructions = modernVersion, discovered.Instructions
	} else {
		if ctx.Err() != nil || !g.answered.Load() || g.over.Load() || g.foreign.Load() || g.unauthorized.Load() {
			return l, errors.New("introspect: server/discover failed")
		}
		_ = s.conn.Close()
		if s.conn, err = transport.Connect(ctx); err != nil {
			return l, fmt.Errorf("introspect: connect: %w", err)
		}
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
		g.version.Store(initialized.ProtocolVersion)
		if err := s.conn.Write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
			return l, fmt.Errorf("introspect: send notifications/initialized: %w", err)
		}
		l.version, l.instructions, server = initialized.ProtocolVersion, initialized.Instructions, initialized.ServerInfo
		params = map[string]any{}
	}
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

// isVersion reports whether v has the form of a protocol revision, YYYY-MM-DD.
func isVersion(v string) bool {
	if len(v) != len(legacyVersion) {
		return false
	}
	for i, c := range []byte(v) {
		if dash := i == 4 || i == 7; dash != (c == '-') || !dash && (c < '0' || c > '9') {
			return false
		}
	}

	return true
}

// record builds the record of a listing: the hashes of pkg/mcpid over the tool objects as
// received, and per tool the length and the classes that model.MCPToolNode computes for the
// rules. duplicates reports a tool name that occurs twice. A tool that is not an object with
// string texts is an error, and then nothing is recorded.
func record(server string, l listing) (s ServerRecord, duplicates bool, err error) {
	surface, err := mcpid.SurfaceHash(mcpid.SurfaceInput{ServerName: l.name, ServerVersion: l.release, Instructions: l.instructions, Tools: l.tools})
	if err != nil {
		return ServerRecord{}, false, fmt.Errorf("introspect: %w", err)
	}
	type entry struct {
		name string
		tool Tool
		text model.MCPTool
	}
	entries := make([]entry, 0, len(l.tools))
	for _, raw := range l.tools {
		var m struct {
			Name        string          `json:"name"`
			Title       *string         `json:"title"`
			Description *string         `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
			Annotations json.RawMessage `json:"annotations"`
		}
		hash, err := mcpid.ToolHash(raw)
		if err == nil {
			err = json.Unmarshal(raw, &m)
		}
		if err != nil {
			return ServerRecord{}, false, fmt.Errorf("introspect: tool: %w", err)
		}
		text := model.MCPTool{
			Server: server, Name: m.Name, Title: m.Title, Description: m.Description, InputSchema: m.InputSchema,
			Annotations: m.Annotations, Instructions: l.instructions, ToolHash: hash,
		}
		tool := Tool{Name: clip(m.Name), ToolHash: hash, AnnotationsTrust: model.AnnotationsSelfDeclared}
		for _, f := range model.MCPToolNode(model.Node{}, text).Fields {
			switch n, known := f.Value.Int(); {
			case f.Key == "description_length" && known:
				length := int(n)
				tool.DescriptionLength = &length
			case f.Key == "hidden_chars" && !f.Value.IsUnknown():
				tool.HiddenChars = []string{}
				for _, class := range f.Value.Items() {
					c, _ := class.Str()
					tool.HiddenChars = append(tool.HiddenChars, c)
				}
			}
		}
		// Only the boolean hints are recorded: the other annotation members are free text.
		var hints map[string]json.RawMessage
		_ = json.Unmarshal(m.Annotations, &hints)
		for _, hint := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
			if v := bytes.TrimSpace(hints[hint]); bytes.Equal(v, []byte("true")) || bytes.Equal(v, []byte("false")) {
				if tool.Annotations == nil {
					tool.Annotations = map[string]bool{}
				}
				tool.Annotations[hint] = v[0] == 't'
			}
		}
		entries = append(entries, entry{name: m.Name, tool: tool, text: text})
	}
	slices.SortStableFunc(entries, func(a, b entry) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}

		return strings.Compare(a.tool.ToolHash, b.tool.ToolHash)
	})

	s = ServerRecord{ProtocolVersion: l.version, SurfaceHash: surface.Hash, Tools: []Tool{}}
	if l.name != nil {
		s.ServerName = clip(*l.name)
	}
	if l.release != nil {
		s.ServerVersion = clip(*l.release)
	}
	if l.instructions != nil {
		s.InstructionsLength = utf8.RuneCountInString(*l.instructions)
	}
	for _, e := range entries {
		s.Tools = append(s.Tools, e.tool)
		s.texts = append(s.texts, e.text)
	}

	return s, len(surface.DuplicateNames) > 0, nil
}

// clip returns the recorded form of a string that a server or a configuration file controls:
// every character that is not printable or is invisible is written as \u{…}, and the result
// is cut to at most maxRecordedText bytes.
func clip(s string) string {
	var b strings.Builder
	for _, r := range s {
		piece := string(r)
		if !unicode.IsPrint(r) || invisible(r) {
			piece = fmt.Sprintf(`\u{%X}`, r)
		}
		if b.Len()+len(piece) > maxRecordedText {
			break
		}
		b.WriteString(piece)
	}

	return b.String()
}

// invisible reports the characters that unicode.IsPrint accepts although they show nothing:
// variation selectors, the characters that Unicode lists as ignorable by default (such as the
// combining grapheme joiner and the Hangul fillers), and the blanks that no Unicode property
// marks: braille, Khitan filler, Egyptian hieroglyph blanks and musical null notehead.
func invisible(r rune) bool {
	switch r {
	case 0x2800, 0x13441, 0x13442, 0x16FE4, 0x1D159:
		return true
	}

	return unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}
