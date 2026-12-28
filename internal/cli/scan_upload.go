// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	devconfig "github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// uploadFlags are --upload, --no-upload and --upload-required of secruna scan
// (scan-engine §10.5, ADR 0033 item 2).
type uploadFlags struct {
	upload, noUpload, required bool
	workload                   workloadFlags
}

// explicit reports an explicit upload: --upload, or --upload-required, which implies it.
func (uf uploadFlags) explicit() bool { return uf.upload || uf.required }

// addUploadFlags registers the upload flags on the scan command.
func addUploadFlags(c *cobra.Command, uf *uploadFlags) {
	addWorkloadFlags(c, &uf.workload)
	c.Flags().StringVar(&uf.workload.origin, "control-url", hostedControl, "Control HTTPS origin for workload enrolment")
	c.PreRunE = func(cmd *cobra.Command, _ []string) error {
		if uf.workload.identity == "" {
			for _, flag := range []string{"control-url", "workload-token-env"} {
				if cmd.Flags().Changed(flag) {
					return usage("--" + flag + " requires --workload-identity")
				}
			}
		}
		return nil
	}
	f := c.Flags()
	f.BoolVar(&uf.upload, "upload", false, "send this run's upload projection to Control even when control.scan_upload is off (an enrolled device sends it by default); a failed upload is a warning")
	f.BoolVar(&uf.noUpload, "no-upload", false, "on an enrolled device, do not send this run's result to Control")
	f.BoolVar(&uf.required, "upload-required", false, "send the result to Control as --upload does, and exit 3 when the upload fails")
	// Runnable, not yet in help: the traced egress suite requires a case for every scan flag that help shows,
	// as for secruna config. PRIVACY.md and the changelog document the flag.
	_ = f.MarkHidden("no-upload")
}

// orgEnforcement is what the organisation of the enrolment in home enforces on this device (FR-4.21), read from
// the retained membership whose signature is checked at this read. Unverified means settings could not be read
// from a verified membership: automatic scans, secruna config, guard remove and guard pause refuse. Default is the
// guard refusal of the enrolment in ~/.secruna when home is another directory: $SECRUNA_HOME does not lift it.
type orgEnforcement struct {
	Org            string
	Uploads, Guard bool
	Unverified     bool
	Default        string
}

// The texts of the enforcement refusals. enforcementLimit states what enforcement on the device cannot do.
const (
	settingsUnverified = "the organisation's settings cannot be verified; run secruna sync, then try again"
	enforcementLimit   = "This is a setting the device honours, not a lock: anyone who can change this account's Secruna files, run secruna logout or remove Secruna can lift it; Control then sees the changed device state or the silence."
)

// readEnforcement reads the organisation's enforcement for home, and the guard refusal of ~/.secruna when that is
// another directory; a device that is not enrolled has none.
func readEnforcement(ctx context.Context, home string) orgEnforcement {
	e := enforcementIn(ctx, home)
	if d := defaultHome(); d != absoluteHome(home) {
		e.Default = enforcementIn(ctx, d).guardRefusal()
	}
	return e
}

// enforcementIn is readEnforcement for the enrolment in home alone.
func enforcementIn(ctx context.Context, home string) orgEnforcement {
	if !enrolled(home) {
		return orgEnforcement{}
	}
	s, err := controlclient.ReadOrgSettings(ctx, home)
	if err != nil {
		return orgEnforcement{Unverified: true}
	}
	e := orgEnforcement{Uploads: s.ScanUploadEnforced, Guard: s.GuardRequired}
	if dev, err := controlclient.ReadDevice(ctx, home); err == nil {
		e.Org = printable(cmp.Or(dev.OrgName, dev.OrgID))
	}
	return e
}

// locks are the configuration values the organisation fixes.
func (e orgEnforcement) locks() []devconfig.Value {
	return devconfig.OrganisationLocks(e.Uploads, e.Org)
}

// guardRefusal is the refusal of guard remove and guard pause; "" when the organisation does not require Guard.
func (e orgEnforcement) guardRefusal() string {
	switch {
	case e.Unverified:
		return settingsUnverified
	case e.Guard:
		return "Guard is required by your organisation " + e.Org + ". " + enforcementLimit
	}
	return e.Default
}

// enrolled reports whether home holds an enrolment ($SECRUNA_HOME/control/device.json).
func enrolled(home string) bool {
	if home == "" {
		return false
	}

	_, err := os.Stat(filepath.Join(home, "control", "device.json"))

	return err == nil
}

// checkUpload is made before the scan: --upload or --upload-required with --no-upload, and an explicit upload
// without an enrolment, are usage errors (exit 2).
func checkUpload(uf uploadFlags, home string) error {
	if uf.noUpload && uf.explicit() {
		return usage("--upload and --no-upload exclude each other")
	}

	if uf.workload.identity != "" {
		if !uf.explicit() || uf.noUpload {
			return usage("--workload-identity requires --upload or --upload-required")
		}
		return nil
	}
	if uf.explicit() && !enrolled(home) {
		return usage("--upload needs an enrolled device; run secruna login first")
	}

	return nil
}

// The upload modes of a run (ADR 0033 item 2).
const (
	uploadAutomatic = "automatic"
	uploadExplicit  = "explicit"
	uploadOff       = "off"
	uploadEnforced  = "enforced"
)

// uploadPlan is the upload decision of a run: Mode is "" on a device that is not enrolled (nothing is sent or
// said), automatic, explicit or enforced when an upload is due, off otherwise; Header is the line printed before
// the outcome: why nothing is sent, the warning that a stored off is ignored, or the refusal of --no-upload.
// Refused makes the run exit 2.
type uploadPlan struct {
	Mode, Header string
	Refused      bool
}

func (p uploadPlan) due() bool {
	return p.Mode == uploadAutomatic || p.Mode == uploadExplicit || p.Mode == uploadEnforced
}

// planUpload decides the upload of a run (ADR 0033 item 2): not enrolled, nothing; --upload or
// --upload-required, explicit; --no-upload or --staged, off; uploads enforced by the organisation, enforced, with
// a warning when control.scan_upload stores off; control.scan_upload off, off with the header line; otherwise
// automatic. Under enforcement --no-upload is refused: the upload is decided as without the flag and the run
// exits 2 (FR-4.21). A config.yaml that cannot be read sends nothing: the user's opt-out cannot be read.
// Organisation settings that cannot be verified refuse the scan (exit 2), with no upload, until settings can be
// verified again. Neither enforcement nor an opt-out is inferred from an unverified membership.
func planUpload(ctx context.Context, uf uploadFlags, staged bool, home string) uploadPlan {
	switch {
	case uf.workload.identity != "" && uf.explicit() && !uf.noUpload:
		return uploadPlan{Mode: uploadExplicit}
	case !enrolled(home):
		return uploadPlan{}
	case uf.explicit():
		return uploadPlan{Mode: uploadExplicit}
	}

	e := readEnforcement(ctx, home)
	if e.Unverified {
		return uploadPlan{Mode: uploadOff, Refused: true, Header: "secruna scan: refused: " + settingsUnverified + "."}
	}
	enforced := "uploads are enforced by your organisation " + e.Org

	p := uploadPlan{Mode: uploadOff}

	if uf.noUpload && e.Uploads {
		p.Refused, p.Header = true, "secruna scan: --no-upload is refused: "+enforced+". "+enforcementLimit
	}

	if staged || uf.noUpload && !e.Uploads {
		return p
	}

	// The developer's own choice, without the organisation's lock.
	v, err := devconfig.Store{Path: filepath.Join(home, "config.yaml")}.Get(ctx, "control.scan_upload")

	switch {
	case e.Uploads:
		p.Mode = uploadEnforced
		if !p.Refused && err == nil && v.Value == "off" {
			p.Header = "warning: control.scan_upload is off, but " + enforced + "; the stored setting is ignored"
		}
	case err != nil:
		p.Header = "not uploaded: config.yaml cannot be read (secruna config)"
	case v.Value == "off":
		p.Header = "not uploaded: turned off (secruna config)"
	default:
		p.Mode = uploadAutomatic
	}

	return p
}

// scanSender sends one gzip-compressed upload request, signed as the
// enrolled device, to POST /v1/device/scans with the Idempotency-Key, and
// returns the scn_ id Control stored it under.
type scanSender interface {
	SendScan(ctx context.Context, idempotencyKey string, gzipBody []byte) (string, error)
}

// scanQueuer keeps a request that could not be sent for the next secruna sync.
type scanQueuer interface {
	Put(ctx context.Context, s controlclient.ScanUpload) ([]string, error)
}

// uploadRun is what the upload step needs; the clock and the randomness of
// the client scan id are injected. Org and Host name the enrolment in the
// header line; Timeout bounds the inline attempt.
type uploadRun struct {
	Plan      uploadPlan
	Required  bool
	Fields    report.UploadFields
	Sender    scanSender
	Queue     scanQueuer
	Now       func() time.Time
	Rand      io.Reader
	Org, Host string
	Timeout   time.Duration
	// Home receives the outcome of the attempt for secruna status (state/scan-upload.json); "" records nothing.
	Home string
}

// recordUpload keeps the outcome of an upload attempt for secruna status; a failure to record is not reported:
// the upload itself is unaffected.
func recordUpload(ctx context.Context, u uploadRun, id, status string) {
	if u.Home == "" || u.Now == nil {
		return
	}
	_ = controlclient.RecordScanUpload(ctx, u.Home, controlclient.LastScanUpload{At: u.Now().UTC().Format(time.RFC3339), ID: id, Status: status})
}

// finishUpload runs after every output is written and returns the exit
// code: the scan's own code, also when the upload fails (with a warning on
// stderr, and the request queued for the next sync), unless --upload-required,
// which makes a failure exit 3. A refused --no-upload exits 2.
func finishUpload(ctx context.Context, u uploadRun, res schema.Result, code int, stderr io.Writer) int {
	if u.Plan.Refused {
		// The refused opt-out: the upload step runs as planned and the run exits 2.
		u.Plan.Refused = false
		_ = finishUpload(ctx, u, res, code, stderr)

		return ExitUsage
	}

	if u.Plan.Header != "" {
		_, _ = fmt.Fprintln(stderr, u.Plan.Header)
	}

	if !u.Plan.due() {
		return code
	}

	id, body, err := buildUpload(u, res)
	if err == nil {
		var scn string
		if scn, err = sendWithin(ctx, u, id, body); err == nil {
			_, _ = fmt.Fprintf(stderr, "uploaded to %s (%s) as %s\n", printable(u.Org), printable(u.Host), printable(scn))
			recordUpload(ctx, u, scn, "sent")
			return code
		}
	}

	// The warning never carries the error text: it may come from the server.
	text, outcome := "warning: the scan was not uploaded to Control", "failed"

	switch {
	case errors.Is(err, report.ErrUploadTooLarge):
		text += ": the upload is larger than 5 MiB uncompressed; scan fewer units per upload"
	case errors.Is(err, controlclient.ErrScanTooLarge):
		text += ": the upload is larger than Control accepts; scan fewer units per upload"
	case body != nil && u.Queue != nil && !refusedForGood(err):
		if dropped, qerr := u.Queue.Put(ctx, controlclient.ScanUpload{ClientScanID: id, Gzip: body}); qerr == nil {
			text, outcome = text+"; queued for the next secruna sync", "queued"
			if len(dropped) > 0 {
				text += fmt.Sprintf(" (the queue is full: %d older queued scans dropped)", len(dropped))
			}
		}
	}

	_, _ = fmt.Fprintln(stderr, text)
	recordUpload(ctx, u, "", outcome)

	if u.Required {
		return ExitInternal
	}

	return code
}

// refusedForGood reports a reply that sending again cannot change.
func refusedForGood(err error) bool {
	for _, e := range []error{controlclient.ErrScanRejected, controlclient.ErrScanConflict, controlclient.ErrScanTooLarge, controlclient.ErrRevoked} {
		if errors.Is(err, e) {
			return true
		}
	}

	return false
}

// buildUpload returns the client scan id and the gzip request {client_scan_id, scan}.
func buildUpload(u uploadRun, res schema.Result) (string, []byte, error) {
	if u.Sender == nil || u.Fields == nil || u.Now == nil || u.Rand == nil {
		return "", nil, errors.New("cli: no device client for scan uploads")
	}

	up, err := report.UploadProjection(res, u.Fields)
	if err != nil {
		return "", nil, err
	}

	id, err := newUUIDv7(u.Now(), u.Rand)
	if err != nil {
		return "", nil, err
	}

	body, err := report.UploadRequest(id, up)
	if err != nil {
		return "", nil, err
	}

	var gz bytes.Buffer

	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(body); err != nil {
		return "", nil, fmt.Errorf("cli: compress the upload: %w", err)
	}

	if err := zw.Close(); err != nil {
		return "", nil, fmt.Errorf("cli: compress the upload: %w", err)
	}

	return id, gz.Bytes(), nil
}

// sendWithin is the inline attempt, ended after u.Timeout.
func sendWithin(ctx context.Context, u uploadRun, id string, body []byte) (string, error) {
	if u.Timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, u.Timeout)
		defer cancel()
	}

	return u.Sender.SendScan(ctx, id, body)
}

// deviceSender sends scan uploads through the device client of the enrolment.
type deviceSender struct{ c *controlclient.Client }

func (d deviceSender) SendScan(ctx context.Context, key string, body []byte) (string, error) {
	r, err := d.c.SendScan(ctx, controlclient.ScanUpload{ClientScanID: key, Gzip: body})

	return r.ID, err
}

// errNoScanKey: the device key is loaded for a scan only when an upload is due (guard-runtime §14.2, §14.8,
// ADR 0033 item 2); a scan that sends nothing has no key.
var errNoScanKey = errors.New("cli: the device key is not available to scan uploads")

// uploadDeps are the clock, the randomness of the client scan id, the device key, the transport and the
// timeout of a scan upload; tests replace them.
type uploadDeps struct {
	now       func() time.Time
	rand      io.Reader
	key       func(context.Context) (ed25519.PrivateKey, error)
	transport controlclient.RoundTripper
	timeout   time.Duration
}

type uploadDepsKey struct{}

func withUploadDeps(ctx context.Context, d uploadDeps) context.Context {
	return context.WithValue(ctx, uploadDepsKey{}, d)
}

// newUploadRun builds the upload step of a run from the enrolment in home and the upload marks of the built-in
// rules. The device key is read from the key store when the request is signed, and only when an upload is due.
func newUploadRun(ctx context.Context, p uploadPlan, required bool, home string, b Build, all []*rules.Rule) uploadRun {
	d, ok := ctx.Value(uploadDepsKey{}).(uploadDeps)
	if !ok {
		d = uploadDeps{now: time.Now, rand: rand.Reader}
	}

	if d.key == nil {
		d.key = scanUploadKey(p.due(), home)
	}

	return deviceUploadRun(ctx, p, required, home, b, all, d)
}

// scanUploadKey is the device key source of scan uploads. It loads the key of the enrolled device from the key
// store each time a request is signed, and refuses with errNoScanKey unless an upload is due: neither a scan that
// sends nothing nor any other command reaches the key through it. A missing or unreadable key fails the upload
// (fail closed).
func scanUploadKey(due bool, home string) func(context.Context) (ed25519.PrivateKey, error) {
	return func(ctx context.Context) (ed25519.PrivateKey, error) {
		if !due {
			return nil, errNoScanKey
		}

		dev, err := controlclient.ReadDevice(ctx, home)
		if err != nil {
			return nil, err
		}

		key, _, err := keychain.Load(ctx, keychain.PurposeScanUpload, keychain.Options{Home: home, Account: dev.DeviceID, Warn: io.Discard})

		return key, err
	}
}

// deviceUploadRun is newUploadRun with its sources given. An enrolment the device client refuses leaves no
// sender: the upload then fails closed. The inline attempt connects within 3 s and ends within 15 s.
func deviceUploadRun(ctx context.Context, p uploadPlan, required bool, home string, b Build, all []*rules.Rule, d uploadDeps) uploadRun {
	marks := make(map[string][]string, len(all))
	for _, r := range all {
		marks[r.ID] = (&rules.Plan{Rule: r}).UploadFields()
	}

	u := uploadRun{
		Plan: p, Required: required, Fields: func(id string) []string { return marks[id] }, Now: d.now, Rand: d.rand,
		Timeout: cmp.Or(d.timeout, controlclient.ScanTotalTimeout),
	}

	dev, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return u
	}

	u.Queue = controlclient.ScanQueue{Home: home, Now: d.now}
	u.Home = home
	u.Org = cmp.Or(dev.OrgName, dev.OrgID)

	if o, err := url.Parse(dev.ControlURL); err == nil {
		u.Host = o.Host
	}

	transport := d.transport
	if transport == nil {
		transport = controlclient.ScanTransport()
	}

	c, err := controlclient.New(ctx, controlclient.Config{
		Home: home, Origin: dev.ControlURL, DeviceID: dev.DeviceID, Version: trimV(b.Version), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Now: d.now, Key: d.key, Transport: transport,
	})
	if err == nil {
		u.Sender = deviceSender{c}
	}

	return u
}

// errScanQueue: secruna sync could not deliver the queued scan uploads; they stay queued.
var errScanQueue = errors.New("cli: queued scan uploads not delivered")

// sendScanQueue is the scan step of secruna sync, after the event upload (guard-runtime §14.8, ADR 0033 item
// 2): it sends the queued scan uploads with the sync's device key and transport. An empty queue sends nothing.
func sendScanQueue(ctx context.Context, home string, cfg controlclient.SyncConfig) error {
	q := controlclient.ScanQueue{Home: home, Now: cfg.Now}

	items, err := q.Items(ctx)
	if err != nil {
		return errScanQueue
	}

	if len(items) == 0 {
		return nil
	}

	dev, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return errScanQueue
	}

	c, err := controlclient.New(ctx, controlclient.Config{
		Home: home, Origin: dev.ControlURL, DeviceID: dev.DeviceID, Version: cfg.Version, OS: cfg.OS, Arch: cfg.Arch,
		Now: cfg.Now, Key: cfg.Key, Transport: cfg.Transport,
	})
	if err != nil {
		return errScanQueue
	}

	send := func(ctx context.Context, s controlclient.ScanUpload) (controlclient.ScanReceipt, error) {
		r, err := c.SendScan(ctx, s)
		if err == nil {
			recordUpload(ctx, uploadRun{Home: home, Now: cfg.Now}, r.ID, "sent")
		}
		return r, err
	}

	if _, err := q.Drain(ctx, send); err != nil {
		return errScanQueue
	}

	return nil
}

// newUUIDv7 returns a UUIDv7 (RFC 9562 §5.7): 48 bits of Unix milliseconds,
// then version 7, the variant and random bits.
func newUUIDv7(at time.Time, r io.Reader) (string, error) {
	var b [16]byte

	binary.BigEndian.PutUint64(b[:8], uint64(at.UnixMilli())<<16)
	if _, err := io.ReadFull(r, b[6:]); err != nil {
		return "", fmt.Errorf("cli: client scan id: %w", err)
	}

	b[6] = 0x70 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	h := hex.EncodeToString(b[:])

	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// workloadFlags are shared by the two explicit CI enrolment entry points.
type workloadFlags struct{ identity, tokenEnv, origin string }

func addWorkloadFlags(c *cobra.Command, w *workloadFlags) {
	c.Flags().StringVar(&w.identity, "workload-identity", "", "CI identity: github, gitlab, auto or token (memory key; enrol each command)")
	c.Flags().StringVar(&w.tokenEnv, "workload-token-env", "SECRUNA_ID_TOKEN", "Environment variable holding the GitLab job token")
}

func workloadConfig(ctx context.Context, w workloadFlags, b Build) controlclient.WorkloadConfig {
	d, ok := ctx.Value(uploadDepsKey{}).(uploadDeps)
	if !ok {
		d = uploadDeps{now: time.Now, rand: rand.Reader}
	}
	return controlclient.WorkloadConfig{Identity: w.identity, TokenEnv: w.tokenEnv, Origin: strings.TrimSuffix(cmp.Or(w.origin, hostedControl), "/"), Version: trimV(b.Version), OS: runtime.GOOS, Arch: runtime.GOARCH, Getenv: tty.System(nil, nil).Getenv, Now: d.now, Random: d.rand, Transport: d.transport}
}

func finishWorkloadUpload(ctx context.Context, w workloadFlags, required bool, b Build, all []*rules.Rule, res schema.Result, code int, stderr io.Writer) int {
	cfg := workloadConfig(ctx, w, b)
	session, err := controlclient.EnrolWorkload(ctx, cfg)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "warning: workload enrolment failed; the scan was not uploaded to Control")
		if required {
			return ExitInternal
		}
		return code
	}
	defer session.Close()
	marks := make(map[string][]string, len(all))
	for _, r := range all {
		marks[r.ID] = (&rules.Plan{Rule: r}).UploadFields()
	}
	u := uploadRun{Plan: uploadPlan{Mode: uploadExplicit}, Required: required, Fields: func(id string) []string { return marks[id] }, Now: cfg.Now, Rand: cfg.Random, Timeout: controlclient.ScanTotalTimeout, Sender: session, Org: "CI", Host: "Control"}
	return finishUpload(ctx, u, res, code, stderr)
}
