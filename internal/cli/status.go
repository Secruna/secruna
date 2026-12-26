// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	devconfig "github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/managed"
)

// statusReport is the secruna.status/v1 document (ADR 0033 item 4, FR-4.20). A device that is not enrolled has
// only Schema and Enrolled.
type statusReport struct {
	Schema     string           `json:"schema"`
	Enrolled   bool             `json:"enrolled"`
	Enrolment  *statusEnrolment `json:"enrolment,omitempty"`
	Sync       *statusSync      `json:"sync,omitempty"`
	ScanUpload *statusUpload    `json:"scan_upload,omitempty"`
	Events     *statusEvents    `json:"events,omitempty"`
}

type statusEnrolment struct {
	Organisation string `json:"organisation"`
	User         string `json:"user"`
	DeviceID     string `json:"device_id"`
	DeviceLabel  string `json:"device_label"`
	ControlHost  string `json:"control_host"`
	Method       string `json:"method"`
	Identity     string `json:"identity"`
}

type statusSync struct {
	Timer         string  `json:"timer"`
	LastSyncAt    *string `json:"last_sync_at"`
	BundleVersion *int64  `json:"bundle_version"`
}

// statusUploadSetting is the effective control.scan_upload, its source and the sentence status shows for both.
type statusUploadSetting struct {
	Mode    string `json:"mode"`
	Source  string `json:"source"`
	Summary string `json:"summary"`
}

// statusUpload is the scan upload part; nil Queued means the queue could not be read.
type statusUpload struct {
	statusUploadSetting
	controlclient.ScanUploads
	Queued *int `json:"queued"`
}

type statusEvents struct {
	UploadedThroughSeq *int64 `json:"uploaded_through_seq"`
}

// errStatusEnrolment: control/device.json exists but cannot be read; the device is not reported as not enrolled.
var errStatusEnrolment = errors.New("the enrolment in control/device.json cannot be read; run secruna login again")

// errOrgSettingsNotAssessed: no held membership copy verifies, so the effective control.scan_upload is unknown.
var errOrgSettingsNotAssessed = errors.New("organisation settings not assessed")

// newStatus is secruna status [--format table|json]. It reads local state only and contacts no host.
func newStatus(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	var format string
	c := &cobra.Command{
		Use:   "status",
		Short: "Show this device's enrolment, sync and scan upload state",
		Long: "Shows the enrolment of this device (organisation, user, device, Control host, method), the sync timer, the last sync\n" +
			"and the bundle version, whether scan results are uploaded and why (default, your setting, your organisation, your\n" +
			"IT department), the last scan upload and the queued ones. On a device that is not enrolled it prints \"not enrolled\".",
		Args: cobra.NoArgs,
		// Runnable, not yet in root help: PRIVACY.md lists every command help shows.
		Hidden: true,
		RunE: func(*cobra.Command, []string) error {
			if format != "table" && format != "json" {
				return usage("--format must be table or json")
			}
			home := secrunaHome()
			r, err := buildStatus(ctx, home, statusStore(home))
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "secruna status: %v\n", err)
				*code = ExitInternal
				return nil
			}
			if format == "table" {
				_, _ = io.WriteString(stdout, strings.Join(statusLines(r), "\n")+"\n")
				return nil
			}
			raw, err := json.MarshalIndent(r, "", "  ")
			if err != nil {
				return err
			}
			_, _ = stdout.Write(append(raw, '\n'))
			return nil
		},
	}
	c.Flags().StringVar(&format, "format", "table", "output format: table or json")
	return c
}

func statusStore(home string) devconfig.Store {
	return devconfig.Store{Path: filepath.Join(home, "config.yaml")}
}

// buildStatus reads the enrolment, sync state, upload setting, last upload and queue of home.
func buildStatus(ctx context.Context, home string, store devconfig.Store) (statusReport, error) {
	r := statusReport{Schema: "secruna.status/v1"}
	if home == "" {
		return r, nil
	}
	// An enrolment that cannot be examined counts as enrolled, as for scan uploads and doctor.
	if _, err := os.Lstat(filepath.Join(home, "control", "device.json")); errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	d, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return r, errStatusEnrolment
	}
	r.Enrolled = true
	host := ""
	if u, err := url.Parse(d.ControlURL); err == nil {
		host = u.Host
	}
	m := loadManaged(ctx)
	method, identity := enrolmentMethod(d, m)
	r.Enrolment = &statusEnrolment{
		Organisation: cmp.Or(d.OrgName, d.OrgID), User: d.User, DeviceID: d.DeviceID, DeviceLabel: d.Label,
		ControlHost: host, Method: method, Identity: identity,
	}
	// Reject oversized enrolment fields instead of emitting a document outside status/v1.
	for _, value := range []string{r.Enrolment.Organisation, d.User, d.Label, host} {
		if utf8.RuneCountInString(value) > 256 {
			return r, errors.New("enrolment not assessed: field exceeds status limit")
		}
	}
	r.Sync, r.Events = &statusSync{Timer: deviceTimer(ctx, home)}, &statusEvents{}
	s, err := controlclient.ReadSyncSummary(ctx, home)
	if err != nil {
		return r, fmt.Errorf("sync not assessed: %w", err)
	}
	if s.LastSyncAt != "" {
		r.Sync.LastSyncAt = &s.LastSyncAt
	}
	r.Events.UploadedThroughSeq = &s.UploadedThroughSeq
	held, err := controlclient.ReadHeld(ctx, home)
	if err != nil {
		return r, fmt.Errorf("bundle not assessed: %w", err)
	}
	if held.Bundle != nil {
		v := held.Bundle.BundleVersion
		r.Sync.BundleVersion = &v
	}
	// The organisation's lock, from the verified membership, comes before any other source (FR-4.21).
	e := readEnforcement(ctx, home)
	if e.Unverified {
		return r, errOrgSettingsNotAssessed
	}
	store.Locks = append(e.locks(), store.Locks...)
	r.ScanUpload = &statusUpload{statusUploadSetting: uploadSetting(ctx, store)}
	if r.ScanUpload.Source == "unreadable" {
		return r, errors.New("scan upload setting not assessed")
	}
	// lock_settings fixes on. A stored off from before it still stops the scan's upload, so status shows that off.
	if locks := managedLocks(m); len(locks) > 0 && r.ScanUpload.Mode == "on" {
		store.Locks = append(store.Locks, locks...)
		r.ScanUpload.statusUploadSetting = uploadSetting(ctx, store)
	}
	r.ScanUpload.ScanUploads, err = controlclient.ReadScanUploads(ctx, home)
	if err != nil {
		return r, fmt.Errorf("last scan upload not assessed: %w", err)
	}
	if ids, err := (controlclient.ScanQueue{Home: home}).Items(ctx); err == nil {
		n := len(ids)
		r.ScanUpload.Queued = &n
	}
	return r, nil
}

// enrolmentMethod is how the device was enrolled and whether a person confirmed its user. device.json does not
// record it: no user, or the user that the trusted managed configuration of the same Control asserts, is taken as a
// token enrolment, whose user is asserted and not verified.
func enrolmentMethod(d controlclient.Device, m managed.Result) (method, identity string) {
	if d.User == "unclaimed" || m.State == managed.StateTrusted && m.Config.ControlURL == d.ControlURL && m.Config.AssertedUser == d.User {
		return "token", "asserted"
	}
	return "interactive", "verified"
}

// uploadSetting is the effective control.scan_upload and its source. A config.yaml that cannot be read is off, as
// for secruna scan, which then sends nothing.
func uploadSetting(ctx context.Context, s devconfig.Store) statusUploadSetting {
	unreadable := statusUploadSetting{Mode: "off", Source: "unreadable", Summary: "off (config.yaml cannot be read)"}
	v, err := s.Get(ctx, "control.scan_upload")
	if err != nil || (v.Value != "on" && v.Value != "off") {
		return unreadable
	}
	out := statusUploadSetting{Mode: v.Value, Source: string(v.Source)}
	switch v.Source {
	case devconfig.SourceDefault:
		out.Summary = v.Value + " (default)"
	case devconfig.SourceUser:
		out.Summary = v.Value + " (your setting)"
	case devconfig.SourceOrganisation:
		if v.Value == "on" {
			out.Mode = "enforced"
		}
		out.Summary = map[bool]string{true: "enforced by your organisation", false: "off (set by your organisation)"}[v.Value == "on"]
	case devconfig.SourceManaged:
		out.Summary = v.Value + " (managed by your IT department)"
	default:
		return unreadable
	}
	return out
}

// statusLines is the table of secruna status, one line per part and, if a value was cut, one that names it;
// the doctor Control check prints the same lines.
func statusLines(r statusReport) []string {
	if !r.Enrolled {
		return []string{"not enrolled · secruna login enrols it"}
	}
	e, s, u := r.Enrolment, r.Sync, r.ScanUpload
	bundle, queued, events := "—", "not assessed", "not assessed"
	if s.BundleVersion != nil {
		bundle = fmt.Sprintf("v%d", *s.BundleVersion)
	}
	if u.Queued != nil {
		queued = fmt.Sprint(*u.Queued)
	}
	if r.Events.UploadedThroughSeq != nil {
		events = fmt.Sprint(*r.Events.UploadedThroughSeq)
	}
	last := "—"
	if u.Last != nil {
		last = strings.Join(strings.Fields(statusTime(&u.Last.At)+" "+u.Last.ID+" "+u.Last.Status), " ")
	}
	if u.LastSent != nil {
		last += " (last sent " + strings.TrimSpace(statusTime(&u.LastSent.At)+" "+u.LastSent.ID) + ")"
	}
	lines := []string{
		fmt.Sprintf("%-14s%s (%s) · enrolled in %s (%s) as %s · method %s, identity %s", "device", printable(e.DeviceLabel), printable(e.DeviceID),
			printable(e.Organisation), printable(e.ControlHost), printable(cmp.Or(e.User, "—")), e.Method, e.Identity),
		fmt.Sprintf("%-14stimer %s · last %s · bundle %s", "sync", s.Timer, statusTime(s.LastSyncAt), bundle),
		fmt.Sprintf("%-14s%s · last %s · queued %s", "scan upload", u.Summary, last, queued),
		fmt.Sprintf("%-14suploaded through seq %s", "events", events),
	}
	// printable cuts a value over maxField, which status/v1 allows (a label is shorter): say which were cut.
	var cut []string
	for _, f := range [][2]string{{"organisation", e.Organisation}, {"host", e.ControlHost}, {"user", e.User}} {
		if utf8.RuneCountInString(printable(f[1])) > maxField {
			cut = append(cut, f[0])
		}
	}
	if len(cut) > 0 {
		lines = append(lines, fmt.Sprintf("%-14s%s · full values: secruna status --format json", "shortened", strings.Join(cut, ", ")))
	}
	return lines
}

// statusTime is an RFC 3339 time as "2006-01-02 15:04 UTC"; "—" when absent, "not assessed" when invalid.
func statusTime(at *string) string {
	if at == nil {
		return "—"
	}
	t, err := time.Parse(time.RFC3339Nano, *at)
	if err != nil {
		return "not assessed"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// withStatusBlock adds the status lines of home to the doctor Control check (FR-4.20).
func withStatusBlock(ctx context.Context, home string, res doctor.Result) doctor.Result {
	r, err := buildStatus(ctx, home, statusStore(home))
	if err != nil {
		res.Block = []string{"status not assessed: " + err.Error()}
		if res.Status == doctor.StatusOK {
			res.Status = doctor.StatusWarn
		}
		return res
	}
	res.Block = statusLines(r)
	return res
}

// statusStateMembers sets the scan_upload and enrolment members of the device-state report (guard-runtime §14.7,
// ADR 0033 item 4) from the status of home. When the organisation settings cannot be verified, the effective
// upload setting is unknown: scan_upload is left out (not assessed) and the rest of the report is still sent, so
// that Control keeps seeing the device.
func statusStateMembers(ctx context.Context, home string, report *controlclient.DeviceState) error {
	r, err := buildStatus(ctx, home, statusStore(home))
	if errors.Is(err, errOrgSettingsNotAssessed) && r.Enrolment != nil {
		raw, err := json.Marshal(map[string]any{"enrolment": map[string]string{"method": r.Enrolment.Method, "identity": r.Enrolment.Identity}})
		if err != nil {
			return err
		}
		report.ScanUpload = nil
		return json.Unmarshal(raw, report)
	}
	if err != nil || !r.Enrolled {
		return cmp.Or(err, errStatusEnrolment)
	}
	type scanUpload struct {
		Mode         string `json:"mode"`
		Source       string `json:"source"`
		Queued       *int   `json:"queued,omitempty"`
		LastUploadAt string `json:"last_upload_at,omitempty"`
		LastUploadID string `json:"last_upload_id,omitempty"`
	}
	upload := scanUpload{Mode: r.ScanUpload.Mode, Source: r.ScanUpload.Source, Queued: r.ScanUpload.Queued}
	// Only an upload that Control stored: the report has no status that would mark a failed or queued attempt.
	if sent := r.ScanUpload.Sent(); sent != nil {
		upload.LastUploadAt, upload.LastUploadID = sent.At, sent.ID
	}
	raw, err := json.Marshal(map[string]any{
		"scan_upload": upload,
		"enrolment":   map[string]string{"method": r.Enrolment.Method, "identity": r.Enrolment.Identity},
	})
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, report)
}
