// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// uploadFlags are --upload and --upload-required of secruna scan
// (scan-engine §10.5).
type uploadFlags struct {
	upload, required bool
}

// addUploadFlags registers --upload and --upload-required on the scan command.
func addUploadFlags(c *cobra.Command, uf *uploadFlags) {
	f := c.Flags()
	f.BoolVar(&uf.upload, "upload", false, "after every output is written, send the upload projection of the result to Control, signed with the enrolled device's key; a failed upload is a warning")
	f.BoolVar(&uf.required, "upload-required", false, "with --upload, exit 3 when the upload fails instead of warning")
}

// checkUpload is made before the scan: --upload without an enrolment
// ($SECRUNA_HOME/control/device.json) and --upload-required without --upload
// are usage errors (exit 2).
func checkUpload(uf uploadFlags, home string) error {
	if uf.required && !uf.upload {
		return usage("--upload-required needs --upload")
	}

	if !uf.upload {
		return nil
	}

	if home == "" {
		return usage("--upload needs an enrolled device; run secruna login first")
	}

	if _, err := os.Stat(filepath.Join(home, "control", "device.json")); err != nil {
		return usage("--upload needs an enrolled device; run secruna login first")
	}

	return nil
}

// scanSender sends one gzip-compressed upload request, signed as the
// enrolled device, to POST /v1/device/scans with the Idempotency-Key.
type scanSender interface {
	SendScan(ctx context.Context, idempotencyKey string, gzipBody []byte) error
}

// uploadRun is what the upload step needs; the clock and the randomness of
// the client scan id are injected.
type uploadRun struct {
	Flags  uploadFlags
	Fields report.UploadFields
	Sender scanSender
	Now    func() time.Time
	Rand   io.Reader
}

// finishUpload runs after every output is written and returns the exit
// code: the scan's own code, also when the upload fails (with a warning on
// stderr), unless --upload-required, which makes a failure exit 3.
func finishUpload(ctx context.Context, u uploadRun, res schema.Result, code int, stderr io.Writer) int {
	if !u.Flags.upload {
		return code
	}

	err := sendUpload(ctx, u, res)
	if err == nil {
		return code
	}

	// The warning never carries the error text: it may come from the server.
	text := "warning: the scan was not uploaded to Control"
	if errors.Is(err, report.ErrUploadTooLarge) {
		text += ": the upload is larger than 5 MiB uncompressed; scan fewer units per upload"
	}

	_, _ = fmt.Fprintln(stderr, text)

	if u.Flags.required {
		return ExitInternal
	}

	return code
}

func sendUpload(ctx context.Context, u uploadRun, res schema.Result) error {
	if u.Sender == nil || u.Fields == nil || u.Now == nil || u.Rand == nil {
		return errors.New("cli: no device client for scan uploads")
	}

	up, err := report.UploadProjection(res, u.Fields)
	if err != nil {
		return err
	}

	id, err := newUUIDv7(u.Now(), u.Rand)
	if err != nil {
		return err
	}

	body, err := report.UploadRequest(id, up)
	if err != nil {
		return err
	}

	var gz bytes.Buffer

	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(body); err != nil {
		return fmt.Errorf("cli: compress the upload: %w", err)
	}

	if err := zw.Close(); err != nil {
		return fmt.Errorf("cli: compress the upload: %w", err)
	}

	return u.Sender.SendScan(ctx, id, gz.Bytes())
}

// deviceSender sends scan uploads through the device client of the enrolment.
type deviceSender struct{ c *controlclient.Client }

func (d deviceSender) SendScan(ctx context.Context, key string, body []byte) error {
	_, err := d.c.SendScan(ctx, controlclient.ScanUpload{ClientScanID: key, Gzip: body})

	return err
}

// errNoScanKey: the device key is loaded for a scan upload only when --upload was given (guard-runtime §14.2,
// §14.8); a scan without it has no key and sends nothing.
var errNoScanKey = errors.New("cli: the device key is not available to scan uploads")

// uploadDeps are the clock, the randomness of the client scan id, the device key and the transport of a scan
// upload; tests replace them.
type uploadDeps struct {
	now       func() time.Time
	rand      io.Reader
	key       func(context.Context) (ed25519.PrivateKey, error)
	transport controlclient.RoundTripper
}

// newUploadRun builds the upload step of a run from the enrolment in home and the upload marks of the built-in
// rules. The device key is read from the key store when the request is signed, and only with --upload.
func newUploadRun(ctx context.Context, uf uploadFlags, home string, b Build, all []*rules.Rule) uploadRun {
	return deviceUploadRun(ctx, uf, home, b, all, uploadDeps{now: time.Now, rand: rand.Reader, key: scanUploadKey(uf, home)})
}

// scanUploadKey is the device key source of scan uploads. It loads the key of the enrolled device from the key
// store each time a request is signed, and refuses with errNoScanKey unless --upload was given: neither the scan
// nor any other command reaches the key through it. A missing or unreadable key fails the upload (fail closed).
func scanUploadKey(uf uploadFlags, home string) func(context.Context) (ed25519.PrivateKey, error) {
	return func(ctx context.Context) (ed25519.PrivateKey, error) {
		if !uf.upload {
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
// sender: the upload then fails closed.
func deviceUploadRun(ctx context.Context, uf uploadFlags, home string, b Build, all []*rules.Rule, d uploadDeps) uploadRun {
	marks := make(map[string][]string, len(all))
	for _, r := range all {
		marks[r.ID] = (&rules.Plan{Rule: r}).UploadFields()
	}

	u := uploadRun{Flags: uf, Fields: func(id string) []string { return marks[id] }, Now: d.now, Rand: d.rand}

	dev, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return u
	}

	c, err := controlclient.New(ctx, controlclient.Config{
		Home: home, Origin: dev.ControlURL, DeviceID: dev.DeviceID, Version: trimV(b.Version), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Now: d.now, Key: d.key, Transport: d.transport,
	})
	if err == nil {
		u.Sender = deviceSender{c}
	}

	return u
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
