// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

const (
	// evidenceManifestType is the payload type of a signed evidence pack manifest.
	evidenceManifestType = "application/vnd.secruna.evidence-manifest.v1+json"
	// evidenceKeySetURL is the documented key-set location that --fetch-keyset reads: the hosted service.
	evidenceKeySetURL = hostedControl + controlclient.KeySetPath
	// evidenceUnverifiable is the status of a pack that verifies while its anchor is for another position.
	evidenceUnverifiable = "unverifiable"
)

// evidenceVerifyFlags are the flags of evidence verify.
type evidenceVerifyFlags struct {
	anchor, keySet             string
	fetchKeySet, trustEmbedded bool
}

// evidenceManifest is the part of secruna.evidence-manifest/v1 that verification reads.
type evidenceManifest struct {
	OrgID string `json:"org_id"`
	State string `json:"state"`
	Chain struct {
		HeadSeq    int64           `json:"head_seq"`
		HeadHash   string          `json:"head_hash"`
		Checkpoint json.RawMessage `json:"checkpoint"`
	} `json:"chain"`
	Files []auditFile `json:"files"`
}

// evidenceResult is the outcome of evidence verify. The members after file are set only when the manifest
// signature, the manifest schema, every file and the embedded checkpoint verified.
type evidenceResult struct {
	status, step, reason, detail, file string

	files                             []string
	state, headHash, anchor           string
	headSeq                           int64
	keyID, keySetSource, keySetSHA256 string
}

func evidenceFail(step, reason, detail string) evidenceResult {
	return evidenceResult{status: auditFailed, step: step, reason: reason, detail: detail}
}

// newEvidence returns the evidence command with its verify subcommand.
func newEvidence(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	e := &cobra.Command{
		Use: "evidence", Short: "Verify evidence packs offline", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return errUsage },
	}

	var f evidenceVerifyFlags

	v := &cobra.Command{
		Use:   "verify PACK_DIR [--anchor FILE] [--keyset FILE | --fetch-keyset] [--trust-embedded-keys]",
		Short: "Verify an evidence pack offline",
		Long: "Verifies an evidence pack: the signature of manifest.dsse.json, the manifest against its schema, the\n" +
			"SHA-256 and size of every file the manifest lists, the embedded checkpoint against the manifest's chain\n" +
			"head and, with --anchor, a checkpoint you kept. The command needs no account. It makes no network call,\n" +
			"except with --fetch-keyset: then it downloads the key set once from\n" + evidenceKeySetURL + "\n" +
			"(for a self-hosted installation, download the key set from your own host and pass it with --keyset).\n" +
			"Exit 0 only when the signer is verified against a key set you supplied with --keyset or fetched with\n" +
			"--fetch-keyset, or with --trust-embedded-keys, which the output states. With only the key set embedded in\n" +
			"the pack the result is \"self-consistent; signer not verified\" and the exit code is 1. Exit 1 when\n" +
			"verification fails (the failing step and file are printed), 2 for a usage error or unreadable input, 3 when\n" +
			"the pack verifies but the anchor is for another position and cannot be compared\n" +
			"(the result then has the status \"unverifiable\"). An internal error also exits 3, but prints no result: a\n" +
			"script that accepts 3 must check for that status. No colour is used.",
		RunE: func(_ *cobra.Command, args []string) error {
			if exclusive := btoi(f.keySet != "") + btoi(f.fetchKeySet) + btoi(f.trustEmbedded); len(args) != 1 || exclusive > 1 {
				return errUsage
			}

			res, err := evidenceVerify(ctx, args[0], f)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "secruna evidence verify: %v\n", err)
				*code = ExitUsage

				return nil
			}

			_, _ = io.WriteString(stdout, res.render())

			// The embedded key set came with the pack, so trusting it does not verify who signed it.
			if res.keySetSource == "embedded_trusted" {
				_, _ = io.WriteString(stderr, "secruna evidence verify: warning: signer not verified; the key set embedded in "+
					"the pack is trusted only because --trust-embedded-keys was given\n")
			}

			switch res.status {
			case auditOK:
			case evidenceUnverifiable:
				*code = ExitInternal // exit code 3: the anchor could not be compared
			default: // failed, self-consistent and every status added later
				*code = ExitFindings
			}

			return nil
		},
	}
	v.Flags().StringVar(&f.anchor, "anchor", "", "a checkpoint envelope you kept (anchor) to compare with the pack")
	v.Flags().StringVar(&f.keySet, "keyset", "", "the audit key set to verify the signer with (secruna.keyset/v1)")
	v.Flags().BoolVar(&f.fetchKeySet, "fetch-keyset", false, "download the key set from "+evidenceKeySetURL)
	v.Flags().BoolVar(&f.trustEmbedded, "trust-embedded-keys", false, "trust the key set embedded in the pack")
	e.AddCommand(v)

	return e
}

func btoi(b bool) int {
	if b {
		return 1
	}

	return 0
}

// evidenceVerify runs the five steps of the offline verification of an evidence pack. An error is a usage or
// input error; every verification outcome is a result. Nothing of the manifest is used before its signature
// verifies, and nothing of it is reported before its schema validates.
func evidenceVerify(ctx context.Context, dir string, f evidenceVerifyFlags) (evidenceResult, error) {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return evidenceResult{}, auditInputError("the pack directory cannot be read")
	}

	rawManifest, err := readBounded(filepath.Join(dir, auditManifestFile), sign.MaxEnvelopeBytes)
	if err != nil {
		return evidenceResult{}, auditInputError("the pack has no readable " + auditManifestFile)
	}

	var rawAnchor []byte
	if f.anchor != "" {
		if rawAnchor, err = readBounded(f.anchor, sign.MaxEnvelopeBytes); err != nil {
			return evidenceResult{}, auditInputError("the --anchor file cannot be read")
		}
	}

	trust, keySetText, source, err := evidenceKeySet(ctx, rawManifest, f)
	if err != nil {
		return evidenceResult{}, err
	}

	if trust == nil {
		return evidenceFail("manifest signature", "manifest_signature", "schema_invalid"), nil
	}

	// (1) the manifest signature.
	payload, keyID, err := acceptAs(rawManifest, evidenceManifestType, trust)
	if err != nil {
		return evidenceFail("manifest signature", "manifest_signature", auditDetail(err)), nil
	}

	// (2) the manifest schema, and file names that stay in the pack directory.
	var m evidenceManifest
	if schema.Validate("evidence-manifest-v1", payload) != nil || json.Unmarshal(payload, &m) != nil || !m.filesValid() {
		return evidenceFail("manifest schema", "manifest_schema", ""), nil
	}

	// (3) each file's hash and size.
	res := evidenceResult{status: auditOK, state: m.State, headSeq: m.Chain.HeadSeq, headHash: m.Chain.HeadHash, keyID: keyID, keySetSource: source}

	for _, file := range m.Files {
		ok, err := fileMatches(filepath.Join(dir, file.Name), file)
		if err != nil {
			return evidenceResult{}, auditInputError("a file of the pack cannot be read")
		}

		if !ok {
			fail := evidenceFail("files", "file_hash_mismatch", "")
			fail.file = file.Name

			return fail, nil
		}

		res.files = append(res.files, file.Name)
	}

	// (4) the embedded checkpoint is signed and is the manifest's chain head. openCheckpoint refuses a checkpoint
	// without seq, so Seq is never nil here or in step 5.
	cp, err := openCheckpoint(m.Chain.Checkpoint, trust)

	switch {
	case err != nil:
		return evidenceFail("checkpoint", "checkpoint_signature", auditDetail(err)), nil
	case cp.OrgID != m.OrgID || *cp.Seq != m.Chain.HeadSeq || cp.HeadHash != m.Chain.HeadHash:
		return evidenceFail("checkpoint", "checkpoint_mismatch", ""), nil
	}

	// (5) the anchor.
	res.anchor = "not supplied"

	if f.anchor != "" {
		anchor, err := openCheckpoint(rawAnchor, trust)

		switch {
		case err != nil:
			return evidenceFail("anchor", "anchor_signature", auditDetail(err)), nil
		case anchor.OrgID != m.OrgID:
			return evidenceFail("anchor", "anchor_other_organisation", ""), nil
		case *anchor.Seq != *cp.Seq:
			res.status = evidenceUnverifiable
			res.anchor = fmt.Sprintf("anchor is for another position (anchor seq %d, pack seq %d)", *anchor.Seq, *cp.Seq)
		case anchor.HeadHash != cp.HeadHash:
			return evidenceFail("anchor", "anchor_mismatch", ""), nil
		default:
			res.anchor = "anchor matches"
		}
	}

	if res.keySetSHA256, err = fingerprint(keySetText); err != nil {
		return evidenceFail("key set", "keyset_fingerprint", ""), nil
	}

	// The embedded key set alone never verifies the signer, whatever else holds.
	if source == "embedded" {
		res.status = auditSelfConsistent
	}

	return res, nil
}

// evidenceKeySet returns the key set that decides, its text and its source: supplied (--keyset), fetched
// (--fetch-keyset), or the one embedded in the unverified manifest (embedded, or embedded_trusted with
// --trust-embedded-keys). A nil key set without an error means that the manifest carries no usable key set.
func evidenceKeySet(ctx context.Context, rawManifest []byte, f evidenceVerifyFlags) (*sign.KeySet, []byte, string, error) {
	switch {
	case f.keySet != "":
		text, err := readBounded(f.keySet, sign.MaxKeySetBytes)
		if err != nil {
			return nil, nil, "", auditInputError("the --keyset file is not a readable key set")
		}

		ks, err := sign.LoadKeySet(text)
		if err != nil {
			return nil, nil, "", auditInputError("the --keyset file is not a readable key set")
		}

		return ks, text, "supplied", nil
	case f.fetchKeySet:
		// The one network use of the command: one request, no redirect, bounded in size and time.
		text, err := controlclient.FetchKeySet(ctx, nil, hostedControl)
		if err != nil {
			return nil, nil, "", auditInputError("the key set cannot be fetched from " + evidenceKeySetURL)
		}

		ks, err := sign.LoadKeySet(text)
		if err != nil {
			return nil, nil, "", auditInputError("the answer of " + evidenceKeySetURL + " is not a key set")
		}

		return ks, text, "fetched", nil
	}

	source := "embedded"
	if f.trustEmbedded {
		source = "embedded_trusted"
	}

	// A manifest without a usable key set is not an input error: the caller reports manifest_signature.
	ks, text, _ := embeddedKeySet(rawManifest)

	return ks, text, source, nil
}

// filesValid checks what the schema leaves open: at most maxAuditFiles files, each a plain file name in the pack
// directory (no path), none twice.
func (m *evidenceManifest) filesValid() bool {
	if len(m.Files) == 0 || len(m.Files) > maxAuditFiles {
		return false
	}

	seen := map[string]bool{}

	for _, f := range m.Files {
		if !isAuditFileName(f.Name) || seen[f.Name] || !isAuditHash(f.SHA256) || f.SizeBytes < 0 {
			return false
		}

		seen[f.Name] = true
	}

	return true
}

// render returns the text output: a headline and label-value rows. A failure prints the failing step, the reason
// and, for a file, the file; every other result prints the files, the state, the chain head, the anchor result,
// how the signer was checked and the key-set fingerprint.
func (r evidenceResult) render() string {
	headline, rows := "verification failed", [][2]string{{"status", r.status}}

	if r.status == auditFailed {
		rows = append(rows, [2]string{"step", r.step}, [2]string{"reason", r.reason}, [2]string{"detail", r.detail}, [2]string{"file", r.file})
	} else {
		switch r.status {
		case auditOK:
			headline = "pack verified"
		case evidenceUnverifiable:
			headline = "anchor not compared"
		default:
			headline = "self-consistent; signer not verified"
		}

		how := map[string]string{
			"supplied":         "key set from --keyset",
			"fetched":          "key set fetched from " + strings.TrimPrefix(hostedControl, "https://"),
			"embedded_trusted": "embedded key set trusted with --trust-embedded-keys",
		}[r.keySetSource]
		if how == "" {
			how = "embedded key set only; signer not verified"
		}

		rows = append(rows,
			[2]string{"files", strconv.Itoa(len(r.files)) + " verified (" + strings.Join(r.files, ", ") + ")"},
			[2]string{"state", r.state},
			[2]string{"head", "seq " + strconv.FormatInt(r.headSeq, 10) + ", " + r.headHash},
			[2]string{"anchor", r.anchor},
			[2]string{"signature", "valid (key " + r.keyID + ", " + how + ")"},
			[2]string{"key set", r.keySetSHA256},
		)
	}

	var b strings.Builder

	b.WriteString(headline + "\n")

	for _, row := range rows {
		if row[1] != "" {
			_, _ = fmt.Fprintf(&b, "%-10s %s\n", row[0], row[1])
		}
	}

	return b.String()
}
