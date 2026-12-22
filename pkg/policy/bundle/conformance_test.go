// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema/conformance"
	"github.com/secruna/secruna/pkg/sign"
)

const (
	conformanceDir  = "../../../testdata/conformance"
	conformanceFile = "bundle-verify.jsonl"
	examplesDir     = "../../../docs/examples/bundle/"

	exampleOrg    = "org_01jcz8p4m2n6q8r0s2t4v6w8x0"
	exampleDevice = "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
	paymentsTeam  = "team_01jd0a1b2c3d4e5f6g7h8j9k0m"
	docsTeam      = "team_01jd0a1b2c3d4e5f6g7h8j9k1n"
	vectorNow     = "2026-11-22T15:00:00.000Z"

	// Conformance keys: derived from public labels, not marked as test keys, so that the vectors also pass
	// in a build without the tag testkeys. They sign test vectors only.
	kidPinned   = exampleOrg + "-bundle-7"
	kidNext     = exampleOrg + "-bundle-8"
	kidStranger = exampleOrg + "-bundle-9"
)

// confKey returns the Ed25519 key whose seed is the SHA-256 of a public label.
func confKey(kid string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("secruna-bundle-conformance-vector-key " + kid))
	return ed25519.NewKeyFromSeed(seed[:])
}

func keySetDoc(t *testing.T, kids ...string) []byte {
	t.Helper()
	return keySetWith(t, nil, kids...)
}

// keySetWith is keySetDoc with change, when not nil, applied to the document before it is made canonical.
func keySetWith(t *testing.T, change func(*KeySet), kids ...string) []byte {
	t.Helper()
	ks := KeySet{
		Schema: KeySetSchema, OrgID: exampleOrg, IssuedAt: "2026-11-01T00:00:00.000Z",
		Note: "Conformance vector keys of pkg/policy/bundle, derived from public labels.",
	}
	for _, kid := range kids {
		pub, _ := confKey(kid).Public().(ed25519.PublicKey)
		ks.Keys = append(ks.Keys, Key{
			Kid: kid, Alg: "ed25519", Purpose: "bundle",
			PublicKey: base64.StdEncoding.EncodeToString(pub),
			NotBefore: "2026-11-01T00:00:00.000Z", NotAfter: "2027-11-01T00:00:00.000Z",
		})
	}
	if change != nil {
		change(&ks)
	}
	return mustCanon(t, ks)
}

func mustCanon(t *testing.T, v any) []byte {
	t.Helper()
	b, err := canon.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// seal signs payload with the conformance key kid.
func seal(t *testing.T, kid, payloadType string, payload []byte) []byte {
	t.Helper()
	signer, err := sign.NewEd25519Signer(kid, confKey(kid))
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.Seal(context.Background(), signer, payloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeStrict[T any](t *testing.T, b []byte) *T {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var v T
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func exampleBundle(t *testing.T) *Bundle {
	t.Helper()
	return decodeStrict[Bundle](t, readFile(t, examplesDir+"bundle.json"))
}

func exampleMembership(t *testing.T) *Membership {
	t.Helper()
	return decodeStrict[Membership](t, readFile(t, examplesDir+"membership.json"))
}

type verifyVector struct {
	ID           string          `json:"id"`
	Origin       string          `json:"origin"`
	Title        string          `json:"title"`
	KeySet       json.RawMessage `json:"keyset"`
	Envelope     json.RawMessage `json:"envelope"`
	ExpectedType string          `json:"expected_type"`
	Padding      int             `json:"envelope_padding,omitempty"` // spaces appended to the envelope text
	Held         *Bundle         `json:"held,omitempty"`
	Device       vectorDevice    `json:"device"`
	Now          string          `json:"now"`
	Expect       vectorExpect    `json:"expect"`
}

type vectorDevice struct {
	OrgID        string   `json:"org_id"`
	DeviceID     string   `json:"device_id"`
	TeamIDs      []string `json:"team_ids"`
	GuardVersion string   `json:"guard_version"`
}

type vectorExpect struct {
	Rejection     Rejection `json:"rejection"`
	PayloadType   string    `json:"payload_type,omitempty"`
	Stage         *int      `json:"stage,omitempty"`
	Mode          string    `json:"mode,omitempty"`
	KeySetRotated bool      `json:"keyset_rotated,omitempty"`
}

func ptr[T any](v T) *T { return &v }

// String prints the stage value instead of its address, so a failure shows both wanted and actual values.
func (e vectorExpect) String() string {
	stage := "<nil>"
	if e.Stage != nil {
		stage = fmt.Sprint(*e.Stage)
	}
	return fmt.Sprintf("{Rejection:%q PayloadType:%q Stage:%s Mode:%q KeySetRotated:%t}", e.Rejection, e.PayloadType, stage, e.Mode, e.KeySetRotated)
}

// generateVectors builds the vectors of testdata/conformance/bundle-verify.jsonl: one per success case and one
// per rejection value of policy-language C.5. It does not use the code under test.
func generateVectors(t *testing.T) []verifyVector {
	t.Helper()
	pinned := keySetDoc(t, kidPinned)
	payments := vectorDevice{OrgID: exampleOrg, DeviceID: exampleDevice, TeamIDs: []string{paymentsTeam}, GuardVersion: "0.1.0"}
	noTeam := payments
	noTeam.TeamIDs = []string{}

	bundleWith := func(change func(*Bundle)) []byte {
		b := exampleBundle(t)
		if change != nil {
			change(b)
		}
		return seal(t, kidPinned, BundlePayloadType, mustCanon(t, b))
	}
	membershipWith := func(change func(*Membership)) []byte {
		m := exampleMembership(t)
		if change != nil {
			change(m)
		}
		return seal(t, kidPinned, MembershipPayloadType, mustCanon(t, m))
	}
	v := func(id, title, expectedType string, env []byte, dev vectorDevice, exp vectorExpect) verifyVector {
		return verifyVector{ID: id, Origin: "new", Title: title, KeySet: pinned, Envelope: env, ExpectedType: expectedType, Device: dev, Now: vectorNow, Expect: exp}
	}
	ok := func(typ string, stage *int, mode string) vectorExpect {
		return vectorExpect{PayloadType: typ, Stage: stage, Mode: mode}
	}
	reject := func(r Rejection) vectorExpect { return vectorExpect{Rejection: r} }

	held := exampleBundle(t)
	identical := v("BV-03", "equal bundle_version with a byte-identical payload is accepted", BundlePayloadType, bundleWith(nil), payments,
		ok(BundlePayloadType, ptr(0), "enforce"))
	identical.Held = held
	changedHeld := exampleBundle(t)
	changedHeld.ChangeComment = "A different publication with the same version."
	rollback := v("BV-17", "equal bundle_version with a different payload", BundlePayloadType, bundleWith(nil), payments, reject(Rollback))
	rollback.Held = changedHeld

	rotationPayload := keySetDoc(t, kidPinned, kidNext)
	rotation := seal(t, kidPinned, sign.KeySetPayloadType, rotationPayload)
	rotated := v("BV-05", "membership announcing a key set signed by the pinned key", MembershipPayloadType, membershipWith(func(m *Membership) {
		m.KeySet = rotation
	}), payments, ok(MembershipPayloadType, nil, ""))
	rotated.Expect.KeySetRotated = true

	padded := v("BV-11", "envelope text above the size limit", BundlePayloadType, bundleWith(nil), payments, reject(TooLarge))
	padded.Padding = 1 << 21

	return []verifyVector{
		v("BV-01", "example bundle, payments member: stage 1 in enforce", BundlePayloadType, bundleWith(nil), payments, ok(BundlePayloadType, ptr(0), "enforce")),
		v("BV-02", "example bundle, member of no team: last stage in observe", BundlePayloadType, bundleWith(nil), noTeam, ok(BundlePayloadType, ptr(1), "observe")),
		identical,
		v("BV-04", "example membership", MembershipPayloadType, membershipWith(nil), payments, ok(MembershipPayloadType, nil, "")),
		rotated,
		v("BV-10", "membership with an unknown member (SEC-9)", MembershipPayloadType, seal(t, kidPinned, MembershipPayloadType,
			bytes.Replace(mustCanon(t, exampleMembership(t)), []byte(`{"bundle_version"`), []byte(`{"bonus":true,"bundle_version"`), 1)),
			payments, reject(SchemaInvalid)),
		padded,
		v("BV-12", "bundle signed by a key that the pinned key set does not list", BundlePayloadType, seal(t, kidStranger, BundlePayloadType, mustCanon(t, exampleBundle(t))),
			payments, reject(UnknownKey)),
		v("BV-13", "bundle payload changed after signing", BundlePayloadType, tamper(t, bundleWith(nil), "payments first", "Payments first"), payments, reject(SignatureInvalid)),
		v("BV-14", "bundle of another organisation", BundlePayloadType, bundleWith(func(b *Bundle) { b.OrgID = "org_01jcz8p4m2n6q8r0s2t4v6w8x1" }),
			payments, reject(OrgMismatch)),
		v("BV-15", "membership of another device", MembershipPayloadType, membershipWith(func(m *Membership) { m.DeviceID = "dev_01jd3m9x7k2q4w8e6r5t1y0v9a" }),
			payments, reject(DeviceMismatch)),
		v("BV-16", "membership whose valid_until has passed", MembershipPayloadType, membershipWith(func(m *Membership) { m.ValidUntil = "2026-11-22T14:59:59.999Z" }),
			payments, reject(MembershipExpired)),
		rollback,
		v("BV-18", "document sha256 does not match its content", BundlePayloadType, bundleWith(func(b *Bundle) {
			b.Documents[1].SHA256 = "sha256:" + strings.Repeat("0", 64)
		}), payments, reject(HashMismatch)),
		v("BV-19", "min_guard_version above this binary", BundlePayloadType, bundleWith(func(b *Bundle) { b.MinGuardVersion = "99.0.0" }),
			payments, reject(UnsupportedVersion)),
		v("BV-20", "organisation document of the selected stage is not a valid policy", BundlePayloadType, bundleWith(func(b *Bundle) {
			b.Documents[1].Content = "version: 1\nname: broken\nrules: 7\n"
			b.Documents[1].SHA256 = policy.Digest([]byte(b.Documents[1].Content))
		}), payments, reject(PolicyInvalid)),
	}
}

// tamper replaces the first occurrence of from by to (of the same length) in the payload of a sealed envelope
// and keeps the signature.
func tamper(t *testing.T, env []byte, from, to string) []byte {
	t.Helper()
	var e struct {
		PayloadType string            `json:"payloadType"`
		Payload     []byte            `json:"payload"`
		Signatures  []json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(e.Payload, []byte(from))
	if i < 0 || len(from) != len(to) {
		t.Fatalf("tamper: %q not in the payload or not the length of %q", from, to)
	}
	copy(e.Payload[i:], to)
	out, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func encodeVectors(t *testing.T, vectors []verifyVector) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(`{"provenance":{"origin":"policy-language.md C.5 and C.5.1, guard-runtime.md 14.5; generated by ` +
		`go test -tags updatevectors ./pkg/policy/bundle -run TestWriteConformanceVectors; envelope_padding is a number of spaces ` +
		`appended to the envelope text","date":"2026-11-28","reviewed_for_client_names":true,"reviewed_for_confidential_content":true}}` + "\n")
	for _, v := range vectors {
		line, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// TestConformanceFileIsGenerated: the committed vectors are the output of generateVectors (Ed25519 is
// deterministic). TestWriteConformanceVectors (build tag updatevectors) rewrites them.
func TestConformanceFileIsGenerated(t *testing.T) {
	t.Parallel()
	want := encodeVectors(t, generateVectors(t))
	if got := readFile(t, conformanceDir+"/"+conformanceFile); !bytes.Equal(got, want) {
		t.Errorf("%s differs from the generator; run tools/go test -tags updatevectors ./pkg/policy/bundle "+
			"-run TestWriteConformanceVectors and review the diff", conformanceFile)
	}
}

func loadVectors(t *testing.T) []verifyVector {
	t.Helper()
	f, err := conformance.Load(os.DirFS(filepath.FromSlash(conformanceDir)), conformanceFile, conformance.Placeholders{})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]verifyVector, 0, len(f.Vectors))
	for _, raw := range f.Vectors {
		var v verifyVector
		if err := raw.Decode(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse("2006-01-02T15:04:05.000Z", s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// TestConformance runs every vector of bundle-verify.jsonl through Verify (SEC-42, FR-4.4). Acceptance
// criterion 2: the rejection vectors produce each of the eleven rejection values exactly once and no
// success; a rejected document yields no result.
func TestConformance(t *testing.T) {
	t.Parallel()
	vectors := loadVectors(t)
	var rejections []Rejection
	for _, v := range vectors {
		ks, err := sign.LoadKeySet(v.KeySet)
		if err != nil {
			t.Fatalf("%s: key set: %v", v.ID, err)
		}
		env := append(slices.Clone([]byte(v.Envelope)), bytes.Repeat([]byte(" "), v.Padding)...)
		dev := Identity{OrgID: v.Device.OrgID, DeviceID: v.Device.DeviceID, TeamIDs: v.Device.TeamIDs, GuardVersion: v.Device.GuardVersion, Builtin: testBuiltin()}
		res, rej := Verify(env, v.ExpectedType, ks, v.Held, dev, mustTime(t, v.Now))
		if rej != v.Expect.Rejection {
			t.Errorf("%s (%s): rejection %q, want %q", v.ID, v.Title, rej, v.Expect.Rejection)
			continue
		}
		if rej != "" {
			rejections = append(rejections, rej)
			if !reflect.DeepEqual(Result{}, res) {
				t.Errorf("%s: a rejection returned a result:\nwant: %+v\ngot:  %+v", v.ID, Result{}, res)
			}
			continue
		}
		got := vectorExpect{PayloadType: res.PayloadType, KeySetRotated: res.KeySet != nil}
		if res.Stage != nil {
			got.Stage, got.Mode = ptr(res.Stage.Index), res.Stage.Mode
		}
		if (res.Bundle != nil) != (v.Expect.PayloadType == BundlePayloadType) || (res.Membership != nil) != (v.Expect.PayloadType == MembershipPayloadType) {
			t.Errorf("%s: bundle %v, membership %v for payload type %s", v.ID, res.Bundle != nil, res.Membership != nil, v.Expect.PayloadType)
		}
		if !reflect.DeepEqual(v.Expect, got) {
			t.Errorf("%s (%s):\nwant: %s\ngot:  %s", v.ID, v.Title, v.Expect, got)
		}
	}
	slices.Sort(rejections)
	want := []Rejection{
		SchemaInvalid, TooLarge, UnknownKey, SignatureInvalid, OrgMismatch, DeviceMismatch,
		MembershipExpired, Rollback, HashMismatch, UnsupportedVersion, PolicyInvalid,
	}
	slices.Sort(want)
	if !slices.Equal(want, rejections) {
		t.Errorf("rejection values of the table, each exactly once:\nwant: %v\ngot:  %v", want, rejections)
	}
}
