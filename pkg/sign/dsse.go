// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// MaxEnvelopeBytes is the largest envelope text that ParseEnvelope reads.
const MaxEnvelopeBytes = 16 << 20

// maxSignatures is the largest number of signatures in one envelope.
const maxSignatures = 16

// Errors of ParseEnvelope. Every error of this package wraps one of the exported errors; no error carries bytes
// of the input.
var (
	// ErrTooLarge: the input is larger than MaxEnvelopeBytes or MaxKeySetBytes.
	ErrTooLarge = errors.New("sign: input exceeds the size limit")
	// ErrMalformed: the text is not exactly one DSSE v1.0 envelope.
	ErrMalformed = errors.New("sign: malformed DSSE envelope")
	// ErrBase64: a payload or a signature is not canonical standard base64 with padding.
	ErrBase64 = errors.New("sign: base64 is not canonical")
	// ErrNoSignatures: the envelope has an empty signatures list.
	ErrNoSignatures = errors.New("sign: envelope has no signatures")
)

// Envelope is a parsed DSSE v1.0 envelope. Its fields are not exported, it has no method that returns the
// payload and fmt prints it without the payload: the payload is reached only through Verify (or Accept and
// FeedKeys.Verify, which call it).
type Envelope struct {
	payloadType string
	payload     []byte
	signatures  []signature
}

// signature is one entry of the signatures list, with the signature decoded.
type signature struct {
	keyID string
	sig   []byte
}

// ParseEnvelope parses the JSON text of a DSSE v1.0 envelope (conventions §5.1): one object with exactly the
// members payloadType, payload and signatures, each signature an object with sig and an optional keyid. Member
// names are case-sensitive; unknown and repeated members, values of another type, base64 that is not the
// canonical standard encoding with padding, an empty signatures list and more than 16 signatures are errors. It
// returns no envelope with an error.
func ParseEnvelope(data []byte) (*Envelope, error) {
	if len(data) > MaxEnvelopeBytes {
		return nil, ErrTooLarge
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("%w: not one JSON value", ErrMalformed)
	}
	var (
		env     Envelope
		payload string
		sigs    []string
	)
	r := reader{json.NewDecoder(bytes.NewReader(data))}
	seen, err := r.object(func(name string) (err error) {
		switch name {
		case "payloadType":
			env.payloadType, err = r.str()
		case "payload":
			payload, err = r.str()
		case "signatures":
			env.signatures, sigs, err = r.signatures()
		default:
			err = fmt.Errorf("%w: unknown member", ErrMalformed)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if !seen["payloadType"] || !seen["payload"] || !seen["signatures"] || env.payloadType == "" {
		return nil, fmt.Errorf("%w: payloadType, payload and signatures are required", ErrMalformed)
	}
	if env.payload, err = decodeBase64(payload); err != nil {
		return nil, err
	}
	for i, sig := range sigs {
		if env.signatures[i].sig, err = decodeBase64(sig); err != nil {
			return nil, err
		}
	}
	if len(env.signatures) == 0 {
		return nil, ErrNoSignatures
	}
	return &env, nil
}

// Format prints the number of signatures for every verb, and neither the payload nor the payload type, so that
// an envelope in a log line or an error carries no unverified content. It has a value receiver so that it covers
// an Envelope value as well as a pointer.
func (e Envelope) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "sign.Envelope{signatures: %d}", len(e.signatures))
}

// PayloadType returns the payload type of the envelope. It is authenticated only after Verify has succeeded;
// Verify checks it against the key purpose; callers must still check the specific type they expect.
func (e *Envelope) PayloadType() string {
	return e.payloadType
}

// reader reads the tokens of JSON text that json.Valid has accepted.
type reader struct{ dec *json.Decoder }

func (r reader) delim(want json.Delim) error {
	tok, err := r.dec.Token()
	if d, isDelim := tok.(json.Delim); err != nil || !isDelim || d != want {
		return fmt.Errorf("%w: expected %c", ErrMalformed, rune(want))
	}
	return nil
}

func (r reader) str() (string, error) {
	tok, err := r.dec.Token()
	s, isString := tok.(string)
	if err != nil || !isString {
		return "", fmt.Errorf("%w: expected a string", ErrMalformed)
	}
	return s, nil
}

// object reads one object and calls member for every member name; member reads the value. It returns the names.
func (r reader) object(member func(name string) error) (map[string]bool, error) {
	if err := r.delim('{'); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for r.dec.More() {
		name, err := r.str()
		if err != nil {
			return nil, err
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: repeated member", ErrMalformed)
		}
		seen[name] = true
		if err := member(name); err != nil {
			return nil, err
		}
	}
	return seen, r.delim('}')
}

// signatures reads the signatures list. It returns the entries with their key ids, and the base64 text of each
// signature at the same index.
func (r reader) signatures() ([]signature, []string, error) {
	if err := r.delim('['); err != nil {
		return nil, nil, err
	}
	var (
		out  []signature
		sigs []string
	)
	for r.dec.More() {
		if len(out) == maxSignatures {
			return nil, nil, fmt.Errorf("%w: more than %d signatures", ErrMalformed, maxSignatures)
		}
		var keyID, sig string
		seen, err := r.object(func(name string) (err error) {
			switch name {
			case "keyid":
				keyID, err = r.str()
			case "sig":
				sig, err = r.str()
			default:
				err = fmt.Errorf("%w: unknown member of a signature", ErrMalformed)
			}
			return err
		})
		if err != nil {
			return nil, nil, err
		}
		if !seen["sig"] {
			return nil, nil, fmt.Errorf("%w: a signature has no sig", ErrMalformed)
		}
		out = append(out, signature{keyID: keyID})
		sigs = append(sigs, sig)
	}
	return out, sigs, r.delim(']')
}

// decodeBase64 decodes standard base64 with padding and accepts only the one canonical text of the bytes: no
// line breaks, no missing padding, no non-zero unused bits, no URL-safe alphabet.
func decodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, ErrBase64
	}
	return b, nil
}

// pae returns the DSSE v1.0 pre-authentication encoding: "DSSEv1" SP len(type) SP type SP len(payload) SP
// payload, with the lengths as decimal byte counts.
func pae(payloadType string, payload []byte) []byte {
	b := make([]byte, 0, len(payloadType)+len(payload)+50)
	b = append(b, "DSSEv1 "...)
	b = strconv.AppendInt(b, int64(len(payloadType)), 10)
	b = append(b, ' ')
	b = append(b, payloadType...)
	b = append(b, ' ')
	b = strconv.AppendInt(b, int64(len(payload)), 10)
	b = append(b, ' ')
	return append(b, payload...)
}
