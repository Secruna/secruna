// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
)

type member struct {
	name  string
	value json.RawMessage
}

// prepared keeps canonical payload values independent of the head. Only the three chain
// fields change under the lock; nested values (including numbers) retain event.Seal's bytes.
type prepared struct {
	rec     event.Record
	file    string
	size    int
	members []member
}

func prepare(rec event.Record) (prepared, error) {
	file, err := dayFile(rec.TS)
	if err != nil {
		return prepared{}, notWritable("record", err)
	}

	a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		return prepared{}, notWritable("prepare", err)
	}

	line, err := event.Seal(a, rec)
	if err != nil {
		return prepared{}, notWritable("seal", err)
	}
	if len(line)+1 > maxLine {
		return prepared{}, notWritable("seal", fmt.Errorf("record larger than %d bytes", maxLine))
	}

	var values map[string]json.RawMessage
	if err := json.Unmarshal(line, &values); err != nil {
		return prepared{}, notWritable("prepare", err)
	}

	p := prepared{rec: rec, file: file, size: len(line)}
	for name, value := range values {
		p.members = append(p.members, member{name: name, value: value})
	}
	// All top-level names come from schema.Event and are ASCII; byte and JCS order agree.
	slices.SortFunc(p.members, func(a, b member) int {
		return cmp.Compare(a.name, b.name)
	})
	return p, nil
}

func (p prepared) seal(link chain.Link) ([]byte, chain.Link, error) {
	// Keep the shared chain's validation of genesis, hash syntax and sequence overflow.
	a, err := chain.NewAppender(chain.EventLog(), link)
	if err != nil {
		return nil, link, notWritable("head", err)
	}

	var line []byte
	var next chain.Link
	if link.Seq >= 1<<53 {
		// Above the exact binary64 integer range, retain the shared canonicalizer's
		// rejection/round-trip rules rather than emitting an unverifiable sequence.
		line, err = event.Seal(a, p.rec)
		if err != nil {
			return nil, link, notWritable("seal", err)
		}
		next = a.Head()
	} else {
		sum := sha256.Sum256(p.render(link, ""))
		hash := "sha256:" + hex.EncodeToString(sum[:])
		line = p.render(link, hash)
		next = chain.Link{Seq: link.Seq + 1, Hash: hash}
	}
	if len(line)+1 > maxLine {
		return nil, link, notWritable("seal", fmt.Errorf("record larger than %d bytes", maxLine))
	}
	return line, next, nil
}

// render assembles canonical members. An empty hash requests the EventLog hash input:
// hash and local are excluded. Dynamic hashes are validated ASCII, sequences are integers.
func (p prepared) render(link chain.Link, hash string) []byte {
	out := make([]byte, 0, p.size+20)
	out = append(out, '{')
	for _, m := range p.members {
		if hash == "" && (m.name == "hash" || m.name == "local") {
			continue
		}
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(out, '"')
		out = append(out, m.name...)
		out = append(out, '"', ':')
		switch m.name {
		case "seq":
			out = strconv.AppendInt(out, link.Seq+1, 10)
		case "prev_hash", "hash":
			value := hash
			if m.name == "prev_hash" {
				value = link.Hash
			}
			out = append(out, '"')
			out = append(out, value...)
			out = append(out, '"')
		default:
			out = append(out, m.value...)
		}
	}
	return append(out, '}')
}
