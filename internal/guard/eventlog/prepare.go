// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strconv"

	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
)

type member struct {
	name  string
	value json.RawMessage
}

// prepared is a record encoded and hashed as far as possible without its link. Under the lock, seal
// only fills in the link and hashes the line from the value of prev_hash on: what precedes it in
// canonical order does not depend on the previous record. The values keep event.Seal's bytes.
type prepared struct {
	rec  event.Record
	file string
	size int // bytes of the line after genesis, without the newline
	// line is the stored line up to the value of seq, with room for the rest and the newline. hashAt and
	// prevAt are where its two hashes start; seal overwrites them, so a line is valid until the next seal.
	line           []byte
	hashAt, prevAt int
	tail           []byte      // the line after the value of seq
	state          hash.Cloner // SHA-256 of the hash input up to prevAt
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

	members := make([]member, 0, len(values))
	for name, value := range values {
		members = append(members, member{name: name, value: value})
	}
	// All top-level names come from schema.Event and are ASCII; byte and JCS order agree.
	slices.SortFunc(members, func(a, b member) int {
		return cmp.Compare(a.name, b.name)
	})

	p := prepared{rec: rec, file: file, size: len(line)}
	if err := p.split(members); err != nil {
		return prepared{}, notWritable("prepare", err)
	}
	return p, nil
}

// split fills line, tail and state from the members in canonical order. The hash input is the line
// without hash and local (chain.EventLog), which must both precede prev_hash.
func (p *prepared) split(members []member) error {
	const seqDigits = 19

	line := append(make([]byte, 0, p.size+seqDigits+1), '{')
	input := append(make([]byte, 0, p.size), '{')
	seqAt, tailAt := 0, 0

	for i, m := range members {
		if i > 0 {
			line = append(line, ',')
		}
		start := len(line)
		line = append(line, '"')
		line = append(line, m.name...)
		line = append(line, '"', ':')
		value := len(line)
		line = append(line, m.value...)

		end := len(line)
		switch m.name {
		case "hash":
			p.hashAt = value + 1
			continue
		case "local":
			if p.prevAt > 0 {
				return errors.New("the member local follows prev_hash")
			}
			continue
		case "prev_hash":
			p.prevAt = value + 1
			end = p.prevAt
		case "seq":
			seqAt, tailAt = value, len(line)
		}
		if p.prevAt > 0 && m.name != "prev_hash" {
			continue // seal hashes it
		}
		if len(input) > 1 {
			input = append(input, ',')
		}
		input = append(input, line[start:end]...)
	}

	if p.hashAt == 0 || p.hashAt > p.prevAt || p.prevAt > seqAt {
		return errors.New("the members hash, prev_hash and seq are not in this order")
	}

	state, ok := sha256.New().(hash.Cloner)
	if !ok {
		return errors.New("the SHA-256 state cannot be copied")
	}
	_, _ = state.Write(input) // a hash never returns an error

	p.state = state
	p.tail = append(slices.Clone(line[tailAt:]), '}')
	p.line = line[:seqAt]
	return nil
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
		if line, next, err = p.link(link); err != nil {
			return nil, link, notWritable("seal", err)
		}
	}
	if len(line)+1 > maxLine {
		return nil, link, notWritable("seal", fmt.Errorf("record larger than %d bytes", maxLine))
	}
	return line, next, nil
}

// link completes the line after prev, whose hash NewAppender has validated.
func (p prepared) link(prev chain.Link) ([]byte, chain.Link, error) {
	state, err := p.state.Clone()
	if err != nil {
		return nil, prev, err
	}

	line := append(strconv.AppendInt(p.line, prev.Seq+1, 10), p.tail...)
	copy(line[p.prevAt:], prev.Hash)
	_, _ = state.Write(line[p.prevAt:])

	var sum [sha256.Size]byte
	stored := append(line[p.hashAt:p.hashAt], "sha256:"...) // in place
	stored = hex.AppendEncode(stored, state.Sum(sum[:0]))

	return line, chain.Link{Seq: prev.Seq + 1, Hash: string(stored)}, nil
}
