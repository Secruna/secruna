// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// staleTmp is the age after which Prune deletes a head temporary file that no append renamed.
const staleTmp = time.Hour

// staged holds the files that Append opens before it takes the lock, so that the lock is held
// only to read the head, seal and write the record and overwrite the head (§8.5, NFR-3.5).
type staged struct {
	name string   // the record's daily file
	log  *os.File // that file opened for appending; nil when it does not exist yet
	head *os.File // state/chain-head.json opened to be overwritten; nil when it must be replaced
	tmp  *os.File // without head only: a new temporary file, state/chain-head.json.<pid>-<random>.tmp

	seen   []byte // the bytes that readHead decoded last, and what it returned for them
	seenAs head
	seenOK bool
}

// stage opens the record's daily file and the head, when they exist; without a head it creates a head
// temporary file whose name no other live process uses. Any failure to open the daily file leaves it to the locked path.
func (l *Log) stage(file string) (staged, error) {
	s := staged{name: file}

	if f, err := l.open(l.path(eventsDir, file), os.O_WRONLY|os.O_APPEND, 0); err == nil {
		s.log = f
	}

	if l.openHead(&s); s.head != nil {
		// Read and encode the head once here: under the lock, readHead then decodes only a head that
		// changed since, and the code of both is in memory, which counts in a process that appends once.
		if h, ok := s.readHead(); ok {
			_, _ = h.encode()
		}

		return s, nil
	}

	// A random part, not a counter, so that two Logs of one home in one process never share a
	// name (one rename would take the file the other is about to rename); O_EXCL refuses a clash.
	name := fmt.Sprintf("%s.%d-%s.tmp", headFile, os.Getpid(), rand.Text())

	tmp, err := l.open(l.path(stateDir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		s.discard()

		return staged{}, notWritable("create the head's temporary file", err)
	}

	s.tmp = tmp
	preallocate(tmp)

	return s, nil
}

// openHead opens the file that has the head's name now, in place of the one s has open.
func (l *Log) openHead(s *staged) {
	s.closeHead()

	if f, err := l.open(l.path(stateDir, headFile), os.O_RDWR|openNoAtime, 0); err == nil {
		s.head = f
	}
}

func (s *staged) closeHead() {
	if s.head != nil {
		_ = s.head.Close()
		s.head = nil
	}
}

// readHead reads the open head; false when it is not one that this version writes.
func (s *staged) readHead() (head, bool) {
	if s.head == nil {
		return head{}, false
	}

	var buf [headSize + 1]byte

	n, err := s.head.ReadAt(buf[:], 0)
	if n > headSize || !errors.Is(err, io.EOF) {
		return head{}, false
	}

	if s.seen == nil || !bytes.Equal(s.seen, buf[:n]) {
		var h head
		err = json.Unmarshal(buf[:n], &h)
		s.seen, s.seenAs, s.seenOK = bytes.Clone(buf[:n]), h, err == nil && isDayFile(h.File)
	}

	return s.seenAs, s.seenOK
}

// encode returns h as one JSON object of headSize bytes. The numbers have a fixed width, so that the
// members stay where they are from one head to the next: a reader without the lock that meets an
// overwrite still finds a whole object.
func (h head) encode() ([]byte, error) {
	var texts [4]string

	for i, text := range []string{h.ChainID, h.Hash, h.File, h.TS} {
		b, err := json.Marshal(text)
		if err != nil {
			return nil, err
		}

		texts[i] = string(b)
	}

	b := fmt.Appendf(make([]byte, 0, headSize), `{"chain_id":%s,"seq":%-19d,"hash":%s,"file":%s,"offset_end":%-19d,"ts":%s}`,
		texts[0], h.Seq, texts[1], texts[2], h.OffsetEnd, texts[3])
	if len(b) >= headSize {
		return nil, errors.New("the head is too long")
	}

	return append(append(b, bytes.Repeat([]byte(" "), headSize-len(b)-1)...), '\n'), nil
}

// takeLog hands the open daily file over to the caller when it is file; nil otherwise.
func (s *staged) takeLog(file string) *os.File {
	if s.log == nil || s.name != file {
		return nil
	}

	f := s.log
	s.log = nil

	return f
}

// discard closes what was not handed over and deletes an unused head temporary file.
func (s *staged) discard() {
	if s.log != nil {
		_ = s.log.Close()
		s.log = nil
	}

	s.closeHead()

	if s.tmp != nil {
		_ = s.tmp.Close()
		_ = os.Remove(s.tmp.Name())
		s.tmp = nil
	}
}

// replaceHead overwrites the open head with h in one write. Without one it writes the staged temporary
// file, or a new one (after a recovery record), and renames it over state/chain-head.json. The file is
// closed before the rename, which Windows needs.
func (l *Log) replaceHead(s *staged, h head) error {
	b, err := h.encode()
	if err != nil {
		return err
	}

	if s.head != nil {
		_, err = s.head.WriteAt(b, 0)

		return err
	}

	if s.tmp == nil {
		return l.replaceBytes(headFile, b)
	}

	tmp := s.tmp
	s.tmp = nil

	_, err = tmp.Write(b)

	err = errors.Join(err, tmp.Close())
	if err == nil {
		err = l.rename(tmp.Name(), l.path(stateDir, headFile))
	}

	if err != nil {
		_ = os.Remove(tmp.Name())

		return err
	}

	return nil
}

// pruneTmp deletes, under the lock, temporary files of the head and of waiting records more than staleTmp
// older than the head: a hook killed before the rename leaves its file behind. A younger file may still be
// renamed. Both times are file times; the log's clock (injectable, possibly skewed) is not used.
func (l *Log) pruneTmp() {
	headInfo, err := os.Stat(l.path(stateDir, headFile))
	if err != nil {
		return
	}

	entries, err := os.ReadDir(l.path(stateDir, ""))
	if err != nil {
		return
	}

	cutoff := headInfo.ModTime().Add(-staleTmp)

	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, headFile+".") && !strings.HasPrefix(name, pendingTmp) || !strings.HasSuffix(name, ".tmp") {
			continue
		}

		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(l.path(stateDir, name))
		}
	}
}
