// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// staleTmp is the age after which Prune deletes a head temporary file that no append renamed.
const staleTmp = time.Hour

// staged holds the files that Append opens before it takes the lock, so that the lock is held
// only to read the head, seal and write the record and rename the head (§8.5, NFR-3.5).
type staged struct {
	name string   // the record's daily file
	log  *os.File // that file opened for appending; nil when it does not exist yet
	tmp  *os.File // a new head temporary file, state/chain-head.json.<pid>-<random>.tmp
}

// stage opens the record's daily file, when it exists, and creates a head temporary file whose name
// no other live process uses. Any failure to open the daily file leaves it to the locked path.
func (l *Log) stage(file string) (staged, error) {
	s := staged{name: file}

	if f, err := l.open(l.path(eventsDir, file), os.O_WRONLY|os.O_APPEND, 0); err == nil {
		s.log = f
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

	return s, nil
}

// takeLog hands the open daily file over to the caller when it is file; nil otherwise.
func (s *staged) takeLog(file string) *os.File {
	if s == nil || s.log == nil || s.name != file {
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

	if s.tmp != nil {
		_ = s.tmp.Close()
		_ = os.Remove(s.tmp.Name())
		s.tmp = nil
	}
}

// replaceHead writes h to the staged temporary file and renames it over state/chain-head.json;
// without one (a recovery record before the caller's) it falls back to replace. The file is closed
// before the rename, which Windows needs.
func (l *Log) replaceHead(s *staged, h head) error {
	if s == nil || s.tmp == nil {
		return l.replace(headFile, h)
	}

	tmp := s.tmp
	s.tmp = nil

	b, err := json.Marshal(h)
	if err == nil {
		_, err = tmp.Write(b)
	}

	err = errors.Join(err, tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), l.path(stateDir, headFile))
	}

	if err != nil {
		_ = os.Remove(tmp.Name())

		return notWritable("replace "+headFile, err)
	}

	return nil
}

// pruneTmp deletes, under the lock, head temporary files more than staleTmp older than the head:
// a hook killed between stage and the rename leaves its file behind. A younger file may still be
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
		if !strings.HasPrefix(name, headFile+".") || !strings.HasSuffix(name, ".tmp") {
			continue
		}

		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(l.path(stateDir, name))
		}
	}
}
