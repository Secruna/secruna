// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import "sync"

// Lookups remembers what the file system said about each name, so that one hook call, whose words
// share their directories, asks once per name. A name below an automounter or a network mount can
// cost 10 ms for each question. The answers are never refreshed: make one Lookups per call and
// drop it with the call. It is safe for concurrent use.
type Lookups struct {
	mu        sync.Mutex
	all, disk int
	fs        hostFS
}

// NewLookups returns an empty memory in front of the file system of this process.
func NewLookups() *Lookups { return newLookups(realFS()) }

func newLookups(host hostFS) *Lookups {
	l := &Lookups{}
	memo := memoFS(hostFS{
		os:       host.os,
		lstat:    func(name string) (bool, error) { l.disk++; return host.lstat(name) },
		readlink: func(name string) (string, error) { l.disk++; return host.readlink(name) },
	})
	l.fs = hostFS{
		os: host.os,
		lstat: func(name string) (bool, error) {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.all++
			return memo.lstat(name)
		},
		readlink: func(name string) (string, error) {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.all++
			return memo.readlink(name)
		},
	}
	return l
}

// Asked returns how many questions were asked, and how many of them reached the file system.
func (l *Lookups) Asked() (all, disk int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.all, l.disk
}

// host returns the file system to consult: the memory, or the file system itself for nil.
func (l *Lookups) host() hostFS {
	if l == nil {
		return realFS()
	}
	return l.fs
}
