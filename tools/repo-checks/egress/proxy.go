// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

func (d driver) feed(ctx context.Context, command invocation, allowed []string) error {
	start := d.startProxy
	if start == nil {
		start = openProxy
	}
	proxy, err := start(ctx)
	if err != nil {
		return err
	}
	defer proxy.close()
	output, err := d.trace(ctx, command, proxy.address)
	if err != nil {
		return err
	}
	if !strings.Contains(output, "update refused") {
		return fmt.Errorf("feed did not report proxy refusal")
	}
	hosts := proxy.hosts()
	if err := checkHosts(hosts, allowed); err != nil {
		return fmt.Errorf("secruna feed update: %w", err)
	}
	_, err = fmt.Fprintf(d.out, "secruna feed update: recorded hosts %s (documented)\n", strings.Join(hosts, ", "))
	return err
}

type recordingProxy struct {
	address string
	hosts   func() []string
	close   func()
}

// recorder refuses every request and keeps the authorities of the first 32.
// Neither of its two markers has a port, so checkHosts refuses both.
type recorder struct {
	mu   sync.Mutex
	seen []string
}

func (c *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	if len(c.seen) < 32 {
		if r.Method == http.MethodConnect {
			c.seen = append(c.seen, r.Host)
		} else {
			c.seen = append(c.seen, "invalid request")
		}
	} else if len(c.seen) == 32 {
		c.seen = append(c.seen, "recording limit")
	}
	c.mu.Unlock()
	w.WriteHeader(http.StatusBadGateway)
}

func (c *recorder) hosts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.seen)
}

func openProxy(ctx context.Context) (recordingProxy, error) {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return recordingProxy{}, fmt.Errorf("recording proxy: %w", err)
	}
	rec := &recorder{}
	server := &http.Server{
		ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx },
		Handler:     rec,
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	return recordingProxy{
		address: listener.Addr().String(),
		hosts:   rec.hosts,
		close:   func() { _ = server.Close(); <-done },
	}, nil
}
