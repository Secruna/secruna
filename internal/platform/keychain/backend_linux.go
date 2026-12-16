// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"context"
	"errors"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/zalando/go-keyring"
)

// secretService uses the pinned library's Secret Service protocol; it never starts a session bus.
type secretService struct{}

func platformBackend() Backend                       { return secretService{} }
func (secretService) fallbackAllowed(err error) bool { return errors.Is(err, errUnavailable) }

func (b secretService) Set(ctx context.Context, service, account, value string) error {
	_, err := b.call(ctx, func() (string, error) { return "", keyring.Set(service, account, value) })
	return err
}

func (b secretService) Get(ctx context.Context, service, account string) (string, error) {
	return b.call(ctx, func() (string, error) { return keyring.Get(service, account) })
}

func (b secretService) Delete(ctx context.Context, service, account string) error {
	_, err := b.call(ctx, func() (string, error) { return "", keyring.Delete(service, account) })
	// Unavailability cannot prove that a persistent OS item was deleted.
	return err
}

// The library has no context API. Bound the caller's wait; a timed-out or refused operation never falls back.
// A pending OS prompt may finish after the caller returns, but cannot create a fallback key file.
func (secretService) call(ctx context.Context, fn func() (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	type result struct {
		value string
		err   error
	}
	done := make(chan result, 1)
	go func() {
		// Discovery without autostart keeps headless systems from spawning dbus-launch.
		probe, err := dbus.SessionBusPrivateNoAutoStartup(dbus.WithContext(ctx))
		if err != nil {
			if err.Error() == "dbus: couldn't determine address of session bus" {
				err = errUnavailable
			}
			done <- result{err: secretServiceError(err)}
			return
		}
		_ = probe.Close()
		value, err := fn()
		if len(value) > 4096 {
			value, err = "", errors.New("keychain: oversized Secret Service item")
		}
		done <- result{value, secretServiceError(err)}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-done:
		return r.value, r.err
	}
}

func secretServiceError(err error) error {
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	var remote dbus.Error
	if errors.As(err, &remote) && (remote.Name == "org.freedesktop.DBus.Error.ServiceUnknown" || remote.Name == "org.freedesktop.DBus.Error.NameHasNoOwner") {
		return errUnavailable
	}
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return errUnavailable
	}
	return err
}
