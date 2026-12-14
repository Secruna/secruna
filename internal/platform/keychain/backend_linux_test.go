// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package keychain

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
	ss "github.com/zalando/go-keyring/secret_service"
)

// busDriver is the well-known name of the message bus itself.
const busDriver = "org.freedesktop.DBus"

// fakeBus is an in-process D-Bus session bus on a Unix socket in the test's directory. It does what the client
// library needs from a bus: EXTERNAL authentication, Hello, RequestName and unicast routing. A call to a name
// nobody owns is answered with ServiceUnknown, as a bus without service files answers it, so no desktop
// keyring can ever be reached. It needs no dbus-daemon on the runner.
type fakeBus struct {
	mu     sync.Mutex
	conns  map[string]net.Conn // unique name -> connection
	names  map[string]string   // well-known name -> unique name
	next   int
	serial uint32
}

func (b *fakeBus) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go b.handle(c)
	}
}

// handle authenticates one client, then routes its messages until it disconnects.
func (b *fakeBus) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	in := bufio.NewReader(c)
	if nul, err := in.ReadByte(); err != nil || nul != 0 {
		return
	}
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSuffix(line, "\r\n")
		reply := "ERROR"
		switch {
		case line == "BEGIN":
			reply = ""
		case line == "AUTH" || line == "CANCEL":
			reply = "REJECTED EXTERNAL"
		case strings.HasPrefix(line, "AUTH EXTERNAL"), strings.HasPrefix(line, "DATA"):
			reply = "OK 0123456789abcdef0123456789abcdef"
		}
		if reply == "" {
			break
		}
		if _, err := io.WriteString(c, reply+"\r\n"); err != nil {
			return
		}
	}
	b.mu.Lock()
	b.next++
	name := ":1." + strconv.Itoa(b.next)
	b.conns[name] = c
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.conns, name)
		for wk, owner := range b.names {
			if owner == name {
				delete(b.names, wk)
			}
		}
	}()
	for {
		msg, raw, bodyAt, err := readMessage(in)
		if err != nil {
			return
		}
		msg.Headers[dbus.FieldSender] = dbus.MakeVariant(name)
		dest, _ := msg.Headers[dbus.FieldDestination].Value().(string)
		if dest == busDriver {
			b.driver(name, msg)
			continue
		}
		b.mu.Lock()
		target, ok := b.conns[dest]
		if !ok {
			target, ok = b.conns[b.names[dest]]
		}
		b.mu.Unlock()
		switch {
		case ok:
			msg.Body = nil
			b.send(target, msg, raw, bodyAt)
		case msg.Type == dbus.TypeMethodCall && msg.Flags&dbus.FlagNoReplyExpected == 0:
			b.answer(name, msg, "org.freedesktop.DBus.Error.ServiceUnknown", "the name has no owner")
		}
	}
}

// driver answers the methods of the bus itself that the client library calls.
func (b *fakeBus) driver(sender string, call *dbus.Message) {
	member, _ := call.Headers[dbus.FieldMember].Value().(string)
	switch member {
	case "Hello":
		b.answer(sender, call, "", sender)
	case "RequestName":
		wk, _ := call.Body[0].(string)
		b.mu.Lock()
		code := uint32(dbus.RequestNameReplyExists)
		if owner, taken := b.names[wk]; !taken || owner == sender {
			b.names[wk], code = sender, uint32(dbus.RequestNameReplyPrimaryOwner)
		}
		b.mu.Unlock()
		if code == uint32(dbus.RequestNameReplyPrimaryOwner) {
			// The client library accepts calls for a well-known name only after this signal.
			b.emit(sender, &dbus.Message{Type: dbus.TypeSignal, Flags: dbus.FlagNoReplyExpected, Body: []interface{}{wk}, Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldPath:      dbus.MakeVariant(dbus.ObjectPath("/org/freedesktop/DBus")),
				dbus.FieldInterface: dbus.MakeVariant(busDriver),
				dbus.FieldMember:    dbus.MakeVariant("NameAcquired"),
			}})
		}
		b.answer(sender, call, "", code)
	case "AddMatch", "RemoveMatch":
		b.answer(sender, call, "")
	default:
		b.answer(sender, call, "org.freedesktop.DBus.Error.UnknownMethod", member)
	}
}

// answer sends a reply, or an error named errName, from the bus to the caller of call.
func (b *fakeBus) answer(to string, call *dbus.Message, errName string, body ...interface{}) {
	msg := &dbus.Message{Type: dbus.TypeMethodReply, Flags: dbus.FlagNoReplyExpected, Body: body, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(call.Serial()),
	}}
	if errName != "" {
		msg.Type, msg.Headers[dbus.FieldErrorName] = dbus.TypeError, dbus.MakeVariant(errName)
	}
	b.emit(to, msg)
}

// emit sends msg from the bus to the connection with the unique name to.
func (b *fakeBus) emit(to string, msg *dbus.Message) {
	msg.Headers[dbus.FieldDestination] = dbus.MakeVariant(to)
	msg.Headers[dbus.FieldSender] = dbus.MakeVariant(busDriver)
	if len(msg.Body) > 0 {
		msg.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(msg.Body...))
	}
	b.mu.Lock()
	target := b.conns[to]
	b.mu.Unlock()
	if target != nil {
		b.send(target, msg, nil, 0)
	}
}

// send writes msg to c. A message of the bus (raw nil) has its body in msg.Body and gets a serial of its own.
// A routed message keeps its sender's serial, and its body goes on as the sender encoded it (raw from
// bodyAt, with the body length of raw), because decoded struct arguments do not encode back to their signature.
func (b *fakeBus) send(c net.Conn, msg *dbus.Message, raw []byte, bodyAt int) {
	var buf bytes.Buffer
	if msg.EncodeTo(&buf, binary.LittleEndian) != nil {
		return
	}
	out := buf.Bytes()
	b.mu.Lock()
	defer b.mu.Unlock()
	if raw == nil {
		b.serial++
		binary.LittleEndian.PutUint32(out[8:12], b.serial)
	} else {
		copy(out[4:8], raw[4:8])
		out = append(out, raw[bodyAt:]...)
	}
	_, _ = c.Write(out)
}

// readMessage reads one little-endian message; it returns it decoded, its bytes as they were sent and the
// offset of its body in them.
func readMessage(in *bufio.Reader) (*dbus.Message, []byte, int, error) {
	raw := make([]byte, 16)
	if _, err := io.ReadFull(in, raw); err != nil {
		return nil, nil, 0, err
	}
	bodyLen := int(binary.LittleEndian.Uint32(raw[4:8]))
	headerLen := (16 + int(binary.LittleEndian.Uint32(raw[12:16])) + 7) &^ 7
	if raw[0] != 'l' || bodyLen > 1<<20 || headerLen > 1<<16 {
		return nil, nil, 0, errors.New("fake bus: unsupported message")
	}
	raw = append(raw, make([]byte, headerLen-16+bodyLen)...)
	if _, err := io.ReadFull(in, raw[16:]); err != nil {
		return nil, nil, 0, err
	}
	msg, err := dbus.DecodeMessage(bytes.NewReader(raw))
	return msg, raw, headerLen, err
}

// privateBus starts an isolated in-process D-Bus session; no desktop service or device key is used.
func privateBus(t *testing.T) *dbus.Conn {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bus")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go (&fakeBus{conns: map[string]net.Conn{}, names: map[string]string{}}).serve(ln)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+path)
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		if shared, err := dbus.SessionBus(); err == nil {
			_ = shared.Close()
		}
	})
	return conn
}

// fakeSecretService speaks the protocol used by go-keyring, including attributes and session references.
func fakeSecretService(t *testing.T, conn *dbus.Conn) func(bool) {
	t.Helper()
	const service = "org.freedesktop.Secret.Service"
	const collection = "org.freedesktop.Secret.Collection"
	const item = "org.freedesktop.Secret.Item"
	root := dbus.ObjectPath("/org/freedesktop/secrets")
	col := dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	session := dbus.ObjectPath("/org/freedesktop/secrets/session/test")
	entry := dbus.ObjectPath("/org/freedesktop/secrets/collection/login/item")
	var mu sync.Mutex
	var saved *ss.Secret
	var locked bool
	attrs := map[string]string{}
	export := func(path dbus.ObjectPath, iface string, methods map[string]interface{}) {
		t.Helper()
		if err := conn.ExportMethodTable(methods, path, iface); err != nil {
			t.Fatal(err)
		}
	}
	export(root, service, map[string]interface{}{
		"OpenSession": func(algorithm string, _ dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
			if algorithm != "plain" {
				return dbus.MakeVariant(""), "/", dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
			}
			return dbus.MakeVariant(""), session, nil
		},
		"Unlock": func(paths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
			mu.Lock()
			defer mu.Unlock()
			if locked {
				return nil, "/", dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []interface{}{"{{secret:backend-error:1}}"})
			}
			return paths, "/", nil
		},
	})
	export(root, "org.freedesktop.DBus.Properties", map[string]interface{}{
		"Get": func(_, _ string) (dbus.Variant, *dbus.Error) { return dbus.MakeVariant([]dbus.ObjectPath{col}), nil },
	})
	export(session, "org.freedesktop.Secret.Session", map[string]interface{}{"Close": func() *dbus.Error { return nil }})
	export(col, collection, map[string]interface{}{
		"CreateItem": func(properties map[string]dbus.Variant, value ss.Secret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
			mu.Lock()
			defer mu.Unlock()
			attributes, ok := properties[item+".Attributes"].Value().(map[string]string)
			if !ok || !replace || value.Session != session || attributes["service"] != Service || attributes["username"] != AccountPending ||
				string(value.Value) != base64.StdEncoding.EncodeToString(testKey().Seed()) {
				return "/", "/", dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
			}
			attrs, saved = attributes, &value
			return entry, "/", nil
		},
		"SearchItems": func(want map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
			mu.Lock()
			defer mu.Unlock()
			if saved != nil && want["service"] == attrs["service"] && want["username"] == attrs["username"] {
				return []dbus.ObjectPath{entry}, nil
			}
			return []dbus.ObjectPath{}, nil
		},
	})
	export(entry, item, map[string]interface{}{
		"GetSecret": func(s dbus.ObjectPath) (ss.Secret, *dbus.Error) {
			mu.Lock()
			defer mu.Unlock()
			if saved == nil || s != session {
				return ss.Secret{}, dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
			}
			return *saved, nil
		},
		"Delete": func() (dbus.ObjectPath, *dbus.Error) { mu.Lock(); defer mu.Unlock(); saved = nil; return "/", nil },
	})
	reply, err := conn.RequestName("org.freedesktop.secrets", dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("fake Secret Service name: %d, %v", reply, err)
	}
	return func(value bool) { mu.Lock(); defer mu.Unlock(); locked = value }
}

func TestLinuxSecretService(t *testing.T) {
	conn := privateBus(t)
	t.Run("unavailable", func(t *testing.T) { checkFallback(t, nil, true) })
	var fallbackWarning bytes.Buffer
	fallback := options(t, nil, "", &fallbackWarning)
	if storage, err := Store(t.Context(), fallback, testKey()); err != nil || storage != StorageFile {
		t.Fatalf("Store before service starts: %s, %v", storage, err)
	}
	locked := fakeSecretService(t, conn)
	t.Run("file survives service startup", func(t *testing.T) {
		key, storage, err := Load(t.Context(), PurposeSync, fallback)
		if err != nil || storage != StorageFile || !key.Equal(testKey()) {
			t.Fatalf("Load after service starts: %s, %v", storage, err)
		}
	})
	t.Run("stored in Secret Service", func(t *testing.T) {
		var warning bytes.Buffer
		o := options(t, nil, "", &warning)
		if storage, err := Store(t.Context(), o, testKey()); err != nil || storage != StorageOS {
			t.Fatalf("Store: %s, %v", storage, err)
		}
		if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("Secret Service success created a file")
		}
		if key, storage, err := Load(t.Context(), PurposeScanUpload, o); err != nil || storage != StorageOS || !key.Equal(testKey()) {
			t.Fatalf("Load: %s, %v", storage, err)
		}
		if err := Delete(t.Context(), o); err != nil {
			t.Fatal(err)
		}
		if key, _, err := Load(t.Context(), PurposeSync, o); !errors.Is(err, ErrNoKey) || key != nil {
			t.Fatal("deleted item still present")
		}
		if warning.Len() != 0 {
			t.Fatal("OS success emitted fallback warning")
		}
	})
	t.Run("locked service", func(t *testing.T) {
		locked(true)
		defer locked(false)
		var warning bytes.Buffer
		o := options(t, nil, "", &warning)
		if _, err := Store(t.Context(), o, testKey()); err == nil {
			t.Fatal("locked service silently fell back")
		}
		if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("locked service created a key file")
		}
		if err := writeFile(o.Home, testKey()); err != nil {
			t.Fatal(err)
		}
		if key, _, err := Load(t.Context(), PurposeSync, o); err == nil || key != nil {
			t.Fatal("locked service read fallback")
		}
		if warning.Len() != 0 {
			t.Fatal("locked service emitted fallback warning")
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		var warning bytes.Buffer
		o := options(t, nil, "", &warning)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := Store(ctx, o, testKey()); err == nil {
			t.Fatal("cancelled store succeeded")
		}
		if _, err := os.Stat(keyFile(o)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("cancelled store wrote a file")
		}
	})
	t.Run("no session bus", func(t *testing.T) {
		if shared, err := dbus.SessionBus(); err == nil {
			_ = shared.Close()
		}
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "absent"))
		checkFallback(t, nil, true)
	})
}

func TestLinuxHeadlessFallback(t *testing.T) {
	for _, runtimeDir := range []string{"unset", "no bus"} {
		t.Run(runtimeDir, func(t *testing.T) {
			t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
			dir := ""
			if runtimeDir == "no bus" {
				dir = t.TempDir()
			}
			t.Setenv("XDG_RUNTIME_DIR", dir)
			var warning bytes.Buffer
			o := options(t, nil, "", &warning)
			if storage, err := Store(t.Context(), o, testKey()); err != nil || storage != StorageFile {
				t.Fatalf("headless Store: %s, %v", storage, err)
			}
			if key, storage, err := Load(t.Context(), PurposeSync, o); err != nil || storage != StorageFile || !key.Equal(testKey()) {
				t.Fatalf("headless Load: %s, %v", storage, err)
			}
			if warning.Len() == 0 {
				t.Fatal("headless file fallback omitted its warning")
			}
		})
	}
}
