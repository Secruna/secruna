// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

// registryKey names the Windows source in results.
const registryKey = `HKLM\SOFTWARE\Policies\Secruna\CLI`

func loadRegistry(ctx context.Context, r Registry) Result {
	untrusted := func(reason string) Result { return Result{State: StateUntrusted, Source: registryKey, Reason: reason} }
	if r == nil {
		return untrusted("no registry on this platform")
	}
	values, descriptors, err := r.Read(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return Result{State: StateAbsent, Source: registryKey}
	}
	if err != nil || len(descriptors) == 0 {
		return untrusted("the policy key cannot be examined")
	}
	for _, sddl := range descriptors {
		if !adminOnly(sddl) {
			return untrusted("the policy key or a parent key is not owned by SYSTEM or Administrators, or another account may write it")
		}
	}
	c := Config{ControlURL: values["control_url"], EnrolmentToken: values["enrolment_token"], DeviceLabel: values["device_label"], AssertedUser: values["asserted_user"]}
	ok := true
	for name, v := range values {
		switch name {
		case "control_url", "enrolment_token", "device_label", "asserted_user":
		case "guard_clients":
			c.GuardClients = strings.Split(v, ",")
		case "lock_settings":
			c.LockSettings, ok = v == "1", ok && (v == "0" || v == "1")
		case "allow_logout":
			allow := v == "1"
			c.AllowLogout, ok = &allow, ok && (v == "0" || v == "1")
		default:
			ok = false
		}
	}
	if !ok {
		return Result{State: StateInvalid, Source: registryKey, Reason: "a value is unknown or not valid"}
	}
	return validated(registryKey, c)
}

// adminAccounts are the trustees that may own and write the policy key: SYSTEM, Administrators and TrustedInstaller,
// as SDDL aliases and as SID strings.
func adminAccounts() []string {
	return []string{"SY", "BA", "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
}

// readRights are the SDDL rights that grant no write: generic, key and standard read and execute.
func readRights() []string { return []string{"GR", "GX", "KR", "KX", "RC"} }

// readMask is KEY_READ, KEY_EXECUTE, GENERIC_READ and GENERIC_EXECUTE; any other bit of a numeric mask may write.
const readMask = 0x20019 | 0x80000000 | 0x20000000

// adminOnly reports whether the SDDL of a key has an administrator owner and a DACL whose allow entries grant a write
// right only to administrators. Entries that apply only to children (IO) are skipped; deny entries cannot widen
// access. Anything it does not understand is not admin-only.
func adminOnly(sddl string) bool {
	owner, rest, ok := strings.Cut(strings.TrimPrefix(sddl, "O:"), "D:")
	if !strings.HasPrefix(sddl, "O:") || !ok {
		return false
	}
	if g := strings.Index(owner, "G:"); g >= 0 {
		owner = owner[:g]
	}
	if !slices.Contains(adminAccounts(), owner) {
		return false
	}
	if s := strings.Index(rest, "S:"); s >= 0 {
		rest = rest[:s]
	}
	open := strings.IndexByte(rest, '(')
	if open < 0 || strings.Contains(rest[:open], "NO_ACCESS_CONTROL") || !strings.HasSuffix(rest, ")") {
		return false
	}
	for _, ace := range strings.Split(rest[open+1:len(rest)-1], ")(") {
		f := strings.Split(ace, ";")
		if len(f) != 6 {
			return false
		}
		inheritOnly := false
		if len(f[1])%2 != 0 {
			return false
		}
		for i := 0; i < len(f[1]); i += 2 {
			switch f[1][i : i+2] {
			case "IO":
				inheritOnly = true
			case "OI", "CI", "NP", "ID", "SA", "FA":
			default:
				return false
			}
		}
		if f[0] == "D" || f[0] == "OD" || inheritOnly {
			continue
		}
		if !slices.Contains(adminAccounts(), f[5]) && writes(f[2]) {
			return false
		}
	}
	return true
}

// writes reports whether an SDDL rights field may grant a write.
func writes(rights string) bool {
	if hex, ok := strings.CutPrefix(strings.ToLower(rights), "0x"); ok {
		mask, err := strconv.ParseUint(hex, 16, 32)
		return err != nil || mask&^readMask != 0
	}
	if len(rights)%2 != 0 {
		return true
	}
	for i := 0; i < len(rights); i += 2 {
		if !slices.Contains(readRights(), rights[i:i+2]) {
			return true
		}
	}
	return false
}
