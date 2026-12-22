// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"slices"
	"strconv"
	"strings"
)

// trustedPrincipals are the principals other than the current user that may
// own and write a program that is run (scan-engine §1.3, condition 2 on
// Windows): SYSTEM, Administrators, the built-in administrator and
// TrustedInstaller, as SDDL aliases and as SID strings.
func trustedPrincipals() []string {
	return []string{"SY", "BA", "LA", "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
}

// sddlRights are the access masks of the two-letter SDDL rights.
func sddlRights() map[string]uint32 {
	return map[string]uint32{
		"GA": 0x10000000, "GR": 0x80000000, "GW": 0x40000000, "GX": 0x20000000,
		"RC": 0x20000, "SD": 0x10000, "WD": 0x40000, "WO": 0x80000,
		"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
		"FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0,
	}
}

// readMask is every right of a file or directory that writes nothing:
// FILE_READ_DATA (list), FILE_READ_EA, FILE_EXECUTE (traverse),
// FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, GENERIC_READ and
// GENERIC_EXECUTE. Any other bit may write.
const readMask = 0x1 | 0x8 | 0x20 | 0x80 | 0x20000 | 0x100000 | 0x80000000 | 0x20000000

// writableSDDL reports whether the security descriptor sddl, the owner and
// DACL in SDDL form, lets a principal other than user (a SID string) and the
// trusted principals write the object: an owner that is neither, a null
// DACL, or an allow entry that applies to the object and grants such a
// principal a right outside readMask. Deny entries cannot widen access and
// inherit-only entries do not apply to the object. Anything it does not
// understand counts as writable, so the program is not run.
func writableSDDL(sddl, user string) bool {
	trusted := func(sid string) bool {
		return sid == user || sid == "OW" || slices.Contains(trustedPrincipals(), sid)
	}
	rest, ok := strings.CutPrefix(sddl, "O:")
	if !ok {
		return true
	}
	owner, dacl, ok := strings.Cut(rest, "D:")
	if !ok {
		return true
	}
	if g := strings.Index(owner, "G:"); g >= 0 {
		owner = owner[:g]
	}
	if !trusted(owner) {
		return true
	}
	if s := strings.Index(dacl, "S:"); s >= 0 {
		dacl = dacl[:s]
	}
	open := strings.IndexByte(dacl, '(')
	if open < 0 {
		// No entry grants anything; a null DACL (NO_ACCESS_CONTROL) or an
		// unknown flag counts as writable.
		return strings.Trim(dacl, "PAIR") != ""
	}
	if strings.Contains(dacl[:open], "NO_ACCESS_CONTROL") || !strings.HasSuffix(dacl, ")") {
		return true
	}
	for _, ace := range strings.Split(dacl[open+1:len(dacl)-1], ")(") {
		f := strings.Split(ace, ";")
		if len(f) != 6 || len(f[1])%2 != 0 {
			return true
		}
		inheritOnly := false
		for i := 0; i < len(f[1]); i += 2 {
			switch f[1][i : i+2] {
			case "IO":
				inheritOnly = true
			case "OI", "CI", "NP", "ID", "SA", "FA":
			default:
				return true
			}
		}
		switch f[0] {
		case "D", "OD":
			continue
		case "A", "OA":
		default:
			return true
		}
		if inheritOnly || trusted(f[5]) {
			continue
		}
		mask, ok := accessMask(f[2])
		if !ok || mask&^readMask != 0 {
			return true
		}
	}
	return false
}

// accessMask returns the access mask of an SDDL rights field: a hexadecimal
// number or a sequence of two-letter rights. ok is false for anything else.
func accessMask(rights string) (uint32, bool) {
	if hex, ok := strings.CutPrefix(strings.ToLower(rights), "0x"); ok {
		mask, err := strconv.ParseUint(hex, 16, 32)
		return uint32(mask), err == nil
	}
	if rights == "" || len(rights)%2 != 0 {
		return 0, false
	}
	var mask uint32
	known := sddlRights()
	for i := 0; i < len(rights); i += 2 {
		bits, ok := known[rights[i:i+2]]
		if !ok {
			return 0, false
		}
		mask |= bits
	}
	return mask, true
}
