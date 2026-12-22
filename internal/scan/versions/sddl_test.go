// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package versions

import "testing"

// TestWritableSDDL is SEC-13 condition 2 in its Windows form over security
// descriptors as GetNamedSecurityInfoW and
// ConvertSecurityDescriptorToStringSecurityDescriptorW report them: only the
// user, Administrators, SYSTEM and TrustedInstaller may own the program or
// hold a write right on it; deny and inherit-only entries do not count, and
// what does not parse counts as writable.
func TestWritableSDDL(t *testing.T) {
	t.Parallel()

	const user = "S-1-5-21-1004336348-1177238915-682003330-1001"
	const installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

	for _, tc := range []struct {
		name, sddl string
		writable   bool
	}{
		{"user profile", "O:" + user + "G:" + user + "D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;" + user + ")", false},
		{"program files", "O:" + installer + "D:PAI(A;;FA;;;" + installer + ")(A;;0x1301bf;;;SY)(A;;0x1301bf;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;S-1-15-2-1)", false},
		{"owner administrators, read for everyone", "O:BAD:(A;;FA;;;BA)(A;;FRFX;;;WD)", false},
		{"generic read and execute for users", "O:SYD:(A;;GRGX;;;BU)(A;;GA;;;SY)", false},
		{"owner rights entry", "O:" + user + "D:(A;;FA;;;OW)", false},
		{"inherit-only creator owner", "O:BAD:(A;OICIIO;GA;;;CO)(A;;FA;;;BA)", false},
		{"deny for everyone", "O:BAD:(D;;FA;;;WD)(A;;FA;;;BA)", false},
		{"empty DACL", "O:BAD:P", false},
		{"modify for authenticated users", "O:BAD:(A;OICIID;0x1301bf;;;AU)", true},
		{"write for users", "O:" + user + "D:(A;;0x100116;;;BU)(A;;FA;;;" + user + ")", true},
		{"full control for everyone", "O:BAD:(A;;FA;;;WD)", true},
		{"generic write for a user SID", "O:BAD:(A;;GW;;;S-1-5-21-1-2-3-1002)", true},
		{"delete child for users", "O:BAD:(A;;DT;;;BU)", true},
		{"write DAC for users", "O:BAD:(A;;WD;;;BU)", true},
		{"another owner", "O:S-1-5-21-1-2-3-1002D:(A;;FA;;;BA)", true},
		{"null DACL", "O:BAD:NO_ACCESS_CONTROL", true},
		{"no owner", "D:(A;;FA;;;BA)", true},
		{"no DACL", "O:BA", true},
		{"unknown entry type", "O:BAD:(XA;;FA;;;WD;(Member_of {SID(BA)}))", true},
		{"unknown flag", "O:BAD:(A;ZZ;FR;;;BU)", true},
		{"unknown right", "O:BAD:(A;;QQ;;;BU)", true},
		{"malformed mask", "O:BAD:(A;;0xZZ;;;BU)", true},
		{"unterminated entry", "O:BAD:(A;;FA;;;BA", true},
		{"empty", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := writableSDDL(tc.sddl, user); got != tc.writable {
				t.Errorf("writableSDDL(%q) = %v, want %v", tc.sddl, got, tc.writable)
			}
		})
	}
}
