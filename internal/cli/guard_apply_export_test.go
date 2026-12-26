// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"os"
	"time"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/doctor"
)

// WithSystem returns ctx carrying the identity and the file-system root prefix that guard apply --scope system uses
// in place of this process's identity and the real system directories.
func WithSystem(ctx context.Context, id apply.Identity, root string) context.Context {
	s := systemSeam{id: id, root: root}
	s.now = func() time.Time { return time.Date(2026, 11, 22, 14, 30, 58, 0, time.UTC) }
	s.newID = func() string { return "ins_01m81tnknme00r000000000001" }
	s.chown = func(path string, uid, gid int) error {
		if os.Geteuid() == 0 {
			return os.Lchown(path, uid, gid)
		}
		return nil
	}
	return context.WithValue(ctx, systemKey{}, s)
}

// DoctorPolicy is check 5 of guard doctor for the working directory cwd, without a system policy.
func DoctorPolicy(ctx context.Context, home, version, cwd string) doctor.Result {
	return checkDoctorPolicy(ctx, home, version, "", cwd)
}
