// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package withinit is a fixture of TestInitOrder: it stands for a hook package
// whose imports gained a package that declares init().
package withinit

import "github.com/secruna/secruna/internal/guard/hook/testdata/initorder/dep"

// Ready reports whether the imported package ran its init.
func Ready() bool { return dep.Ready }
