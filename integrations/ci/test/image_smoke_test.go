// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// smokeDocker answers the image lookups of image_test.sh and runs the script of the mounted
// checkout on the host, with the container paths mapped to WORK and with the real helper.
// OWNER=1 is git's own switch for a checkout that belongs to another user.
const smokeDocker = `#!/bin/sh
set -eu
case "$*" in
*'{{.Architecture}}'*) echo amd64; exit 0 ;;
*Entrypoint*) echo '[]'; exit 0 ;;
*'secruna version && git'*)
    printf 'secruna 1.2.3 (test)\ngit version 2.0.0\nusage: secruna-pr-base <base-commit>\n'; exit 0 ;;
esac
repo=
while [ "$#" -gt 0 ]; do
    case $1 in
    -v) repo=${2%:/repo:ro}; shift ;;
    sh) break ;;
    esac
    shift
done
[ -n "$repo" ] || exit 0
[ "$1 $2" = 'sh -c' ]
script=$(printf '%s\n' "$3" | sed -e "s#/tmp/#$WORK/#g" -e "s#/repo#$repo#g")
shift 3
cd "$repo"
PATH=$WORK/image:$PATH GIT_TEST_ASSUME_DIFFERENT_OWNER=$OWNER sh -c "$script" "$@"
`

// The image runs as a user that does not own the CI checkout. The smoke test must notice an
// image in which the helper works without the trust line, fails with it, or reports success
// for a base commit that it does not have.
func TestImageSmokeUsesACheckoutOfAnotherUser(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	helper, err := os.ReadFile(filepath.Join(root, "integrations/ci/secruna-pr-base"))
	if err != nil {
		t.Fatal(err)
	}
	const lookup = `if ! git cat-file -e "$base^{commit}" 2>/dev/null; then`
	if !strings.Contains(string(helper), lookup) {
		t.Fatalf("missing test precondition %q", lookup)
	}
	for _, tc := range []struct {
		name, owner, helper string
		ok                  bool
	}{
		{"checkout of another user", "1", string(helper), true},
		{"ownership is not enforced", "0", string(helper), false},
		{"helper always refuses", "1", "#!/bin/sh\nexit 2\n", false},
		{"absent base commit accepted", "1", strings.Replace(string(helper), lookup, lookup+" mkdir \"$dir\"; : > \"$dir/.secruna-pr-base\"; exit 0;", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Git compares the trusted directory with the resolved path.
			work, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for path, text := range map[string]string{"host/docker": smokeDocker, "image/secruna-pr-base": tc.helper} {
				file := filepath.Join(work, path)
				if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(text), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "sh", "-c", `PATH=$WORK/host:$PATH exec sh "$@"`, "smoke",
				filepath.Join(root, "integrations/ci/test/image_test.sh"), "acme/image:1", "amd64", "1.2.3")
			cmd.Env = append(cmd.Environ(), "HOME="+work, "TMPDIR="+work, "WORK="+work, "OWNER="+tc.owner,
				"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=0")
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("smoke test error = %v, want success %v\n%s", err, tc.ok, out)
			}
		})
	}
}
