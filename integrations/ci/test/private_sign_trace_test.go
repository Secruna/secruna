// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const bundleFormatFlag = "--new-bundle-format=false"

// fakeCosign signs with a hash over the key id and the file. A verification
// that needs the transparency log fails on the proxy, as the pinned cosign does.
const fakeCosign = `#!/usr/bin/env bash
set -eu
command=$1; shift
key='' sig='' prefix='' offline=0 file=''
while [ $# -gt 0 ]; do case "$1" in
    --key) key=$2; shift ;;
    --signature | --output-signature) sig=$2; shift ;;
    --output-key-prefix) prefix=$2; shift ;;
    --insecure-ignore-tlog=true) offline=1 ;;
    --*) ;;
    *) file=$1 ;;
    esac; shift; done
mac() { { echo "$1"; cat "$file"; } | cksum; }
case "$command" in
version) echo 'GitVersion:    v3.1.4' ;;
generate-key-pair) echo "$prefix" > "$prefix.key"; echo "$prefix" > "$prefix.pub" ;;
sign-blob) mac "$COSIGN_PRIVATE_KEY" > "$sig" ;;
verify-blob)
    [ "$offline" = 1 ] || { echo "proxyconnect tcp: dial tcp 127.0.0.1:9: connection refused" >&2; exit 1; }
    [ "$(mac "$(cat "$key")")" = "$(cat "$sig")" ] ;;
esac
`

// fakeStrace runs the command and writes the lines strace -f -q -o writes. The
// variable FAKE_TRACE selects a defect of the traced program or of the trace.
const fakeStrace = `#!/usr/bin/env bash
set -eu
while [ "$1" != -- ]; do
    if [ "$1" = -o ]; then trace=$2; fi
    shift
done
shift
dial='sa_family=AF_INET, sin_port=htons(%s), sin_addr=inet_addr("%s")}, 16) = -1 EINPROGRESS'
case "$FAKE_TRACE $* " in
direct*' sign-blob '*) printf "12 connect(7, {$dial\n" 443 192.0.2.10 >> "$trace" ;;
dns*' generate-key-pair '*) printf '12 sendto(7, "q", 1, 0, {sa_family=AF_INET, sin_port=htons(53)}, 16) = 1\n' >> "$trace" ;;
refused*'/changed-checksums.txt '*) printf "12 connect(7, {$dial\n" 443 192.0.2.10 >> "$trace" ;;
blind*) ;;
*' --insecure-ignore-tlog=true '*) ;;
*' verify-blob '*) printf "12 connect(7, {$dial\n" 9 127.0.0.1 >> "$trace" ;;
esac
code=0
"$@" || code=$?
case "$FAKE_TRACE $* " in
cut*' sign-blob '*) ;;
*) echo "12 +++ exited with $code +++" >> "$trace" ;;
esac
exit "$code"
`

// TestPrivateSignTrace requires --trace to refuse a cosign that opens a
// connection itself, which the closed proxy alone cannot show, and a trace that
// is incomplete or does not see the one connection that must be there.
func TestPrivateSignTrace(t *testing.T) {
	script := readPrivateSign(t)
	for _, tc := range []struct {
		name, fake string
		code       int
		want       string
	}{
		{"clean", "clean", 0, "traced: 6 offline cosign calls, 0 connection attempts"},
		{"direct connection", "direct", 1, "FAIL: an offline cosign call used the network"},
		{"DNS query", "dns", 1, "FAIL: an offline cosign call used the network"},
		{"connection of a refused verification", "refused", 1, "FAIL: an offline cosign call used the network"},
		{"trace without connections", "blind", 1, "FAIL: the trace does not show the online verification"},
		{"incomplete trace", "cut", 1, "FAIL: incomplete trace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runPrivateSign(t, script, tc.fake, "--trace")
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, want %d and %q; output:\n%s", code, tc.code, tc.want, out)
			}
		})
	}
}

// TestPrivateSignTraceNegativeControl removes the search of the traces from the
// script: the direct connection then passes, so the case above depends on it.
func TestPrivateSignTraceNegativeControl(t *testing.T) {
	const search = `grep -hE "$network_calls"`
	script := readPrivateSign(t)
	broken := strings.Replace(script, search, "false", 1)
	if broken == script {
		t.Fatalf("the script does not contain %q", search)
	}
	if code, out := runPrivateSign(t, broken, "direct", "--trace"); code != 0 {
		t.Fatalf("exit %d, want the direct connection to pass unnoticed; output:\n%s", code, out)
	}
}

// TestPrivateSignWithoutTrace keeps the plain run, which must say that direct
// connections were not looked at.
func TestPrivateSignWithoutTrace(t *testing.T) {
	code, out := runPrivateSign(t, readPrivateSign(t), "direct")
	if code != 0 || !strings.Contains(out, "NOT ASSESSED: direct connections and DNS") {
		t.Fatalf("exit %d, want 0 and the note on direct connections; output:\n%s", code, out)
	}
}

// TestPrivateSignFlagsMatchWorkflow compares the options of the script with
// those of the key-based calls of the signing workflow, so that neither changes alone.
func TestPrivateSignFlagsMatchWorkflow(t *testing.T) {
	workflow := readSigningWorkflow(t)
	for _, problem := range signFlagProblems(readPrivateSign(t), workflow) {
		t.Error(problem)
	}
}

// TestPrivateSignFlagsNegativeControl alters one side at a time.
func TestPrivateSignFlagsNegativeControl(t *testing.T) {
	script, workflow := readPrivateSign(t), readSigningWorkflow(t)
	for _, tc := range []struct{ name, script, workflow string }{
		{"flag dropped from one workflow call", script, strings.Replace(workflow, " --use-signing-config=false", "", 1)},
		{"flag value changed in the workflow", script, strings.Replace(workflow, "--tlog-upload=false", "--tlog-upload=true", 1)},
		{"flag added to a workflow verification", script, strings.Replace(workflow, "--insecure-ignore-tlog=true", "--insecure-ignore-tlog=true --offline", 1)},
		{"flag dropped from the script", strings.Replace(script, "--tlog-upload=false", "", 1), workflow},
		{"bundle format dropped from the script", strings.Replace(script, bundleFormatFlag, "", 1), workflow},
		{"no signing call in the workflow", script, strings.ReplaceAll(workflow, "sign-blob", "sign-other")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.script == script && tc.workflow == workflow {
				t.Fatal("the control changed nothing")
			}
			if len(signFlagProblems(tc.script, tc.workflow)) == 0 {
				t.Fatal("the difference was not reported")
			}
		})
	}
}

// signFlagProblems compares the options of the key-based sign-blob and
// verify-blob calls. The workflow may lack bundleFormatFlag, which the pinned
// cosign requires: that defect is known and stated in the release documentation.
func signFlagProblems(script, workflow string) []string {
	var problems []string
	for _, command := range []string{"sign-blob", "verify-blob"} {
		ours, theirs := keyedFlags(script, command), keyedFlags(workflow, command)
		if command == "verify-blob" {
			// One call of the script omits the flag to show that the log lookup fails.
			at := slices.IndexFunc(ours, func(f []string) bool { return !slices.Contains(f, "--insecure-ignore-tlog=true") })
			if at < 0 {
				return append(problems, "the script has no online verification")
			}
			ours = slices.Delete(ours, at, at+1)
		}
		if len(ours) == 0 || len(theirs) == 0 {
			return append(problems, fmt.Sprintf("%s: %d calls in the script, %d in the workflow", command, len(ours), len(theirs)))
		}
		want := ours[0]
		if command == "sign-blob" && !slices.Contains(want, bundleFormatFlag) {
			problems = append(problems, "the script signs without "+bundleFormatFlag)
		}
		for _, got := range slices.Concat(ours[1:], theirs) {
			if command == "sign-blob" && !slices.Contains(got, bundleFormatFlag) {
				got = append(slices.Clone(got), bundleFormatFlag)
				slices.Sort(got)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				problems = append(problems, command+" options differ (-script +workflow):\n"+diff)
			}
		}
	}
	return problems
}

// keyedFlags returns the sorted options of every call of the cosign command
// that names a key. Values in a separate word (paths, the key) are left out.
func keyedFlags(text, command string) [][]string {
	var calls [][]string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		_, call, found := strings.Cut(line, command+" ")
		if !found || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if end := strings.IndexAny(call, ";|>"); end >= 0 {
			call = call[:end]
		}
		var flags []string
		for _, word := range strings.Fields(call) {
			if strings.HasPrefix(word, "--") {
				flags = append(flags, word)
			}
		}
		if slices.Contains(flags, "--key") {
			slices.Sort(flags)
			calls = append(calls, flags)
		}
	}
	return calls
}

func readPrivateSign(t *testing.T) string {
	t.Helper()
	script, err := os.ReadFile("private_sign_test.sh")
	if err != nil {
		t.Fatal(err)
	}
	return string(script)
}

func readSigningWorkflow(t *testing.T) string {
	t.Helper()
	workflow, err := os.ReadFile("../../../tools/release-workflows/.github/workflows/build-sign.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(workflow)
}

// runPrivateSign runs the script on five small archives with the stand-ins for
// cosign and strace; no network and no pinned tool is needed.
func runPrivateSign(t *testing.T, script, fake string, args ...string) (int, string) {
	t.Helper()
	root := t.TempDir()
	write := func(name, data string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
	}
	var sums strings.Builder
	for _, name := range []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip"} {
		name = "secruna_0.1.0_" + name
		write("dist/"+name, name, 0o600)
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(name)), name)
	}
	write("dist/checksums.txt", sums.String(), 0o600)
	write("bin/cosign", fakeCosign, 0o700)
	write("path/strace", fakeStrace, 0o700)
	write("integrations/ci/test/private_sign_test.sh", script, 0o700)
	write("tmp/keep", "", 0o600)
	args = append([]string{filepath.Join(root, "integrations/ci/test/private_sign_test.sh")}, append(args, filepath.Join(root, "dist"))...)
	cmd := exec.CommandContext(t.Context(), "bash", args...)
	cmd.Env = []string{
		"PATH=" + filepath.Join(root, "path") + ":/usr/bin:/bin",
		"TMPDIR=" + filepath.Join(root, "tmp"), "LC_ALL=C", "FAKE_TRACE=" + fake,
	}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}
