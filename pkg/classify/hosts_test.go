// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// gitFixture is the text of the fixture .git/config with the given branch
// checked out.
func gitFixture(t *testing.T, branch string) GitInfo {
	t.Helper()
	data, err := os.ReadFile("testdata/hosts/_git/config")
	if err != nil {
		t.Fatalf("read the fixture config: %v", err)
	}
	return GitInfo{Config: string(data), Branch: branch}
}

// network returns the verdicts of command; the test fails when the command
// is not assessed.
func network(t *testing.T, command string, git GitInfo) []NetMatch {
	t.Helper()
	ms, err := builtinTable(t).NetworkCommand(command, git)
	if err != nil || len(ms) == 0 {
		t.Fatalf("NetworkCommand(%q) = %d segments, error %v", command, len(ms), err)
	}
	return ms
}

// TestNormaliseHost: lower case, trailing dot, bracketed IPv6 (§7.1). A name
// that is not an A-label, an address or a plain DNS name is not a host.
func TestNormaliseHost(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		in, want string
		ok       bool
	}{
		{"Example.COM", "example.com", true},
		{"example.com.", "example.com", true},
		{"XN--Bcher-kva.example", "xn--bcher-kva.example", true}, // an A-label stays as it is
		// IDNA: the A-label of the Lookup profile (vectors of RFC 3492 Punycode).
		{"b\u00fccher.example", "xn--bcher-kva.example", true},
		{"B\u00dcCHER.Example", "xn--bcher-kva.example", true},
		{"m\u00fcnchen.de.", "xn--mnchen-3ya.de", true},
		{"stra\u00dfe.example", "xn--strae-oqa.example", true}, // non-transitional: sharp s stays
		{"\u03c0\u03b1\u03c1\u03ac\u03b4\u03b5\u03b9\u03b3\u03bc\u03b1.example", "xn--hxajbheg2az3al.example", true},
		{"\u043f\u0440\u0438\u043c\u0435\u0440.example", "xn--e1afmkfd.example", true},
		{"\u4e2d\u6587.example", "xn--fiq228c.example", true},
		{"\ud55c\uad6d.example", "xn--3e0b707e.example", true},
		{"\u4f8b\u3048\u3002\u30c6\u30b9\u30c8", "xn--r8jz45g.xn--zckzah", true},     // ideographic full stop
		{"\uff53lack.com", "slack.com", true},                                        // full-width s
		{"\uff25\uff38\uff21\uff2d\uff30\uff2c\uff25\uff0ecom", "example.com", true}, // full-width letters and stop
		// A character whose UTS #46 mapping this package does not hold is unknown, never a guessed A-label.
		{"\u017flack.com", HostUnknown, false},        // long s maps to s
		{"\u0130stanbul.example", HostUnknown, false}, // dotted capital I maps to i and a combining dot
		{"\u1e9e.example", HostUnknown, false},        // capital sharp s maps to ss
		{"e\u0301xample.com", HostUnknown, false},     // a combining mark needs NFC
		{"a\u200db.example", HostUnknown, false},      // a joiner needs the context rules
		{"\u05d0\u05d1.example", HostUnknown, false},  // right-to-left needs the bidi rule
		{"\U0001d41a.example", HostUnknown, false},    // mathematical bold a maps to a
		{"\uff01.example", HostUnknown, false},        // full-width ! maps to !, not a host character
		{"ab--cd.example", HostUnknown, false},        // hyphens in the third and fourth place
		{"192.0.2.1", "192.0.2.1", true},
		{"2001:DB8::1", "[2001:db8::1]", true},
		{"[2001:db8::1]", "[2001:db8::1]", true},
		{"localhost", "localhost", true},
		{"", HostUnknown, false},
		{"$HOST", HostUnknown, false},
		{"a_b.example.com", HostUnknown, false},
		{"-", HostUnknown, false},
		{"a..example.com", HostUnknown, false},
		{"-a.example.com", HostUnknown, false},
		{"user@example.com", HostUnknown, false},
		{"example.com/path", HostUnknown, false},
	} {
		got, ok := NormaliseHost(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("NormaliseHost(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

// networkProblem says what is wrong with ms, the result of NetworkCommand:
// a class that is none, a network segment without a host, or a host that is
// neither a bare HostUnknown nor in its normal form with a possible port.
func networkProblem(ms []NetMatch) error {
	for _, m := range ms {
		if rank(m.Class) < 0 || slices.Contains(m.Tags, TagNetwork) && len(m.Hosts) == 0 {
			return fmt.Errorf("class %q, tags %q, hosts %+v", m.Class, m.Tags, m.Hosts)
		}
		for _, h := range m.Hosts {
			if h == (HostRef{Host: HostUnknown}) {
				continue
			}
			if again, ok := NormaliseHost(h.Host); !ok || again != h.Host || h.Port < 0 || h.Port > 65535 || h.Source == "" {
				return fmt.Errorf("host %+v is not normalised", h)
			}
		}
	}
	return nil
}

// TestNetworkProblem is the negative control of the fuzz targets that use
// networkProblem: each broken result is a problem.
func TestNetworkProblem(t *testing.T) {
	t.Parallel()
	match := func(class Class, hosts ...HostRef) []NetMatch {
		return []NetMatch{{EntryMatch: EntryMatch{Class: class, Tags: []string{TagNetwork}}, Hosts: hosts}}
	}
	good := HostRef{"example.com", "", 443, SourceArgument}
	if err := networkProblem(match(ClassRead, good, HostRef{Host: HostUnknown})); err != nil {
		t.Fatalf("a valid result is a problem: %v", err)
	}
	for name, ms := range map[string][]NetMatch{
		"no class":          match("", good),
		"no host":           match(ClassRead),
		"not normal":        match(ClassRead, HostRef{"Example.com", "", 443, SourceArgument}),
		"port":              match(ClassRead, HostRef{"example.com", "", 65536, SourceArgument}),
		"no source":         match(ClassRead, HostRef{Host: "example.com"}),
		"unknown with port": match(ClassRead, HostRef{HostUnknown, "", 22, SourceArgument}),
	} {
		if networkProblem(ms) == nil {
			t.Errorf("%s: no problem found", name)
		}
	}
}

// FuzzNormaliseHost: a host is unknown, or ASCII and its own normal form.
// The input is also read as a git config, for the hosts of git push and git
// fetch: the reader ends, and a config that git refuses gives no value.
func FuzzNormaliseHost(f *testing.F) {
	for _, s := range []string{
		"bücher.example", "ｓlack.com", "例え。テスト", "[2001:db8::1]", "xn--a.example",
		"[remote \"origin\"]\n\turl = git@a.example.com:x.git\n\tpushurl = \"https://b.example.com:8443/x\" ; c\n",
		"[url \"ssh://b.example.com/\"] insteadOf = a: \n[remote.origin]\nurl = a:\\\nx", "[remote \"origin\"]\nurl = \"x",
	} {
		f.Add(s)
	}
	tab, err := Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if c, ok := readGitConfig(s); !ok && len(c.values)+len(c.insteadOf)+len(c.pushInsteadOf) > 0 {
			t.Fatalf("readGitConfig(%q) refuses the config but gives %+v", s, c)
		}
		for _, cmd := range []string{"git push", "git fetch origin"} {
			ms, err := tab.NetworkCommand(cmd, GitInfo{Config: s, Branch: "main"})
			if err == nil {
				err = networkProblem(ms)
			}
			if err != nil {
				t.Fatalf("%s with the config %q: %v", cmd, s, err)
			}
		}
		h, ok := NormaliseHost(s)
		if !ok {
			if h != HostUnknown {
				t.Fatalf("NormaliseHost(%q) = %q, false", s, h)
			}
			return
		}
		if again, ok2 := NormaliseHost(h); !ok2 || again != h || strings.ContainsFunc(h, func(r rune) bool { return r >= 0x80 }) {
			t.Fatalf("NormaliseHost(%q) = %q, then %q, %v", s, h, again, ok2)
		}
	})
}

// TestHostExtraction covers every extraction rule of §7.2, the ports of
// §7.1 and <unknown> for a network segment without a host (PR-21).
func TestHostExtraction(t *testing.T) {
	t.Parallel()
	unknownHost := []HostRef{{Host: HostUnknown}}
	for _, tt := range []struct {
		name, cmd, branch string
		noGit             bool
		want              []HostRef
	}{
		// url_args, schemes and ports
		{name: "url_args", cmd: "curl https://Example.com./a http://example.org:8080/b", want: []HostRef{
			{"example.com", "https", 443, SourceURL}, {"example.org", "http", 8080, SourceURL},
		}},
		{name: "url default port http", cmd: "wget http://example.com/x", want: []HostRef{{"example.com", "http", 80, SourceURL}}},
		{name: "url git scheme", cmd: "git clone git://git.example.com/x.git", want: []HostRef{{"git.example.com", "git", 9418, SourceURL}}},
		{name: "url ssh scheme", cmd: "git clone ssh://git@git.example.com/x.git", want: []HostRef{{"git.example.com", "ssh", 22, SourceURL}}},
		{name: "url ftp has no default port", cmd: "curl ftp://files.example.com/x", want: []HostRef{{"files.example.com", "ftp", 0, SourceURL}}},
		{name: "url s3 bucket", cmd: "aria2c s3://bucket/key", want: []HostRef{{"s3.amazonaws.com", "s3", 0, SourceURL}}},
		{name: "url ipv6", cmd: "curl https://[2001:DB8::1]:8443/x", want: []HostRef{{"[2001:db8::1]", "https", 8443, SourceURL}}},
		{name: "url userinfo dropped", cmd: "curl https://user@example.com/x", want: []HostRef{{"example.com", "https", 443, SourceURL}}},
		{name: "url repeated host once", cmd: "curl https://example.com/a https://example.com/b", want: []HostRef{{"example.com", "https", 443, SourceURL}}},
		{name: "url variable", cmd: `curl "$URL"`, want: unknownHost},
		{name: "url variable host", cmd: `curl "https://$H/x"`, want: unknownHost},
		{name: "url u-label host", cmd: "curl https://b\u00fccher.example/x", want: []HostRef{{"xn--bcher-kva.example", "https", 443, SourceURL}}},
		{name: "url full-width host", cmd: "curl https://\uff53lack.com/x", want: []HostRef{{"slack.com", "https", 443, SourceURL}}},
		{name: "url as an option value", cmd: "curl --url=https://example.com/x", want: []HostRef{{"example.com", "https", 443, SourceURL}}},
		{name: "url bad port", cmd: "curl https://example.com:99999/x", want: unknownHost},
		{name: "url without scheme", cmd: "curl example.com/x", want: unknownHost},
		{name: "url unknown scheme is no url", cmd: "curl gopher://example.com/x", want: unknownHost},

		// git_remote
		{name: "git push upstream of the branch", cmd: "git push", branch: "main", want: []HostRef{{"git.example.com", "ssh", 22, SourceGitRemote}}},
		{name: "git push detached uses origin", cmd: "git push", want: []HostRef{{"git.example.com", "ssh", 22, SourceGitRemote}}},
		{name: "git push pushurl of the upstream", cmd: "git push", branch: "feature", want: []HostRef{{"push.example.org", "ssh", 2222, SourceGitRemote}}},
		{name: "git fetch url of the upstream", cmd: "git fetch", branch: "feature", want: []HostRef{{"mirror.example.org", "https", 8443, SourceGitRemote}}},
		{name: "git push named remote", cmd: "git push mirror main", branch: "main", want: []HostRef{{"push.example.org", "ssh", 2222, SourceGitRemote}}},
		{name: "git pull named remote", cmd: "git pull origin", branch: "feature", want: []HostRef{{"git.example.com", "ssh", 22, SourceGitRemote}}},
		{name: "git fetch insteadOf", cmd: "git fetch short", want: []HostRef{{"rewritten.example.net", "ssh", 22, SourceGitRemote}}},
		{name: "git ls-remote url", cmd: "git ls-remote https://example.net/x.git", want: []HostRef{{"example.net", "https", 443, SourceGitRemote}}},
		{name: "git push scp form", cmd: "git push git@example.net:acme/x.git main", want: []HostRef{{"example.net", "ssh", 22, SourceGitRemote}}},
		{name: "git push unknown remote", cmd: "git push nosuch main", want: unknownHost},
		{name: "git push local path", cmd: "git push ../bare.git", want: unknownHost},
		{name: "git push without config", cmd: "git push origin", noGit: true, want: unknownHost},
		{name: "git push in another directory", cmd: "git -C /elsewhere push origin", want: unknownHost},
		{name: "git fetch every remote", cmd: "git fetch --all", branch: "main", want: unknownHost},
		{name: "git push all branches", cmd: "git push --all", branch: "main", want: []HostRef{{"git.example.com", "ssh", 22, SourceGitRemote}}},
		{name: "git submodule update", cmd: "git submodule update --init", want: unknownHost},
		{name: "git submodule add url", cmd: "git submodule add https://example.net/lib.git libs/lib", want: []HostRef{{"example.net", "https", 443, SourceGitRemote}}},
		{name: "git lfs push", cmd: "git lfs push mirror main", want: []HostRef{{"push.example.org", "ssh", 2222, SourceGitRemote}}},
		{name: "git push other scheme", cmd: "git push file:///srv/bare.git", want: unknownHost},

		// ssh_target
		{name: "ssh target", cmd: "ssh deploy@Host.Example.com uptime", want: []HostRef{{"host.example.com", "ssh", 22, SourceSSHTarget}}},
		{name: "ssh port option", cmd: "ssh -p 2222 -i key host.example.com", want: []HostRef{{"host.example.com", "ssh", 2222, SourceSSHTarget}}},
		{name: "ssh variable", cmd: `ssh "$H"`, want: unknownHost},
		{name: "ssh no target", cmd: "ssh -V", want: unknownHost},
		{name: "sftp target with path", cmd: "sftp user@files.example.com:/pub", want: []HostRef{{"files.example.com", "ssh", 22, SourceSSHTarget}}},
		{name: "ssh ipv6", cmd: "ssh 2001:db8::1", want: []HostRef{{"[2001:db8::1]", "ssh", 22, SourceSSHTarget}}},
		{name: "sftp url of another scheme", cmd: "sftp gopher://user@files.example.com/pub", want: unknownHost},

		// scp_targets
		{name: "scp targets", cmd: "scp a.txt user@a.example.com:/tmp/ b.example.com:x", want: []HostRef{
			{"a.example.com", "ssh", 22, SourceSSHTarget}, {"b.example.com", "ssh", 22, SourceSSHTarget},
		}},
		{name: "scp ipv6", cmd: "scp a.txt [2001:db8::1]:/tmp/", want: []HostRef{{"[2001:db8::1]", "ssh", 22, SourceSSHTarget}}},
		{name: "rsync remote", cmd: "rsync -a ./x backup@b.example.com:/srv", want: []HostRef{{"b.example.com", "ssh", 22, SourceSSHTarget}}},
		{name: "scp variable", cmd: `scp a.txt "$H:/tmp"`, want: unknownHost},
		{name: "scp local only", cmd: "scp a.txt b.txt", want: unknownHost},

		// first_host_arg
		{name: "dig", cmd: "dig example.com", want: []HostRef{{"example.com", "", 0, SourceArgument}}},
		{name: "ping", cmd: "ping Example.com.", want: []HostRef{{"example.com", "", 0, SourceArgument}}},
		{name: "nc host and port", cmd: "nc example.com 443", want: []HostRef{{"example.com", "", 443, SourceArgument}}},
		{name: "nc listen", cmd: "nc -l 4444", want: unknownHost},
		{name: "nc nothing", cmd: "nc", want: unknownHost},
		{name: "ping count", cmd: "ping -c 1 example.com", want: []HostRef{{"example.com", "", 0, SourceArgument}}},
		{name: "ping attached and clustered options", cmd: "ping -nqc3 -W2 example.com", want: []HostRef{{"example.com", "", 0, SourceArgument}}},
		{name: "ping options last", cmd: "ping example.com -c 1", want: []HostRef{{"example.com", "", 0, SourceArgument}}},
		{name: "ping option that differs between systems", cmd: "ping -b en0 example.com", want: unknownHost},
		{name: "ping long option", cmd: "ping --count 1 example.com", want: unknownHost},
		{name: "ping hops", cmd: "ping -c 1 a.example.com b.example.com", want: unknownHost},
		{name: "ping variable", cmd: `ping -c 1 "$H"`, want: unknownHost},
		{name: "ping without a host", cmd: "ping -c 1", want: unknownHost},
		{name: "dig server", cmd: "dig @192.0.2.53 example.com", want: []HostRef{
			{"192.0.2.53", "", 0, SourceArgument}, {"example.com", "", 0, SourceArgument},
		}},
		{name: "dig server last", cmd: "dig example.com TXT @ns.example.net", want: []HostRef{
			{"ns.example.net", "", 0, SourceArgument}, {"example.com", "", 0, SourceArgument},
		}},
		{name: "dig server only", cmd: "dig @ns.example.net", want: []HostRef{{"ns.example.net", "", 0, SourceArgument}}},
		{name: "dig server and option", cmd: "dig @ns.example.net -t TXT example.com", want: []HostRef{
			{"ns.example.net", "", 0, SourceArgument}, {Host: HostUnknown},
		}},
		{name: "dig server variable", cmd: `dig "@$NS" example.com`, want: []HostRef{
			{Host: HostUnknown}, {"example.com", "", 0, SourceArgument},
		}},
		{name: "socat connect", cmd: "socat - TCP:example.com:443", want: []HostRef{{"example.com", "", 443, SourceArgument}}},
		{name: "socat options", cmd: "socat -d -T 10 STDIO openssl-connect:example.com:443,verify=0", want: []HostRef{{"example.com", "", 443, SourceArgument}}},
		{name: "socat ipv6", cmd: "socat - 'UDP6-SENDTO:[2001:db8::1]:53'", want: []HostRef{{"[2001:db8::1]", "", 53, SourceArgument}}},
		{name: "socat forwarder", cmd: "socat TCP-LISTEN:4444,fork TCP4:example.com:80", want: []HostRef{
			{Host: HostUnknown}, {"example.com", "", 80, SourceArgument},
		}},
		{name: "socat program", cmd: "socat EXEC:/bin/sh TCP:example.com:80", want: []HostRef{
			{Host: HostUnknown}, {"example.com", "", 80, SourceArgument},
		}},
		{name: "socat dual address", cmd: "socat - 'TCP:example.com:80!!TCP:b.example.com:80'", want: unknownHost},
		{name: "socat proxy", cmd: "socat - PROXY:proxy.example.com:example.com:443", want: unknownHost},
		{name: "socat variable", cmd: `socat - "TCP:$H:443"`, want: unknownHost},
		{name: "socat nothing", cmd: "socat", want: unknownHost},

		// image_registry
		{name: "image registry", cmd: "docker push ghcr.io/acme/app:1", want: []HostRef{{"ghcr.io", "", 0, SourceArgument}}},
		{name: "image registry port", cmd: "docker push localhost:5000/app", want: []HostRef{{"localhost", "", 5000, SourceArgument}}},
		{name: "image default registry", cmd: "docker pull alpine", want: []HostRef{{"registry-1.docker.io", "", 0, SourceRegistryDefault}}},
		{name: "image default registry with owner", cmd: "docker pull acme/app:2", want: []HostRef{{"registry-1.docker.io", "", 0, SourceRegistryDefault}}},
		{name: "image variable", cmd: `docker push "$IMAGE"`, want: unknownHost},
		{name: "image missing", cmd: "docker push", want: unknownHost},

		// service, service_from_word
		{name: "service gh", cmd: "gh pr view 1", want: []HostRef{{"github.com", "", 0, SourceTool}}},
		{name: "service gh api", cmd: "gh api user", want: []HostRef{{"api.github.com", "", 0, SourceTool}}},
		{name: "service gh other host", cmd: "gh api --hostname ghe.example.com user", want: []HostRef{{"ghe.example.com", "", 0, SourceArgument}}},
		{name: "service az", cmd: "az group list", want: []HostRef{{"management.azure.com", "", 0, SourceTool}}},
		{name: "service gcloud", cmd: "gcloud projects list", want: []HostRef{{"googleapis.com", "", 0, SourceTool}}},
		{name: "service from word", cmd: "aws ec2 describe-instances", want: []HostRef{{"ec2.amazonaws.com", "", 0, SourceTool}}},
		{name: "service from word other endpoint", cmd: "aws ec2 describe-instances --endpoint-url http://localhost:4566", want: []HostRef{{"localhost", "http", 4566, SourceArgument}}},

		// registry
		{name: "registry default npm", cmd: "npm install left-pad", want: []HostRef{{"registry.npmjs.org", "", 0, SourceRegistryDefault}}},
		{name: "registry option npm", cmd: "npm install --registry https://npm.example.com/ left-pad", want: []HostRef{{"npm.example.com", "https", 443, SourceArgument}}},
		{name: "registry option before the sub-command", cmd: "npm --registry=https://npm.example.com/ publish", want: []HostRef{{"npm.example.com", "https", 443, SourceArgument}}},
		{name: "registry default pip", cmd: "pip install requests", want: []HostRef{{"pypi.org", "", 0, SourceRegistryDefault}}},
		{name: "registry -i", cmd: "pip install -i https://pypi.example.com/simple requests", want: []HostRef{{"pypi.example.com", "https", 443, SourceArgument}}},
		{name: "registry --index-url", cmd: "pip install --index-url=https://pypi.example.com/simple requests", want: []HostRef{{"pypi.example.com", "https", 443, SourceArgument}}},
		{name: "registry option variable", cmd: `pip install -i "$INDEX" requests`, want: unknownHost},
		{name: "registry every index", cmd: "pip install -i https://a.example.com/simple --extra-index-url https://b.example.com/simple requests", want: []HostRef{
			{"a.example.com", "https", 443, SourceArgument}, {"b.example.com", "https", 443, SourceArgument},
		}},
		{name: "registry cargo", cmd: "cargo publish", want: []HostRef{{"crates.io", "", 0, SourceRegistryDefault}}},

		// option:<name>
		{name: "option host and port", cmd: "openssl s_client -connect example.com:8443", want: []HostRef{{"example.com", "", 8443, SourceArgument}}},
		{name: "option ipv6", cmd: "openssl s_client -connect [2001:db8::1]:443", want: []HostRef{{"[2001:db8::1]", "", 443, SourceArgument}}},
		{name: "option absent", cmd: "openssl s_client", want: unknownHost},

		// a network entry without a hosts rule; a segment that is not network
		{name: "network without rule", cmd: "psql -h db.example.com", want: unknownHost},
		{name: "mail", cmd: "mail -s subject dev@example.com", want: unknownHost},
		{name: "no network", cmd: "ls -la", want: nil},
		{name: "url in a program without hosts rule", cmd: "grep https://example.com notes.txt", want: nil},

		// inline code with a network call (§6.5)
		{name: "inline url", cmd: `node -e 'fetch("https://a.example.com/p")'`, want: []HostRef{{"a.example.com", "", 0, SourceURL}}},
		{name: "inline url that is no host", cmd: `node -e 'fetch("https://a.example.com/p"); fetch("https://-x.example.com/")'`, want: []HostRef{
			{Host: HostUnknown}, {"a.example.com", "", 0, SourceURL},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			git := gitFixture(t, tt.branch)
			if tt.noGit {
				git = GitInfo{}
			}
			if got := network(t, tt.cmd, git)[0].Hosts; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%s\n got  %+v\n want %+v", tt.cmd, got, tt.want)
			}
		})
	}
}

// TestGitPushTakesTheHostOfOrigin: the host comes
// from the fixture .git/config and the segment carries the tag network.
func TestGitPushTakesTheHostOfOrigin(t *testing.T) {
	t.Parallel()
	m := network(t, "git push origin main", gitFixture(t, "main"))[0]
	want := []HostRef{{Host: "git.example.com", Scheme: "ssh", Port: 22, Source: SourceGitRemote}}
	if !reflect.DeepEqual(m.Hosts, want) || !slices.Contains(m.Tags, TagNetwork) || m.Class != ClassPublish {
		t.Errorf("git push origin main: class %q tags %q hosts %+v", m.Class, m.Tags, m.Hosts)
	}
}

// TestCurlVariableIsUnknownHost: a URL in a variable is an unknown host, with tag network.
func TestCurlVariableIsUnknownHost(t *testing.T) {
	t.Parallel()
	m := network(t, `curl "$URL"`, GitInfo{})[0]
	if !reflect.DeepEqual(m.Hosts, []HostRef{{Host: HostUnknown}}) || !slices.Contains(m.Tags, TagNetwork) {
		t.Errorf(`curl "$URL": tags %q hosts %+v`, m.Tags, m.Hosts)
	}
}

// TestGitConfigLimit: a config above the cap of §5 is not read in part.
func TestGitConfigLimit(t *testing.T) {
	t.Parallel()
	git := gitFixture(t, "main")
	git.Config += "\n#" + string(make([]byte, 256<<10))
	if got := network(t, "git push origin", git)[0].Hosts; !reflect.DeepEqual(got, []HostRef{{Host: HostUnknown}}) {
		t.Errorf("config above the cap: hosts %+v", got)
	}
}

// TestNetworkCommandIsNotAssessedOnError: a command that does not parse has
// no verdict, never an empty one.
func TestNetworkCommandIsNotAssessedOnError(t *testing.T) {
	t.Parallel()
	ms, err := builtinTable(t).NetworkCommand("curl 'https://example.com", GitInfo{})
	if err == nil || ms != nil {
		t.Errorf("unterminated quote: %d segments, error %v", len(ms), err)
	}
}

// TestGitConfigValues: a key that git reads once takes its last value, a
// push goes to every pushurl (or every url), a fetch to the first url, and a
// config that includes another file names no remote this package can see.
func TestGitConfigValues(t *testing.T) {
	t.Parallel()
	ref := func(host string) HostRef {
		return HostRef{Host: host, Scheme: "ssh", Port: 22, Source: SourceGitRemote}
	}
	const twoURLs = "[remote \"origin\"]\n\turl = git@a.example.com:x.git\n\turl = git@b.example.com:x.git\n"
	for _, tt := range []struct {
		name, config, cmd string
		want              []HostRef
	}{
		{
			"last value of a single-valued key", "[branch \"main\"]\n\tremote = origin\n\tremote = other\n" +
				"[remote \"origin\"]\n\turl = git@a.example.com:x.git\n[remote \"other\"]\n\turl = git@b.example.com:x.git\n",
			"git push",
			[]HostRef{ref("b.example.com")},
		},
		{
			"push to every pushurl", twoURLs + "\tpushurl = git@c.example.com:x.git\n\tpushurl = git@d.example.com:x.git\n",
			"git push origin",
			[]HostRef{ref("c.example.com"), ref("d.example.com")},
		},
		{"push to every url", twoURLs, "git push origin", []HostRef{ref("a.example.com"), ref("b.example.com")}},
		{"fetch from the first url", twoURLs, "git fetch origin", []HostRef{ref("a.example.com")}},
		{"include", "[include]\n\tpath = other.config\n" + twoURLs, "git fetch origin", []HostRef{{Host: HostUnknown}}},
		{"includeIf", twoURLs + "[includeIf \"gitdir:~/w/\"]\n\tpath = w.config\n", "git push origin", []HostRef{{Host: HostUnknown}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := network(t, tt.cmd, GitInfo{Config: tt.config, Branch: "main"})[0].Hosts; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%s\n got  %+v\n want %+v", tt.cmd, got, tt.want)
			}
		})
	}
}

// TestGitConfigSyntax: the config is read as git reads it, so that no
// spelling of a section, a value or a rewrite gives a host git does not use.
// A config that git refuses, or that another file completes, names no remote.
func TestGitConfigSyntax(t *testing.T) {
	t.Parallel()
	ref := func(host string) HostRef {
		return HostRef{Host: host, Scheme: "https", Port: 443, Source: SourceGitRemote}
	}
	a, b := []HostRef{ref("a.example.com")}, []HostRef{ref("b.example.com")}
	unknown := []HostRef{{Host: HostUnknown}}
	const origin = "[remote \"origin\"]\n\turl = https://a.example.com/x\n"
	const toB = "[url \"https://b.example.com/\"]\n\t"
	for _, tt := range []struct {
		name, config, cmd string
		want              []HostRef
	}{
		{"include with its key on the line", "[include] path = other\n" + origin, "git push origin", unknown},
		{"include before a comment", "[include] # x\n\tpath = other\n" + origin, "git push origin", unknown},
		{"include in capitals", "[INCLUDE]\n\tpath = other\n" + origin, "git push origin", unknown},
		{"worktree config", "[extensions]\n\tworktreeConfig = true\n" + origin, "git push origin", unknown},
		{"worktree config without a value", "[extensions]\n\tworktreeConfig\n" + origin, "git push origin", unknown},
		{"worktree config off", "[extensions]\n\tworktreeConfig = false\n" + origin, "git push origin", a},
		{"key on the section line", origin + "[remote \"origin\"] pushurl = https://b.example.com/x\n", "git push origin", b},
		{"section before a comment", origin + "[remote \"other\"] ; c\n\turl = https://b.example.com/x\n", "git push origin", a},
		{"section inside a continued value", "[core]\n\tx = a \\\n[remote \"origin\"]\n\turl = https://b.example.com/x\n" + origin, "git fetch origin", a},
		{"continued url", "[remote \"origin\"]\n\turl = https://a.exam\\\nple.com/x\n", "git push origin", a},
		{"quoted part of a value", "[remote \"origin\"]\n\turl = https://a.\"example\".com/x\n", "git push origin", a},
		{"comment after a value", "[remote \"origin\"]\n\turl = https://a.example.com # .test/x\n", "git push origin", a},
		{"escaped subsection", "[remote \"ori\\gin\"]\n\turl = https://a.example.com/x\n", "git push origin", a},
		{"dotted section", origin + "[branch.main]\n\tremote = other\n[remote.other]\n\turl = https://b.example.com/x\n", "git push", b},
		{"line ends of Windows", strings.ReplaceAll(origin, "\n", "\r\n"), "git push origin", a},
		{"unclosed quote", origin + "[core]\n\tx = \"a\n", "git push origin", unknown},
		{"unclosed section", origin + "[remote \"other\"\n", "git push origin", unknown},
		{"unknown escape", origin + "[core]\n\tx = \\q\n", "git push origin", unknown},
		{"key before a section", "url = x\n" + origin, "git push origin", unknown},
		{"line that is no key", origin + "\t= x\n", "git push origin", unknown},

		{"pushInsteadOf of a push", origin + toB + "pushInsteadOf = https://a.example.com/\n", "git push origin", b},
		{"pushInsteadOf of a fetch", origin + toB + "pushInsteadOf = https://a.example.com/\n", "git fetch origin", a},
		{
			"pushInsteadOf does not rewrite a pushurl", origin + "\tpushurl = https://a.example.com/y\n" + toB + "pushInsteadOf = https://a.example.com/\n",
			"git push origin", a,
		},
		{"insteadOf of a pushurl", origin + "\tpushurl = https://a.example.com/y\n" + toB + "insteadOf = https://a.example.com/\n", "git push origin", b},
		{"insteadOf of a url word", toB + "insteadOf = https://a.example.com/\n", "git push https://a.example.com/x main", b},
		{"pushInsteadOf of a url word", toB + "pushInsteadOf = https://a.example.com/\n", "git push https://a.example.com/x main", b},
		{"insteadOf in a dotted section", "[url.b.example.com]\n\tinsteadOf = https://a.example.com\n", "git push https://a.example.com:x main", []HostRef{{"b.example.com", "ssh", 22, SourceGitRemote}}},
		{"url word next to an include", "[include]\n\tpath = other\n", "git push https://a.example.com/x main", unknown},
		{"url word without a config", "", "git push https://a.example.com/x main", a},
		{"url word in another directory", toB + "insteadOf = https://a.example.com/\n", "git -C /elsewhere push https://a.example.com/x", a},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := network(t, tt.cmd, GitInfo{Config: tt.config, Branch: "main"})[0].Hosts; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%s\n got  %+v\n want %+v", tt.cmd, got, tt.want)
			}
		})
	}
}

// TestReadGitConfigCutShort: the reader ends on every prefix of a config and
// gives no value for one it refuses.
func TestReadGitConfigCutShort(t *testing.T) {
	t.Parallel()
	const config = "\ufeff[a \"b\\\"c\"] d = \"e\\n\" f\\\n g ; h\r\n[i.j]\n\tk\n[url \"l\"]\n\tinsteadOf = m\n\tpushInsteadOf = n\n"
	refused := 0
	for n := range len(config) + 1 {
		c, ok := readGitConfig(config[:n])
		if ok {
			continue
		}
		if refused++; len(c.values)+len(c.insteadOf)+len(c.pushInsteadOf) > 0 || c.includes {
			t.Errorf("readGitConfig(%q) refuses the config but gives %+v", config[:n], c)
		}
	}
	if _, ok := readGitConfig(config); !ok || refused == 0 {
		t.Errorf("whole config read: %v; prefixes refused: %d; want true and some", ok, refused)
	}
}

func TestMalformedHostsStayUnknown(t *testing.T) {
	t.Parallel()
	for _, host := range []string{
		"[example.com]", "[192.0.2.1]",
		strings.Repeat("a", 64) + ".example",
		strings.Repeat("ü", 60) + ".example",
	} {
		if got, ok := NormaliseHost(host); ok || got != HostUnknown {
			t.Errorf("NormaliseHost(%q) = %q, %v; want unknown, false", host, got, ok)
		}
	}
}

func TestMissingDestinationValuesStayUnknown(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		"npm install --registry",
		"npm install --registry https://npm.example.com --registry",
		"pip install -i",
		"gh api user --hostname",
		"aws ec2 describe-instances --endpoint-url",
		"ssh -p 65536 host.example.com",
		"ssh -p host.example.com",
		"curl https://example.com:/x",
		"curl https://example.com:0/x",
	} {
		t.Run(cmd, func(t *testing.T) {
			got := network(t, cmd, GitInfo{})[0].Hosts
			if !slices.Contains(got, HostRef{Host: HostUnknown}) {
				t.Errorf("hosts = %+v; want an unknown destination", got)
			}
		})
	}
}

func TestHostLengthBoundary(t *testing.T) {
	t.Parallel()
	host := strings.Repeat("a", 63) + ".example"
	if got, ok := NormaliseHost(host); !ok || got != host {
		t.Errorf("63-byte label = %q, %v; want unchanged, true", got, ok)
	}
}

// TestDestinationOptionDebt covers attached values and options that do not
// identify a service destination (guard-classification.md §7.2).
func TestDestinationOptionDebt(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		cmd  string
		want HostRef
	}{
		{"ssh -p2222 host.example.com", HostRef{"host.example.com", "ssh", 2222, SourceSSHTarget}},
		{"ssh -p65536 host.example.com", HostRef{Host: HostUnknown}},
		{`ssh -p"$PORT" host.example.com`, HostRef{Host: HostUnknown}},
		{"pip install -ihttps://pypi.example.com/simple requests", HostRef{"pypi.example.com", "https", 443, SourceArgument}},
		{`pip install -i"$INDEX" requests`, HostRef{Host: HostUnknown}},
		{"az vm create --hostname vm.example.com", HostRef{"management.azure.com", "", 0, SourceTool}},
		{"az group list --endpoint-url https://other.example.com", HostRef{"management.azure.com", "", 0, SourceTool}},
		{"aws ec2 describe-instances --hostname vm.example.com", HostRef{"ec2.amazonaws.com", "", 0, SourceTool}},
		{"gh api user --endpoint-url https://other.example.com", HostRef{"api.github.com", "", 0, SourceTool}},
		{"dig -t TXT example.com", HostRef{Host: HostUnknown}},
		{"host -t MX example.com", HostRef{Host: HostUnknown}},
		{"dig example.com", HostRef{"example.com", "", 0, SourceArgument}},
	} {
		t.Run(tt.cmd, func(t *testing.T) {
			if got := network(t, tt.cmd, GitInfo{})[0].Hosts; !reflect.DeepEqual(got, []HostRef{tt.want}) {
				t.Errorf("hosts = %+v; want %+v", got, tt.want)
			}
		})
	}
}

// TestVisibleDestinationDebt: an unreadable destination word next to a
// readable one is <unknown>, and an environment prefix that points a CLI at
// another registry or host replaces the default (guard-classification.md §7.2).
func TestVisibleDestinationDebt(t *testing.T) {
	t.Parallel()
	a := HostRef{"a.example.com", "https", 443, SourceURL}
	unknown := HostRef{Host: HostUnknown}
	for _, tt := range []struct {
		cmd  string
		want []HostRef
	}{
		{"curl --url=https://a.example.com/x", []HostRef{a}},
		{`curl https://a.example.com "$URL"`, []HostRef{a, unknown}},
		{"curl https://a.example.com `cat url`", []HostRef{a, unknown}},
		{`curl --url="$URL" https://a.example.com`, []HostRef{a, unknown}},
		{"curl https://a.example.com --url b.example.com", []HostRef{a, unknown}},
		{"curl https://a.example.com --url", []HostRef{a, unknown}},
		{`curl -o "$OUT" https://a.example.com`, []HostRef{a}},
		{"NPM_CONFIG_REGISTRY=https://r.example.com npm install x", []HostRef{{"r.example.com", "https", 443, SourceArgument}}},
		{"npm_config_registry=https://r.example.com npm install x", []HostRef{{"r.example.com", "https", 443, SourceArgument}}},
		{"NPM_CONFIG_REGISTRY=https://r.example.com npm install --registry https://o.example.com x", []HostRef{{"o.example.com", "https", 443, SourceArgument}}},
		{"env PIP_INDEX_URL=https://p.example.com/simple pip install x", []HostRef{{"p.example.com", "https", 443, SourceArgument}}},
		{"GH_HOST=ghe.example.com gh pr view 1", []HostRef{{"ghe.example.com", "", 0, SourceArgument}}},
		{`GH_HOST="$H" gh api user`, []HostRef{unknown}},
		{"AWS_ENDPOINT_URL=http://localhost:4566 aws ec2 describe-instances", []HostRef{{"localhost", "http", 4566, SourceArgument}}},
		{"FOO=https://r.example.com npm install x", []HostRef{{"registry.npmjs.org", "", 0, SourceRegistryDefault}}},
	} {
		t.Run(tt.cmd, func(t *testing.T) {
			if got := network(t, tt.cmd, GitInfo{})[0].Hosts; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("hosts = %+v; want %+v", got, tt.want)
			}
		})
	}
}

// TestRemoteOperands: the operand that names the destination is found behind
// options that take a value, and the ports and schemes of scp, sftp and rsync
// are those of the program (guard-classification.md §7.1, §7.2).
func TestRemoteOperands(t *testing.T) {
	t.Parallel()
	const config = "[remote \"origin\"]\n\turl = git@git.example.com:x.git\n" +
		"[remote \"team/fork.v2\"]\n\turl = git@fork.example.com:x.git\n"
	unknown := HostRef{Host: HostUnknown}
	origin := HostRef{"git.example.com", "ssh", 22, SourceGitRemote}
	fork := HostRef{"fork.example.com", "ssh", 22, SourceGitRemote}
	ssh := func(host string, port int) HostRef { return HostRef{host, "ssh", port, SourceSSHTarget} }
	rsync := func(host string, port int) HostRef { return HostRef{host, "rsync", port, SourceSSHTarget} }
	hub := HostRef{"registry-1.docker.io", "", 0, SourceRegistryDefault}
	ghcr := HostRef{"ghcr.io", "", 0, SourceArgument}
	for _, tt := range []struct {
		cmd  string
		want []HostRef
	}{
		// git clone: the scp form, as git push reads it
		{"git clone git@git.example.com:acme/x.git", []HostRef{origin}},
		{"git clone -b main git.example.com:acme/x.git dir", []HostRef{origin}},
		{`git clone "git@git.example.com:acme/$REPO"`, []HostRef{origin}},
		{`git clone "git@$H:acme/x.git"`, []HostRef{unknown}},
		{"git clone ./a:b dir", []HostRef{unknown}},
		{"git clone file:///srv/x.git", []HostRef{unknown}},

		// git_remote: remote names with "." or "/", options with a value
		{"git push team/fork.v2 main", []HostRef{fork}},
		{"git push team/other main", []HostRef{unknown}},
		{"git push ../fork.v2 main", []HostRef{unknown}},
		{`git push "team/$R"`, []HostRef{unknown}},
		{"git push -o ci.skip origin main", []HostRef{origin}},
		{"git push -uo ci.skip team/fork.v2", []HostRef{fork}},
		{"git push --push-option ci.skip origin", []HostRef{origin}},
		{"git push --repo team/fork.v2", []HostRef{fork}},
		{"git push --repo=team/fork.v2 origin", []HostRef{origin}},
		{"git fetch --depth 1 team/fork.v2 main", []HostRef{fork}},
		{"git pull -s recursive -X ours team/fork.v2 main", []HostRef{fork}},
		{"git remote update", []HostRef{unknown}},

		// scp and sftp: -P is the port, -p is not; URL forms
		{"scp -P 2222 a.txt host.example.com:/tmp", []HostRef{ssh("host.example.com", 2222)}},
		{"scp -rP2222 a host.example.com:/tmp", []HostRef{ssh("host.example.com", 2222)}},
		{`scp -P "$PORT" a.txt host.example.com:/tmp`, []HostRef{unknown}},
		{"scp -P 65536 a.txt host.example.com:/tmp", []HostRef{unknown}},
		{"scp -P", []HostRef{unknown}},
		{"scp a.txt scp://user@host.example.com:2022//tmp/a", []HostRef{ssh("host.example.com", 2022)}},
		{"scp -P 2222 a.txt scp://host.example.com/a", []HostRef{ssh("host.example.com", 2222)}},
		{"sftp -P 2222 host.example.com", []HostRef{ssh("host.example.com", 2222)}},
		{"sftp -p -i key host.example.com", []HostRef{ssh("host.example.com", 22)}},
		{"sftp sftp://user@host.example.com/pub", []HostRef{ssh("host.example.com", 22)}},
		{`sftp "sftp://$H/pub"`, []HostRef{unknown}},
		{"git push sftp://host.example.com/x.git", []HostRef{unknown}}, // not a git transport

		// rsync: a daemon target is not ssh; -e may change the ssh port
		{"rsync -a . host.example.com::module/x", []HostRef{rsync("host.example.com", 873)}},
		{"rsync -a . user@[2001:db8::1]::module", []HostRef{rsync("[2001:db8::1]", 873)}},
		{"rsync -a . ab::cd", []HostRef{rsync("ab", 873)}},
		{"rsync -a --port 8730 . host.example.com::module", []HostRef{rsync("host.example.com", 8730)}},
		{"rsync -a rsync://host.example.com/module .", []HostRef{rsync("host.example.com", 873)}},
		{"rsync -a rsync://host.example.com:8730/module .", []HostRef{rsync("host.example.com", 8730)}},
		{"rsync -avze 'ssh -p 2222' . host.example.com:/srv", []HostRef{ssh("host.example.com", 0)}},
		{"rsync -a --rsh=ssh . host.example.com::module", []HostRef{ssh("host.example.com", 0)}},
		{"rsync -aP . host.example.com:/srv", []HostRef{ssh("host.example.com", 22)}}, // -P is not a port here

		// image_registry: the tags and sources of imagetools create, options with a value
		{"docker buildx imagetools create acme/app:1 -t ghcr.io/acme/app:1", []HostRef{ghcr, hub}},
		{"docker buildx imagetools create --tag=ghcr.io/acme/app:1 ghcr.io/acme/app:2", []HostRef{ghcr}},
		{`docker buildx imagetools create -t "$TAG" ghcr.io/acme/app:2`, []HostRef{unknown, ghcr}},
		{"docker buildx imagetools create ghcr.io/acme/app:2 -t", []HostRef{unknown, ghcr}},
		{"docker pull --platform linux/amd64 ghcr.io/acme/app:1", []HostRef{ghcr}},
	} {
		t.Run(tt.cmd, func(t *testing.T) {
			t.Parallel()
			if got := network(t, tt.cmd, GitInfo{Config: config})[0].Hosts; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("hosts = %+v; want %+v", got, tt.want)
			}
		})
	}
}
