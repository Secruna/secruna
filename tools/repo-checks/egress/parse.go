// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
)

const inputLimit = 4 << 20

// otherInvocations is the command cell of the catch-all privacy row.
const otherInvocations = "every other invocation (usage errors, hidden commands, `guard hook`)"

// enrolledOnlyControl is the hosts cell of a command that contacts Control
// only on an enrolled device.
const enrolledOnlyControl = "none on a device that is not enrolled; on an enrolled device the configured Control origin"

func parsePrivacy(doc string) (map[string][]string, error) {
	if len(doc) > inputLimit {
		return nil, fmt.Errorf("privacy limit")
	}
	rows := map[string][]string{}
	command := regexp.MustCompile("^`secruna ([a-z -]+)`$")
	host := regexp.MustCompile("^`([a-z0-9]+[a-z0-9.-]*\\.[a-z]+)`$")
	for _, line := range strings.Split(doc, "\n") {
		cols := strings.Split(line, "|")
		if len(cols) < 2 || strings.TrimSpace(cols[1]) != "`secruna`" {
			continue
		}
		if len(cols) != 7 {
			return nil, fmt.Errorf("invalid privacy row")
		}
		// The catch-all row is its own key, which help discovery never yields,
		// so it can never document a discovered command.
		c := []string{"", otherInvocations}
		if cell := strings.TrimSpace(cols[2]); cell != otherInvocations {
			c = command.FindStringSubmatch(cell)
		}
		if c == nil {
			return nil, fmt.Errorf("invalid privacy command")
		}
		if _, exists := rows[c[1]]; exists {
			return nil, fmt.Errorf("duplicate privacy command")
		}
		var hosts []string
		if strings.TrimSpace(cols[3]) == "configured Control origin" {
			if c[1] != "login" && c[1] != "logout" && c[1] != "sync" {
				return nil, fmt.Errorf("unexpected configured Control origin")
			}
			hosts = []string{"configured Control origin"}
		} else if strings.TrimSpace(cols[3]) == enrolledOnlyControl {
			// The traced run uses a device that is not enrolled, so the row
			// declares no host; its Control requests are in the Control table.
			if c[1] != "guard doctor" {
				return nil, fmt.Errorf("unexpected enrolled-only Control origin")
			}
		} else if strings.TrimSpace(cols[3]) != "none" {
			for _, h := range strings.Split(cols[3], ",") {
				m := host.FindStringSubmatch(strings.TrimSpace(h))
				if m == nil {
					return nil, fmt.Errorf("invalid privacy hosts")
				}
				hosts = append(hosts, m[1])
			}
		}
		rows[c[1]] = hosts
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no privacy commands")
	}
	return rows, nil
}

// controlHeading opens the section of PRIVACY.md that lists the Control
// requests of an enrolled device.
const controlHeading = "### Control destinations of an enrolled device"

// parseControlDestinations returns, for each command of the Control
// destinations section, the requests ("METHOD /path") it lists. Each request
// goes to the configured Control origin only: a host or URL anywhere in the
// table is refused, as are a missing or empty section and malformed rows. The
// section ends at the next heading of its own or a higher level. A host of one
// label other than localhost (a bare word) in prose is not recognised.
func parseControlDestinations(doc string) (map[string][]string, error) {
	if len(doc) > inputLimit {
		return nil, fmt.Errorf("privacy limit")
	}
	lines := strings.Split(doc, "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == controlHeading {
			if start >= 0 {
				return nil, fmt.Errorf("duplicate Control destinations section")
			}
			start = i + 1
		}
	}
	if start < 0 {
		return nil, fmt.Errorf("no Control destinations section")
	}
	command := regexp.MustCompile("^`secruna ([a-z][a-z -]*)`$")
	code := regexp.MustCompile("`([^`]*)`")
	// An origin-relative path starts with exactly one slash. A second leading
	// slash would instead supply an authority when resolved against an origin.
	request := regexp.MustCompile(`^(?:GET|POST|PUT|PATCH|DELETE) /(?:[A-Za-z0-9{}_.-][A-Za-z0-9/{}_.-]*)?$`)
	// Inspect prose too: Markdown quoting cannot decide whether a destination
	// is accepted. Dotted names of any script, URI schemes, ports and IP literals are refused.
	host := regexp.MustCompile(`(?i)[\p{L}\p{N}-]+\.[\p{L}\p{N}-]+|[a-z][a-z0-9+.-]*:[^\s]|//|:[0-9]|\[[0-9a-f:]+\]|\blocalhost\b`)
	sectionEnd := regexp.MustCompile(`^#{1,3}(?:\s|$)`)
	dests := map[string][]string{}
	for _, line := range lines[start:] {
		line = strings.TrimSpace(line)
		if sectionEnd.MatchString(line) {
			break
		}
		// Markdown also renders a row without its leading pipe.
		if !strings.HasPrefix(line, "|") && strings.Contains(line, "|") {
			return nil, fmt.Errorf("invalid Control destination row")
		}
		if !strings.HasPrefix(line, "|") || line == "| Command | When | Requests |" || strings.Trim(line, "|- ") == "" {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) != 5 {
			return nil, fmt.Errorf("invalid Control destination row")
		}
		c := command.FindStringSubmatch(strings.TrimSpace(cols[1]))
		if c == nil {
			return nil, fmt.Errorf("invalid Control destination command")
		}
		if _, exists := dests[c[1]]; exists {
			return nil, fmt.Errorf("duplicate Control destination command")
		}
		var requests []string
		cells := cols[2] + "|" + cols[3]
		for _, m := range code.FindAllStringSubmatch(cells, -1) {
			switch {
			case request.MatchString(m[1]):
				requests = append(requests, m[1])
			case m[1] == "--upload", m[1] == "secruna sync --background":
				// These are local invocation annotations, not destinations.
			default:
				return nil, fmt.Errorf("invalid Control destination code")
			}
		}
		prose := code.ReplaceAllString(cells, " ")
		if strings.Contains(prose, "`") || host.MatchString(prose) {
			return nil, fmt.Errorf("invalid Control destination prose")
		}
		if len(requests) == 0 {
			return nil, fmt.Errorf("no request in a Control destination row")
		}
		dests[c[1]] = requests
	}
	if len(dests) == 0 {
		return nil, fmt.Errorf("no Control destinations")
	}
	return dests, nil
}

// coverControl requires that the traced run covers every Control destination:
// the command's host-table row lists no host (the run uses a device that is
// not enrolled) and, except for the hook and its corpus run, a scripted case
// passes the destination's flags.
func coverControl(rows, dests map[string][]string) error {
	if len(dests) == 0 {
		return fmt.Errorf("no Control destinations")
	}
	for name := range dests {
		fields := strings.Fields(name)
		at := slices.IndexFunc(fields, func(f string) bool { return strings.HasPrefix(f, "-") })
		if at < 0 {
			at = len(fields)
		}
		key, flags := strings.Join(fields[:at], " "), fields[at:]
		hosts, ok := rows[key]
		if !ok || len(hosts) != 0 {
			return fmt.Errorf("untraced Control destination: %s", name)
		}
		if key == hookRow {
			continue
		}
		commands, err := cases(key)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(commands, func(c invocation) bool {
			return !slices.ContainsFunc(flags, func(f string) bool { return !slices.Contains(c.args, f) })
		}) {
			return fmt.Errorf("untraced Control destination: %s", name)
		}
	}
	return nil
}

func documented(rows map[string][]string, command string) error {
	if _, ok := rows[command]; !ok {
		return fmt.Errorf("command not documented: %s", command)
	}
	return nil
}

func parseHelp(text string) (children, flags []string, err error) {
	if len(text) > inputLimit || !strings.Contains(text, "Usage:\n") {
		return nil, nil, fmt.Errorf("unparsed help")
	}
	// Every unindented "Title:" line opens a section. Any section that is not
	// a known non-command one lists commands, so cobra group headings such as
	// "Additional Commands:" are read too. Flags are read only from their
	// definition lines, one per line, never from descriptions or long text.
	heading := regexp.MustCompile(`^[A-Z][A-Za-z ]*:$`)
	name := regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	definition := regexp.MustCompile(`^\s+(?:-[A-Za-z0-9], )?(--\S+)`)
	flagName := regexp.MustCompile(`^--[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	section := ""
	for _, line := range strings.Split(text, "\n") {
		switch {
		case heading.MatchString(line):
			section = strings.TrimSuffix(line, ":")
		case line == "":
			section = ""
		case section == "" || section == "Usage" || section == "Aliases" || section == "Examples" || section == "Additional help topics":
		case section == "Flags" || section == "Global Flags":
			m := definition.FindStringSubmatch(line)
			if m == nil || !flagName.MatchString(m[1]) {
				return nil, nil, fmt.Errorf("unparsed help flag")
			}
			flags = append(flags, m[1])
		default:
			f := strings.Fields(line)
			if len(f) < 2 || !name.MatchString(f[0]) {
				return nil, nil, fmt.Errorf("unparsed help command")
			}
			children = append(children, f[0])
		}
	}
	return children, flags, nil
}

func coveredFlags(flags []string, runs [][]string) error {
	for _, f := range flags {
		found := f == "--help"
		for _, args := range runs {
			found = found || slices.Contains(args, f)
		}
		if !found {
			return fmt.Errorf("scan flag not exercised: %s", f)
		}
	}
	return nil
}

func checkHosts(seen, allowed []string) error {
	if len(seen) == 0 {
		return fmt.Errorf("proxy recorded no hosts")
	}
	for _, authority := range seen {
		host, port, err := net.SplitHostPort(authority)
		if err != nil || port != "443" || !slices.Contains(allowed, host) {
			return fmt.Errorf("undocumented proxy host or port")
		}
	}
	return nil
}

func checkTrace(trace, proxy string) error {
	if len(trace) > inputLimit {
		return fmt.Errorf("trace limit")
	}
	ended := false
	pending := map[string]bool{}
	exited := regexp.MustCompile(`^\+\+\+ exited with [0-9]{1,3} \+\+\+$`)
	ip := regexp.MustCompile(`(?:inet_addr\("|inet_pton\(AF_INET6, ")([0-9a-fA-F:.]+)"`)
	port := regexp.MustCompile(`(?:sin_port|sin6_port)=htons\(([0-9]+)\)`)
	prefix := regexp.MustCompile(`^\s*[0-9]+\s+`)
	for _, line := range strings.Split(strings.TrimSpace(trace), "\n") {
		pid := prefix.FindString(line)
		line = prefix.ReplaceAllString(line, "")
		if exited.MatchString(line) {
			ended = true
			continue
		}
		// strace 6.1 and 6.8 write this exact line for a thread that exits while
		// it enters a system call strace cannot name; it carries no address.
		if strings.HasPrefix(line, "--- SIG") || line == "???( <unfinished ...>" {
			continue
		}
		if strings.HasPrefix(line, "<... connect resumed>") && pending[pid] && strings.Contains(line, ") = ") {
			delete(pending, pid)
			continue
		}
		// A ring can connect and send without a further system call, so its
		// creation already fails, whether or not the kernel allowed it.
		if strings.HasPrefix(line, "io_uring_setup(") {
			return fmt.Errorf("connection or DNS attempt: io_uring (operations not visible)")
		}
		if strings.HasPrefix(line, "connect(") || strings.HasPrefix(line, "sendto(") || strings.HasPrefix(line, "sendmsg(") || strings.HasPrefix(line, "sendmmsg(") {
			addr, p := ip.FindStringSubmatch(line), port.FindStringSubmatch(line)
			if proxy != "" && strings.HasPrefix(line, "connect(") && len(addr) == 2 && len(p) == 2 && net.JoinHostPort(addr[1], p[1]) == proxy {
				if strings.HasSuffix(line, "<unfinished ...>") {
					pending[pid] = true
				}
				continue
			}
			address := "unparsed address"
			if len(addr) == 2 {
				address = addr[1]
			} else if strings.Contains(line, "AF_UNIX") {
				address = "AF_UNIX (possible resolver cache)"
			}
			return fmt.Errorf("connection or DNS attempt: %s", address)
		}
		if line != "" {
			return fmt.Errorf("unparsed trace")
		}
	}
	if !ended || len(pending) != 0 {
		return fmt.Errorf("incomplete trace")
	}
	return nil
}
