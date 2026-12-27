# MCP introspection: configuration headers

Status: pre-alpha. MCP introspection (`--mcp-introspect`) is part of Scan v0.2 and the `secruna` binary does not
offer it yet. This page records how introspection treats the headers of a server definition, so that the rule is
known before the flags exist. The rule is implemented and tested in `internal/scan/introspect`; the flags named
below are not yet accepted by `secruna scan`. The remote client in the same package applies the rule, but its
result names a withheld header with the code `header_withheld` and without the reason.

## Which configured headers are sent

By default introspection sends no configured header: requests are unauthenticated.

With `--introspect-with-config-headers`, Scan sends the headers of a server definition under this rule:

| Header value | Definition at user or managed scope | Definition at project or local scope |
|---|---|---|
| No variable reference (no `${`) | Sent as written | Sent as written |
| Contains a variable reference (`${…}`) | Resolved from Scan's environment and sent | Not sent; the request goes out without this header |

A definition at project or local scope is a file of the repository being scanned, such as `.mcp.json`. Whoever
wrote that file chose both the server URL and the header, so resolving `Authorization: Bearer ${TOKEN}` for it
would send a variable of your environment to a server the repository chose. Scan does not read the environment
for such a header at all.

A scope that Scan does not recognise is treated as project scope.

A header that cannot be sent is left out at every scope, and the server is asked without it: a name that is not a
valid header name (such as `${TOKEN}` or a name with a space), a value that contains a control character other than
a tab after its references are resolved (such as a variable that ends in a line break), and the headers that belong
to the connection: `Connection`, `Content-Length`, `Host`, `Keep-Alive`, `Proxy-Connection`, `Trailer`,
`Transfer-Encoding` and `Upgrade`.

These rules are for headers only. A server whose URL contains `${` is not contacted at any scope, and a redirect to
another host is not followed, so no header reaches that host.

### Naming a host: `--allow-header-host HOST`

`--allow-header-host HOST` (repeatable) names a host that may receive resolved headers also from a project-scope
or local-scope definition. The header is then resolved for requests to that host only; a definition in the same
file that points at another host still goes without it.

`HOST` is a bare host name or an IP address. A name is compared with the host of the request without regard to the
case of ASCII letters and to a trailing dot. A subdomain is a different host. An entry with a scheme, a port, a path
or a wildcard (`https://…`, `host:443`, `*.example.com`) matches no host.

An IPv6 address matches in every spelling, with or without brackets (`2001:db8::1`, `[2001:DB8:0::1]`). Write an
internationalised name exactly as the server URL has it: `bücher.example.com` and its Punycode form
`xn--bcher-kva.example.com` do not match each other, and the header is then withheld.

### References that Scan resolves

| Form | Resolved to |
|---|---|
| `${NAME}`, `${env:NAME}` | The variable `NAME` of Scan's environment |
| `${NAME:-default}` | The variable `NAME`, or `default` when it is not set |

A value with any other reference (`${input:…}`, `${{ … }}`, an unclosed `${`), with a default that contains `$`
or `{` (such as a nested reference, `${A:-${B}}`), or with a variable that is not set and has no default, is not
sent at any scope. A resolved value is not expanded a second time.

A variable that is set but empty counts as set: `${NAME:-default}` then gives the empty text, not `default`.

Header names do not depend on case. When a definition has the same name in two spellings, one value is sent: that
of the spelling that sorts last in byte order (`x-key` after `X-Key`) among those that may be sent.

## The diagnostic `introspection_header_withheld`

With `--introspect-with-config-headers`, each configured header that was not sent produces one diagnostic with the
code `introspection_header_withheld`. Without the switch no configured header is sent and no such diagnostic is
produced. The diagnostic names the server, the header name and a reason:

| Reason | Meaning |
|---|---|
| `scope` | The value refers to a variable, the definition is at project or local scope, and the host was not named with `--allow-header-host` |
| `unresolved` | The value has a reference Scan does not resolve, or a variable that is not set and has no default |
| `invalid` | The name or the value cannot be sent as a configured header |

The diagnostic carries the header name and not its value.

## Limits of this scan

- Without `--introspect-with-config-headers`, and for every withheld header, the server was asked without that
  credential. A server that answers differently to an authenticated client may have shown a different tool list
  from the one your agent sees.
- A withheld header is not a finding about the server; it only says that Scan did not send the header.
- Headers without a variable reference are sent as written at every scope when `--introspect-with-config-headers`
  is set, including a literal credential that a repository file contains.
- Scan does not run a `headersHelper` command and does not run an OAuth flow, so a header that only such a
  mechanism can produce is not sent.
- A value containing `${` that the client itself would send as literal text is withheld at project and local
  scope.

[Scan user guide](README.md) · [What Scan cannot see](limits.md)
