# Security policy

Secruna is a security tool that runs on developer machines. We want to hear about anything that makes it less
safe than it claims to be.

## Reporting a vulnerability

- Preferred: GitHub private vulnerability reporting on this repository ("Security" tab, "Report a vulnerability").
- Or e-mail security@secruna.com. If you need encryption, ask in a first message without details and we will
  agree on a channel.

Please include: the component and version (`secruna version`), what you did, what happened, what you expected,
and the smallest reproduction you have. Do not include other people's data or real secrets.

Please do not open a public issue for a vulnerability.

## What to expect

<!-- claims:quote -->
Secruna is maintained by a very small company. These are targets, not guarantees:

| Step | Target |
|---|---|
| Acknowledgement | 3 UK working days |
| First assessment, with a severity and whether we can reproduce it | 10 UK working days |
| Fix for critical and high severity | 30 days from confirmation |
| Fix for medium and low severity | 90 days from confirmation |
| Public advisory | With the fixed release |

We will tell you if we miss a target and why. We credit reporters in the advisory unless you ask us not to.
We do not run a bug bounty and cannot pay for reports.

We follow coordinated disclosure: please give us 90 days from your report before publishing details, or until a
fix is released if that is sooner. If a vulnerability is being exploited we will publish mitigation advice
without waiting for the fix.

## Scope

In scope:

- The `secruna` binary: Scan, Guard, the local MCP server, the verifiers.
- `secruna-control` (the server and web application) as released, and the hosted service at app.secruna.com
  and mcp.secruna.com.
- Release artefacts and their signatures: GitHub releases, the Homebrew cask, the npm packages under @secruna,
  container images and charts under ghcr.io/secruna, the GitHub Action secruna/scan-action.
- The known-bad feed.

Especially interesting to us:

- A way for an AI agent to change or disable Guard that Guard does not block, or does not detect.
- An action that Guard classifies as read or local although it publishes or sends data out.
- Anything that lets one Control organisation read or change another's data.
- An approval that can be given by the wrong person, for a different action than the one shown, or more than once.
- An audit export or evidence pack that verifies although it was altered.
- Secruna sending anything that PRIVACY.md does not list.

Known and documented limits are not vulnerabilities, although we welcome better ideas: see "Stated limits" in
the Guard documentation. In short, Guard works through the hooks that each agent client offers. It is best-effort,
it cannot see what a program does after it starts, and a person or process with the user's own rights can remove
it. Detection of such removal that fails to trigger is in scope.

Out of scope: denial of service by volume; social engineering of our staff or customers; physical attacks;
findings that need a local administrator or a compromised operating system; reports from automated scanners
without a demonstrated impact; the websites of third parties.

## Rules for testing

- Test only against your own installation, your own Control organisation, or a self-hosted instance you run.
  Never access, change or delete data that is not yours. If you reach someone else's data by accident, stop
  and tell us.
- Do not degrade the hosted service for others.
- Give us reasonable time before disclosure, as above.

If you follow these rules in good faith, we consider your research authorised, we will not take or support
legal action against you for it, and we will say so if a third party does.

## Supported versions

| Component | Supported |
|---|---|
| `secruna` | The latest minor release |
| `secruna-control` (self-hosted) | The latest and the previous minor release |
| Hosted Control | Always current |

## Verifying a release

See "Verifying a release" in the README for the cosign, attestation and checksum commands.
