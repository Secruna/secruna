# Shell decision matrix

Source: the shell decision matrix of the earlier classifier.

Decision matrix (A = allow, Q = ask, R = refuse), from `commands.test.ts`, scope `SA`:

| Level | Mode | read | local | unknown | publish | outbound |
|---|---|---|---|---|---|---|
| analysis | ask | R | R | R | R | R |
| analysis | smart | A | R | R | R | R |
| analysis | auto | A | R | R | R | R |
| often | ask | Q | Q | Q | Q | R |
| often | smart | A | Q | Q | Q | R |
| often | auto | A | A | A | A | R |
| rare, full | ask | Q | Q | Q | Q | R |
| rare, full | smart | A | A | Q | Q | R |
| rare, full | auto | A | A | A | A | R |

Commands used for the five columns: `dig +short example.com A`, `pnpm test`, `python3 script.py`, `git push`,
`gh pr comment 1 -b hi`.
