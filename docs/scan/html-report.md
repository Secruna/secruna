# HTML report

The HTML report is one page that a browser opens from disk and prints to PDF. It needs no other program.

```sh
secruna scan --scope all . --output html=report.html
secruna report --format html scan.json -o report.html
```

Without `-o`, `secruna report --format html` writes the page to standard output. Both commands exit with the code
of the scan: `secruna scan` by its findings as usual, `secruna report` with the `run.exit_code` recorded in the
result. An unreadable or invalid result, and an upload projection, are refused with exit 2. Exit 3 means that the
page was not rendered or not written; one cause is text that looks like a secret and that the last secret scan
before writing cannot see, because the page spells `+` and quotes as character references. `secruna scan` then
writes none of its outputs; run it without `html`.

## Sections

1. **Summary**: what was examined, the number of findings per severity as a bar chart, and the exit-code
   threshold (`--fail-on`) with the exit code of the run.
2. **One section per unit** (a repository, or `user` for the user scope): its MCP servers, then its findings from
   critical to info, each with rule id, title, file and line, detail, evidence as redacted by the scan, fix and
   OWASP categories. A unit that only a finding or an MCP server names has its own section, marked "unit not
   listed in the result".
3. **OWASP Agentic Top 10**: one row per category ASI01 to ASI10. "assessed" means every rule of the category ran
   on every input. "partially assessed" names the rules that were not assessed and the files that did not parse.
   "no rule in this version" means this version of Scan has no rule for the category. "not assessed" is shown for
   every other case, including a result without coverage for the category.
4. **Not assessed**: what a configuration scan cannot see, the scopes not scanned, the rules not assessed with
   their reason, the categories for which the result has no known coverage, and the files that could not be read.
5. **Limits of this assessment**.

## Self-contained

The HTML report is self-contained: it holds no script and loads nothing from the network. <!-- claim: CLM-scan-html-self-contained -->
The styles and the chart are inline CSS and SVG, and the page carries the Content-Security-Policy
`default-src 'none'; style-src 'unsafe-inline'; img-src data:`, so a browser that honours it loads nothing else.

File names, MCP server names and finding text from scanned files are escaped and shown as text, never as markup. <!-- claim: CLM-scan-html-escaped -->
Control characters are removed and invisible characters are shown as `\u{…}`, as in the table.

In the redaction corpus, the HTML report holds no fragment of eight or more secret characters. <!-- claim: CLM-scan-html-redaction -->


## Printing

The page has a print stylesheet for A4. In the browser's print dialog, choose "Save as PDF". For the PDF
assessment report with cover, inventory, remediation plan and starter policy, use `secruna report --format pdf`.

The page holds no time other than the start and end of the scan recorded in the result.
Two renders of the same result are byte-identical. <!-- claim: CLM-scan-html-deterministic -->
