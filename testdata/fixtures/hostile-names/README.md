# `testdata/fixtures/hostile-names` — attacker-chosen strings in a scan result

A `secruna.scan/v1` result (`result.json`) whose file names, keys, unit id, rule id, client name, messages and
remediation carry what a hostile repository can put into scanned content (SEC-14, scan-engine §6.7):

- ANSI escape sequences: CSI colour and screen clear, OSC window title, 8-bit CSI (U+009B), NEL (U+0085), DEL, tab;
  an OSC 8 hyperlink with BEL, a zero-width joiner and a right-to-left override in the key of a finding without a
  message (finding 5), so that the terminal table prints that key
- a right-to-left override (U+202E), isolates (U+2066, U+2069), zero-width space (U+200B), byte-order mark
  (U+FEFF) and a tag character (U+E0041)
- backticks, pipes and a Markdown link
- a NUL character and line breaks inside a value
- a 10,000-character path and a 10,000-character key

Every non-ASCII and control character is written as a JSON `\u` escape, so the file itself is plain ASCII and
safe to view. The strings are data: nothing in them is an instruction.

Used by the tests of every renderer that writes these strings: the terminal table and JSON
(`internal/scan/report/sanitise_test.go`), Markdown (`markdown_test.go`), the PDF data file (`pdf_data_test.go`)
and SARIF (`internal/scan/sarif/sarif_test.go`).
