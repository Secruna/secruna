# `pkg/schema/testdata/policy-invalid`

Six malformed `secruna.policy/v1` documents that `TestGuardSchemas` must reject (the six cases
of policy-language A.14 row 1). Each file names its expected problems in
`# expect: <JSON pointer> <keyword>` header lines, and the test requires exactly these problems. `(root)`
stands for the empty pointer; the keyword `duplicate_key` stands for the parse error of a key repeated in
one YAML mapping, which no JSON Schema can see.
