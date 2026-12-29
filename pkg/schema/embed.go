// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

// Names of the embedded Guard schemas. The files are byte-for-byte
// copies of docs/schemas/ in schemas/ and pkg/schema/schemas/,
// written by go run ./tools/gen/schemacopy,
// embedded by the go:embed directive of schema.go; Validate accepts these names
// like the Scan names. The policy and key set are configuration documents and
// refuse an unknown member; the decision and event records are open and ignore
// one (conventions §6 rule 2). The action record is closed: it is built in
// memory by the hook and never read from another version. The classification
// table schema describes pkg/classify/table.yaml; pkg/classify
// does not import this package and checks its table in its own tests.
const (
	ActionV1        = "action-v1"         // secruna.action/v1, guard-classification
	ClassifyTableV1 = "classify-table-v1" // secruna.classify-table/v1, guard-classification §6.7
	DecisionV1      = "decision-v1"       // secruna.decision/v1, policy-language A.7
	EventV1         = "event-v1"          // secruna.event/v1, guard-runtime
	GuardStatusV1   = "guard-status-v1"   // secruna.guard-status/v1, guard-runtime §13.1
	KeysetV1        = "keyset-v1"         // secruna.keyset/v1, policy-language C.4
	PolicyV1        = "policy-v1"         // secruna.policy/v1, policy-language A.11
	TrustV1         = "trust-v1"          // secruna.trust/v1, guard-runtime §12.1
)
