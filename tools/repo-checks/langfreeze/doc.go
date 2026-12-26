// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package langfreeze keeps version 1 of the policy language frozen (design notes, private:
// policy-language §A.10; ADR 0031 point 5). It compares the published and the embedded policy
// schema with schemas/frozen/policy-v1.schema.json and accepts one kind of change: a new
// optional key in an object with "additionalProperties": false, which a binary that does not
// know the key rejects instead of misreading. A change of meaning needs version 2.
//
// It also validates and evaluates every case of testdata/conformance/policy-v1 again and
// fails on a result that differs from the recorded one, and on an example policy or a policy
// template that has no case. A document whose mode is not enforce is evaluated a second time in
// enforce mode. The digests in frozen.json pin the documents and the actions behind the results.
// The option -record adds the missing cases, decisions and digests; it never changes a recorded
// one.
package langfreeze
