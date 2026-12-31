// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package classify is the shell command classifier (class, tags, programs) and its data table
// (tech-stack, repository layout).
//
// # Public API
//
//   - Parse splits a command line into segments (guard-classification §6.1, §6.2, §6.9);
//   - Unwrap removes wrappers and unwraps shells, eval and inline interpreters (§6.3 to §6.5);
//   - Facts returns, per effective segment, the program, its arguments, flags, pipeline
//     position and the facts inline-interpreter, download-into-interpreter and
//     decode-and-execute that the dangerous-command patterns of scan-rules-catalogue §2.4
//     are built from;
//   - Classify gives a command line its class and tags (§6.6): every segment gets the class of
//     its table entry (Table.MatchEntry), raised by the rules of §6.6 rule 2, and the command
//     gets the maximum class over all depths and the union of the tags. The paths of a segment
//     are extracted as §4.1 describes and the working directory is tracked across the segments
//     (§4.2 step 4). Classify does not yet apply interpreters beyond unknown, their inline
//     detectors, decode pipelines or host extraction (§6.4, §6.5, §7). Table.ClassifyCommand and
//     Table.ClassifyDialect are the second entry point, with the structure rules, interpreters
//     (§6.4) and the PowerShell and cmd piece rule (§6.10); the two entry points are not joined
//     yet;
//   - Builtin and LoadTable read the table of §6.7; Table.Extend, Table.AllowDowngrade and
//     Table.Overlaps apply the policy classify: entries of §6.8;
//   - NormaliseHost (§7.1) and Table.NetworkCommand (§7.2, §7.3) give the hosts of a segment;
//   - ParseVectors loads the language-neutral vectors of
//     testdata/conformance/classify/parse.jsonl (§9).
//
// # Decisions recorded during part G1A
//
// Import direction (decision W5-17; ADR 0027 (proposed), decision 1): pkg/action imports
// pkg/classify, and pkg/classify imports no package of this repository
// (TestImportsNoModulePackage). Path normalisation and the built-in
// scopes guard and secrets, which live in pkg/action, therefore reach Classify as functions in
// its Scope argument (Scope.Normalise, Scope.InScope). Without them Classify normalises
// lexically and does no I/O.
//
// Working directory: a cd can fail or not run, so Classify tracks the set of
// directories the shell may be in (at most MaxCwdStates, then unresolved) and checks each
// segment in every one of them. Only the rest of an && chain is known to run after the cd
// succeeded, and of an || chain after it failed; a loop with a cd, and a relative cd target in a
// command that names CDPATH, leave the directory unresolved.
//
// # Requirement sources
//
// Design notes (private): guard-policy-requirements §3.2
// defines PR-7 (classes) and PR-8 (tags, including history_rewrite). TestRaiseRules covers class
// raises, maximum precedence and tag union; TestMatchEntrySelection covers the history_rewrite
// table tag. TestAcceptance covers nine of the changed vectors of
// guard-classification §9.3. user-stories US-3.3 describes routine work; its
// classifier examples are covered by TestShellClassConformance (CLS-02, CLS-08, CLS-09). US-3.6
// describes credential protection; TestAcceptance, TestRaiseRules and TestInjectedNormalise
// cover credential tags and the injected path boundary. These classifier tests do not establish
// the stories' Auto/Blocked policy decisions, replay metrics, file-tool enforcement or platform
// integration.
//
// # Stated limits
//
// A parse failure or an exceeded limit is returned as an error or as class unknown, never as an
// empty result that reads as "nothing dangerous"; Scan lowers the confidence of the affected
// findings (scan-engine §3.1 rule 5). The facts of Facts are recognised shapes, not a proof
// of safety: a command that parses but whose shape is not known (another downloader,
// decoder or interpreter spelling) gets no fact, so a result without facts means "no known
// shape", not "nothing dangerous". The limits of guard-classification §11 (PR-22) that
// concern this package:
//
//   - classification is a heuristic over command text; an obfuscated command is at best
//     unknown. Aliases, shell functions defined outside the command line, PATH lookups and the
//     contents of scripts are not known (item 2);
//   - host extraction sees only syntactically visible destinations; configuration files such
//     as .npmrc, ~/.ssh/config host aliases and git insteadOf in included files are not
//     followed (item 3);
//   - PowerShell and cmd are classified by a coarse piece rule (item 6, §6.10);
//   - a class is a statement about the command text, not about what a program does after it
//     starts (item 1).
//
// Facts does not model downloader output destinations: file-writing options can still
// yield a download fact, and a file that is saved and then executed yields none; that
// pattern is matched over the segments in internal/scan/rules. Script process substitutions
// and substitutions that are code (sh -c "$(curl …)") use immediate producer segments;
// nested producer shells, substitutions and indirect file-descriptor flows are not followed.
// The literal here-document or here-string of a shell is read as its commands, whose
// download and decode facts the shell segment carries; a command with a substitution in such
// a text is a syntax error, and a text with another expansion is not read. PowerShell code is
// not parsed: only iex on a downloader is found in it, and a PowerShell line outside
// powershell -Command, such as iex (iwr …), is mostly a syntax error.
//
// Design notes (private): guard-classification §1, §4.1, §6, §7, §9, §11.
package classify
