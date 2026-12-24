#!/usr/bin/env python3
"""Generates docs/schemas/policy-v1.schema.json and decision-v1.schema.json.
Kept beside the schemas so that the schema text has one source. Run: python gen_policy_schema.py"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent

ID = "^[a-z0-9][a-z0-9-]{0,63}$"
NAME = "^[a-z][a-z0-9_-]{0,63}$"
DUR = "^[1-9][0-9]{0,4}(s|m|h)$"

decision = {"enum": ["auto", "ask", "blocked"]}
str_or_list = lambda item: {"oneOf": [item, {"type": "array", "items": item, "minItems": 1, "uniqueItems": True}]}
glob = {"type": "string", "minLength": 1, "maxLength": 512}
kind = {"enum": ["shell", "file_read", "file_write", "mcp_call", "net_fetch", "subagent", "other"]}
klass = {"enum": ["read", "local", "unknown", "publish", "outbound"]}
tag = {"enum": ["destructive", "install", "credential_access", "network", "privilege", "indirection",
                "self_modify", "history_rewrite"]}
layer_low = {"enum": ["team", "repo", "user"]}
duration = {"oneOf": [{"type": "integer", "minimum": 1}, {"type": "string", "pattern": DUR}]}
# One line without controls (C0, DEL, C1), zero-width and direction marks, line and paragraph separators, embeddings,
# overrides, isolates, invisible operators and the byte order mark. The pattern holds the code points themselves, so
# that it means the same in ECMA-262 and in RE2.
RULE_TEXT = "^[^\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]*$"
AGENT_HINT = {"type": "string", "minLength": 1, "maxLength": 200, "pattern": "^[^\\r\\n]*$",
              "description": "Optional single line appended to the BLOCKED message for the agent (W5-33). Lint "
                             "POL-E043 rejects a hint that contains pause, remove, except, trust or --dangerously "
                             "(SG-3)."}

schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/policy/v1.json",
    "title": "Secruna Guard policy (secruna.policy/v1)",
    "description": "One policy document: an organisation policy, a team overlay, a repository policy, a user policy "
                   "or a system policy. Unknown keys are errors everywhere (PR-34).",
    "type": "object",
    "required": ["version", "name"],
    "additionalProperties": False,
    "properties": {
        "version": {"const": 1, "description": "Policy language version."},
        "name": {"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"},
        "owner": {"type": "string", "maxLength": 200},
        "description": {"type": "string", "maxLength": 2000},
        "change_comment": {"type": "string", "maxLength": 500,
                           "description": "Mandatory when published through Control (FR-4.4); optional in files."},
        "mode": {"enum": ["observe", "enforce"], "default": "observe"},
        "applies_to": {"$ref": "#/$defs/applies_to"},
        "settings": {"$ref": "#/$defs/settings"},
        "native": {"$ref": "#/$defs/native"},
        "scopes": {
            "type": "object", "maxProperties": 64,
            "propertyNames": {"pattern": NAME, "not": {"enum": ["workspace", "home", "temp", "secrets", "guard"]}},
            "additionalProperties": {"type": "array", "items": glob, "minItems": 1, "maxItems": 128},
        },
        "hosts": {
            "type": "object", "maxProperties": 64,
            "propertyNames": {"pattern": NAME},
            "additionalProperties": {"type": "array", "items": {"$ref": "#/$defs/host_pattern"},
                                     "minItems": 1, "maxItems": 256},
        },
        "secrets": {"$ref": "#/$defs/secrets"},
        "classify": {"type": "array", "maxItems": 200, "items": {"$ref": "#/$defs/classify_entry"}},
        "classify_scope": {"$ref": "#/$defs/classify_scope"},
        "allow_classify_downgrade": {
            "type": "array", "maxItems": 100,
            "items": {"type": "object", "required": ["entry", "by"], "additionalProperties": False,
                      "properties": {"entry": {"type": "string", "maxLength": 128},
                                     "by": {"type": "array", "items": layer_low, "minItems": 1,
                                            "uniqueItems": True}}},
        },
        "mcp": {"$ref": "#/$defs/mcp"},
        "defaults": {"$ref": "#/$defs/defaults"},
        "rules": {"type": "array", "maxItems": 500, "items": {"$ref": "#/$defs/rule"}},
        "unattended": {"$ref": "#/$defs/unattended"},
        "time": {"$ref": "#/$defs/time"},
        "exceptions": {"type": "array", "maxItems": 100, "items": {"$ref": "#/$defs/exception"}},
        "tests": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/test"}},
    },
    "$defs": {
        "decision": decision,
        "kind": kind,
        "class": klass,
        "tag": tag,
        "duration": duration,
        "host_pattern": {"type": "string", "minLength": 1, "maxLength": 253,
                         "pattern": "^((\\*\\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\\[[0-9A-Fa-f:]+\\])$"},
        "applies_to": {
            "type": "object", "additionalProperties": False, "minProperties": 1,
            "properties": {
                "teams": {"type": "array", "items": {"type": "string", "pattern": ID}, "minItems": 1,
                          "uniqueItems": True},
                "repos": {"type": "array", "items": glob, "minItems": 1, "uniqueItems": True},
            },
        },
        "settings": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "on_error": {"enum": ["block", "allow"], "default": "block"},
                "allow_pause": {"type": "boolean", "default": True},
                "pause_cooldown": {"type": "boolean", "default": False},
                "allow_agent_introspection": {"type": "boolean", "default": False,
                                              "description": "Org and system layers only: true turns the built-in "
                                                             "rule builtin/guard-introspect into auto (SG-39)."},
            },
        },
        "native": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "lock_bypass_modes": {"type": "boolean", "default": False},
                "managed_hooks_only": {"type": "boolean", "default": False},
            },
        },
        "secrets": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "disable": {"type": "array", "uniqueItems": True,
                            "items": {"enum": ["anthropic_key", "openai_key", "github_token", "slack_token",
                                               "aws_access_key_id", "google_api_key", "azure_client_secret", "jwt",
                                               "private_key_pem", "basic_auth_url", "bearer_literal",
                                               "password_pair", "high_entropy"]}},
                "custom": {"type": "array", "maxItems": 50, "items": {
                    "type": "object", "required": ["name", "regex"], "additionalProperties": False,
                    "properties": {"name": {"type": "string", "pattern": NAME},
                                   "regex": {"type": "string", "minLength": 1, "maxLength": 1000},
                                   "min_length": {"type": "integer", "minimum": 8, "maximum": 4096},
                                   "entropy_min": {"type": "integer", "minimum": 0, "maximum": 800,
                                                   "description": "Shannon entropy in hundredths of a bit per "
                                                                  "character (350 = 3.50)."}}}},
                "allow": {"type": "array", "maxItems": 200, "uniqueItems": True,
                          "items": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}},
            },
        },
        "classify_entry": {
            "type": "object", "required": ["program", "class"], "additionalProperties": False,
            "properties": {
                "program": str_or_list(glob),
                "subcommand": str_or_list(glob),
                "args_match": {"type": "array", "items": glob, "minItems": 1},
                "class": klass,
                "tags": {"type": "array", "items": tag, "uniqueItems": True},
            },
        },
        "classify_scope": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "read_roots": {"type": "array", "items": glob, "maxItems": 32},
                "writable": {"type": "array", "items": glob, "maxItems": 32},
                "read_only": {"type": "array", "items": glob, "maxItems": 32},
            },
        },
        "ask_options": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "approvers": {"type": "string", "pattern": ID,
                              "description": "Approver group name. Absent means route self."},
                "timeout": duration,
                "hold": duration,
                "two_person": {"type": "boolean", "default": False},
                "allow_self_approval": {"type": "boolean", "default": False},
                "on_unreachable": {"enum": ["deny", "ask_self"], "default": "deny"},
                "context": {"enum": ["minimal", "redacted", "full"], "default": "redacted"},
                "include_diff": {"type": "boolean", "default": False},
                "grant_validity": {**duration,
                                   "description": "How long an approved request may be consumed (60-900 s; default "
                                                  "900 s interactive, 300 s unattended; SG-32, policy-language.md A.3.1)."},
            },
            "dependentRequired": {"timeout": ["approvers"], "hold": ["approvers"], "two_person": ["approvers"],
                                  "allow_self_approval": ["approvers"], "on_unreachable": ["approvers"],
                                  "context": ["approvers"], "include_diff": ["approvers"],
                                  "grant_validity": ["approvers"]},
        },
        "then": {
            "oneOf": [
                decision,
                {"type": "object", "required": ["ask"], "additionalProperties": False,
                 "properties": {"ask": {"$ref": "#/$defs/ask_options"}}},
                {"type": "object", "required": ["auto"], "additionalProperties": False,
                 "properties": {"auto": {"type": "object", "additionalProperties": False,
                                         "properties": {"skip_native_prompt": {"type": "boolean",
                                                                               "default": False}}}}},
            ]
        },
        "mcp_tools": {
            "type": "object", "maxProperties": 200,
            "propertyNames": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9_.*?-]+$"},
            "additionalProperties": {"$ref": "#/$defs/then"},
        },
        "mcp_server": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "identity": {"type": "string", "pattern": "^sl1:[0-9a-hjkmnp-tv-z]{26}$",
                             "description": "launch_id pin (scan-engine.md, pkg/mcpid)."},
                "default": {"$ref": "#/$defs/then"},
                "tools": {"$ref": "#/$defs/mcp_tools"},
            },
        },
        "mcp": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "unlisted": decision,
                "servers": {"type": "object", "maxProperties": 100,
                            "propertyNames": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"},
                            "additionalProperties": {"$ref": "#/$defs/mcp_server"}},
            },
        },
        "defaults": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "shell": {"type": "object", "additionalProperties": False,
                          "properties": {k: decision for k in ["read", "local", "publish", "outbound", "unknown"]}},
                "file_read": {"type": "object", "additionalProperties": False,
                              "properties": {"in_workspace": decision, "elsewhere": decision}},
                "file_write": {"type": "object", "additionalProperties": False,
                               "properties": {"in_workspace": decision, "elsewhere": decision}},
                "net_fetch": decision,
                "subagent": decision,
                "other": decision,
            },
        },
        "when": {
            "type": "object", "additionalProperties": False, "minProperties": 1,
            "properties": {
                "kind": str_or_list(kind),
                "client": str_or_list({"enum": ["claude-code", "cursor", "codex"]}),
                "native_tool": str_or_list(glob),
                "class": str_or_list(klass),
                "tags": {"type": "array", "items": tag, "minItems": 1, "uniqueItems": True,
                         "description": "All listed tags are present."},
                "tags_any": {"type": "array", "items": tag, "minItems": 1, "uniqueItems": True},
                "tags_none": {"type": "array", "items": tag, "minItems": 1, "uniqueItems": True},
                "program": str_or_list(glob),
                "subcommand": str_or_list(glob),
                "args_match": {"type": "array", "items": glob, "minItems": 1},
                "args_match_none": {"type": "array", "items": glob, "minItems": 1},
                "command_exact": str_or_list({"type": "string", "minLength": 1, "maxLength": 4096}),
                "command_regex": {"type": "string", "minLength": 1, "maxLength": 1000},
                "path_in": str_or_list({"type": "string", "pattern": NAME}),
                "path_any_in": str_or_list({"type": "string", "pattern": NAME}),
                "path_op": {"enum": ["read", "write"]},
                "path_not_in": str_or_list({"type": "string", "pattern": NAME}),
                "path_glob": {"type": "array", "items": glob, "minItems": 1},
                "file_exists": {"type": "boolean"},
                "host_in": str_or_list({"type": "string", "pattern": NAME}),
                "host_any_in": str_or_list({"type": "string", "pattern": NAME}),
                "host_not_in": str_or_list({"type": "string", "pattern": NAME}),
                "scheme": str_or_list({"enum": ["https", "http", "ssh", "git", "ftp", "ws", "wss"]}),
                "port": str_or_list({"type": "integer", "minimum": 1, "maximum": 65535}),
                "secrets_in_args": {"oneOf": [{"const": "any"},
                                              {"type": "array", "items": {"type": "string", "maxLength": 80},
                                               "minItems": 1, "uniqueItems": True}]},
                "mcp": {
                    "type": "object", "additionalProperties": False, "minProperties": 1,
                    "properties": {
                        "server": str_or_list(glob),
                        "tool": str_or_list(glob),
                        "arg_present": {"type": "array", "items": {"type": "string", "maxLength": 128},
                                        "minItems": 1},
                        "arg_equals": {"type": "object", "minProperties": 1,
                                       "additionalProperties": {"type": ["string", "integer", "boolean"]}},
                        "arg_matches": {"type": "object", "minProperties": 1,
                                        "additionalProperties": {"type": "string", "maxLength": 1000}},
                    },
                },
                "session": {
                    "type": "object", "additionalProperties": False, "minProperties": 1,
                    "properties": {
                        "mode": {"enum": ["interactive", "unattended"]},
                        "client_permission_mode": str_or_list({"type": "string", "maxLength": 64}),
                    },
                },
                "time": {
                    "type": "object", "additionalProperties": False, "minProperties": 1,
                    "properties": {
                        "in_freeze": str_or_list({"type": "string", "pattern": NAME}),
                        "within": str_or_list({"type": "string", "pattern": NAME}),
                        "outside": str_or_list({"type": "string", "pattern": NAME}),
                    },
                },
                "repo": {"type": "array", "items": glob, "minItems": 1},
                "branch": {"type": "array", "items": glob, "minItems": 1},
            },
        },
        "rule": {
            "type": "object", "required": ["id", "when", "then", "reason"], "additionalProperties": False,
            "properties": {
                "id": {"type": "string", "pattern": ID},
                "title": {"type": "string", "minLength": 1, "maxLength": 80, "pattern": RULE_TEXT,
                          "description": "The rule's name for a person (FR-4.22). No effect on evaluation."},
                "description": {"type": "string", "minLength": 1, "maxLength": 400, "pattern": RULE_TEXT,
                                "description": "One or two sentences on why the rule exists (FR-4.22). No effect on "
                                               "evaluation."},
                "when": {"$ref": "#/$defs/when"},
                "then": {"$ref": "#/$defs/then"},
                "reason": {"type": "string", "minLength": 1, "maxLength": 200},
                "agent_hint": AGENT_HINT,
                "mode": {"enum": ["observe", "enforce"]},
                "final": {"type": "boolean", "default": False},
                "relaxable_by": {"type": "array", "items": layer_low, "minItems": 1, "uniqueItems": True},
                "relaxes": {"type": "string", "pattern": ID,
                            "description": "Id of a rule in a higher layer that this rule may replace."},
                "tags": {"type": "array", "items": {"type": "string", "pattern": ID}, "uniqueItems": True},
                "references": {"type": "array", "items": {"type": "string", "format": "uri", "maxLength": 500},
                               "maxItems": 10},
            },
            "not": {"required": ["final", "relaxable_by"], "properties": {"final": {"const": True}}},
        },
        "unattended": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "defaults": {"$ref": "#/$defs/defaults"},
                "mcp": {"type": "object", "additionalProperties": False, "properties": {"unlisted": decision}},
                "rules": {"type": "array", "maxItems": 500, "items": {"$ref": "#/$defs/rule"}},
            },
        },
        "time": {
            "type": "object", "additionalProperties": False,
            "properties": {
                "zone": {"type": "string", "maxLength": 64, "description": "IANA time zone name; default UTC."},
                "freezes": {"type": "array", "maxItems": 50, "items": {
                    "type": "object", "required": ["name", "from", "to"], "additionalProperties": False,
                    "properties": {"name": {"type": "string", "pattern": NAME},
                                   "from": {"$ref": "#/$defs/local_datetime"},
                                   "to": {"$ref": "#/$defs/local_datetime"}}}},
                "windows": {"type": "object", "maxProperties": 20, "propertyNames": {"pattern": NAME},
                            "additionalProperties": {
                                "type": "object", "required": ["hours"], "additionalProperties": False,
                                "properties": {
                                    "weekdays": {"type": "array", "uniqueItems": True, "minItems": 1,
                                                 "items": {"enum": ["mon", "tue", "wed", "thu", "fri", "sat",
                                                                    "sun"]}},
                                    "hours": {"type": "string",
                                              "pattern": "^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-4]):[0-5][0-9]$"}}}},
            },
        },
        "local_datetime": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}$",
                           "description": "Wall-clock time in the document's time zone."},
        "exception": {
            "type": "object", "required": ["id", "relaxes", "when", "then", "reason", "expires"],
            "additionalProperties": False,
            "properties": {
                "id": {"type": "string", "pattern": ID},
                "relaxes": {"type": "string", "pattern": ID,
                            "description": "Unqualified id of the relaxed rule (guard except add stores the "
                                           "unqualified id; W5-34)."},
                "relaxes_layer": {"type": "string", "pattern": "^(builtin|org|system|repo|team:[a-z0-9][a-z0-9-]{0,63})$",
                                  "description": "Layer of the relaxed rule, as guard except add records it (W5-34). "
                                                 "When present it must equal the layer that 'relaxes' resolves to "
                                                 "(POL-E034)."},
                "when": {"$ref": "#/$defs/when"},
                "then": {"$ref": "#/$defs/then"},
                "reason": {"type": "string", "minLength": 1, "maxLength": 200},
                "ticket": {"type": "string", "maxLength": 100},
                "granted_by": {"type": "string", "maxLength": 200},
                "granted_at": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"},
                "expires": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$",
                            "description": "Last day of validity (inclusive) in the document's time zone."},
            },
        },
        "test_action": {
            "type": "object", "additionalProperties": False, "minProperties": 1,
            "properties": {
                "shell": {"type": "string", "minLength": 1},
                "read": {"type": "string", "minLength": 1},
                "write": {"type": "string", "minLength": 1},
                "exists": {"type": "boolean", "description": "For read/write: whether the target exists."},
                "mcp": {"type": "string", "pattern": "^[^.]+\\..+$", "description": "server.tool"},
                "args": {"type": "object"},
                "identity": {"type": "string"},
                "fetch": {"type": "string", "minLength": 1},
                "tool": {"type": "string", "description": "Native tool name, for kind other."},
            },
            "oneOf": [{"required": [k]} for k in ["shell", "read", "write", "mcp", "fetch", "tool"]],
        },
        "test": {
            "type": "object", "required": ["action", "expect"], "additionalProperties": False,
            "properties": {
                "name": {"type": "string", "maxLength": 120},
                "action": {"$ref": "#/$defs/test_action"},
                "session": {"enum": ["interactive", "unattended"], "default": "interactive"},
                "client": {"enum": ["claude-code", "cursor", "codex"], "default": "claude-code"},
                "permission_mode": {"type": "string", "maxLength": 64},
                "at": {"$ref": "#/$defs/local_datetime"},
                "repo": {"type": "string", "maxLength": 300},
                "branch": {"type": "string", "maxLength": 200},
                "teams": {"type": "array", "items": {"type": "string", "pattern": ID}},
                "cwd": {"type": "string", "maxLength": 1024},
                "expect": {"oneOf": [
                    {"$ref": "#/$defs/then"},
                    {"type": "object", "required": ["decision"], "additionalProperties": False,
                     "properties": {"decision": decision,
                                    "route": {"type": "string",
                                              "pattern": "^(self|approvers:[a-z0-9][a-z0-9-]{0,63})$"},
                                    "rule": {"type": "string", "maxLength": 160},
                                    "enforced": {"type": "boolean"}}},
                ]},
            },
        },
    },
}

qid = {"type": "string", "maxLength": 160,
       "pattern": "^(builtin|org|system|repo|user|default|team:[a-z0-9][a-z0-9-]{0,63})/[A-Za-z0-9._*?-]{1,128}$"}
sha = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
route = {"type": "string", "pattern": "^(self|approvers:[a-z0-9][a-z0-9-]{0,63})$"}
ask_resolved = {
    "type": "object", "additionalProperties": False,
    "required": ["timeout_s", "hold_s", "two_person", "allow_self_approval", "on_unreachable", "context",
                 "include_diff"],
    "properties": {
        "timeout_s": {"type": "integer", "minimum": 60, "maximum": 14400},
        "hold_s": {"type": "integer", "minimum": 0, "maximum": 110},
        "two_person": {"type": "boolean"},
        "allow_self_approval": {"type": "boolean"},
        "on_unreachable": {"enum": ["deny", "ask_self"]},
        "context": {"enum": ["minimal", "redacted", "full"]},
        "include_diff": {"type": "boolean"},
        "grant_valid_s": {"type": "integer", "minimum": 60, "maximum": 900},
    },
}
outcome = {
    "type": "object", "required": ["decision", "rule_id", "reason"], "additionalProperties": False,
    "properties": {"decision": decision, "route": route, "rule_id": qid,
                   "reason": {"type": "string", "maxLength": 200}},
}
decision_schema = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://schemas.secruna.com/decision/v1.json",
    "title": "Secruna Guard decision record (secruna.decision/v1)",
    "type": "object",
    "required": ["schema", "decision", "enforced", "mode", "rule_id", "reason", "matched_rules", "policy_hash",
                 "session_mode", "action_fingerprint"],
    "additionalProperties": True,
    "properties": {
        "schema": {"const": "secruna.decision/v1"},
        "decision": decision,
        "enforced": {"type": "boolean"},
        "mode": {"enum": ["observe", "enforce"],
                 "description": "Effective mode of the element that produced 'decision'."},
        "route": route,
        "ask": ask_resolved,
        "skip_native_prompt": {"type": "boolean"},
        "rule_id": qid,
        "reason": {"type": "string", "minLength": 1, "maxLength": 200},
        "agent_hint": {"type": "string", "minLength": 1, "maxLength": 200,
                       "description": "The deciding rule's agent_hint, appended to the BLOCKED message."},
        "would": outcome,
        "matched_rules": {
            "type": "array", "maxItems": 256,
            "items": {"type": "object", "required": ["rule_id", "layer", "decision", "status"],
                      "additionalProperties": True,
                      "properties": {
                          "rule_id": qid,
                          "layer": {"enum": ["builtin", "org", "team", "repo", "user", "system"]},
                          "decision": {"type": "string", "maxLength": 64,
                                       "description": "auto, ask(self), ask(approvers:<g>), "
                                                      "ask(approvers:<g>,two_person) or blocked."},
                          "mode": {"enum": ["observe", "enforce"]},
                          "status": {"enum": ["applied", "shadowed", "relaxed", "rejected_relaxation",
                                              "observe_only"]},
                          "relaxed_by": qid,
                      }},
        },
        "exception_id": {"type": "string", "maxLength": 64},
        "default_used": {"type": "string", "maxLength": 128},
        "unattended_transform": {"type": "boolean",
                                 "description": "True when an ask(self) result was turned into blocked (PR-5)."},
        "policy_hash": sha,
        "bundle_version": {"type": "integer", "minimum": 1},
        "session_mode": {"enum": ["interactive", "unattended"]},
        "action_fingerprint": sha,
        "compile_notes": {"type": "array", "maxItems": 32, "items": {"type": "string", "maxLength": 256}},
    },
    "allOf": [
        {"if": {"properties": {"decision": {"const": "ask"}}}, "then": {"required": ["route"]}},
        {"if": {"properties": {"route": {"pattern": "^approvers:"}}, "required": ["route"]},
         "then": {"required": ["ask"]}},
    ],
}

if __name__ == "__main__":
    (OUT / "policy-v1.schema.json").write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    (OUT / "decision-v1.schema.json").write_text(json.dumps(decision_schema, indent=2) + "\n", encoding="utf-8")
    print("written")
