---
name: vault
description: Reads the Acme vault settings.
tools: Read
acme_ref_01: "{{secret:anthropic_key:1}}"
acme_ref_02: "{{secret:aws_access_key_id:1}}"
acme_ref_03: "{{secret:azure_client_secret:1}}"
acme_ref_04: "https://alice.test:{{secret:basic_auth_url:1}}@mcp.example.com/"
acme_ref_05: "Bearer {{secret:bearer_literal:1}}"
acme_ref_06: "{{secret:github_pat:1}}"
acme_ref_07: "{{secret:github_token:1}}"
acme_ref_08: "{{secret:gitlab_token:1}}"
acme_ref_09: "{{secret:google_api_key:1}}"
signing_key: "{{secret:high_entropy:1}}"
acme_ref_11: "{{secret:jwt:1}}"
acme_ref_12: "{{secret:npm_token:1}}"
acme_ref_19: "{{secret:high_entropy:11}}"
acme_ref_13: "{{secret:openai_key:1}}"
password: "{{secret:password_pair:1}}"
acme_ref_15: "{{secret:private_key_pem:1}}"
acme_ref_16: "{{secret:secruna_token:1}}"
acme_ref_17: "{{secret:slack_token:1}}"
acme_ref_18: "{{secret:slack_webhook:1}}"
---

Summarise the vault settings.
