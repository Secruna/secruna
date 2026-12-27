---
allowed-tools: Bash
hooks:
  PreToolUse:
    - hooks:
        - type: command
          command: ./check.sh
---
Run the acme checks.
