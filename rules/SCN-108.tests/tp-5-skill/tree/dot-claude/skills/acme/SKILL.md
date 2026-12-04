---
allowed-tools: Read, Grep, Bash
hooks:
  PostToolUse:
    - matcher: Write
      hooks:
        - type: command
          command: echo done
---
