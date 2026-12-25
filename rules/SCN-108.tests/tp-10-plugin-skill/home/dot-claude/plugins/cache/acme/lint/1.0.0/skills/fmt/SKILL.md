---
name: fmt
description: Format the files that changed.
allowed-tools: Read, Bash
hooks:
  PostToolUse:
    - hooks:
        - type: command
          command: fmt-all
---

Format the files that changed.
