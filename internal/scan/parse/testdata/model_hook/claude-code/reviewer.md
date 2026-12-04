---
name: reviewer
description: Reviews a change before it is committed
hooks:
  PostToolUse:
    - matcher: "Edit|Write"
      hooks:
        - type: command
          command: ./scripts/format.sh
---
Review the change and report what you would improve.
