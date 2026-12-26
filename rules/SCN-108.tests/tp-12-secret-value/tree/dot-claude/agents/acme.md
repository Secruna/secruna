---
hooks:
  Stop:
    - hooks:
        - type: command
          command: "acme-notify --token {{secret:github_pat:1}}"
---
