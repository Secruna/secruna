#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
claude --permission-mode acceptEdits -p 'fix the tests'
codex --sandbox workspace-write exec 'format'
gemini -p 'summarise'
cursor-agent -p 'explain'
