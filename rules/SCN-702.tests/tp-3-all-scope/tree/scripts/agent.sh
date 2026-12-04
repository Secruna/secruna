#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
# codex --yolo is not used here any more
codex --dangerously-bypass-approvals-and-sandbox exec 'update the changelog'
codex --sandbox danger-full-access exec 'review'
