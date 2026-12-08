#!/bin/sh
# Copyright 2026 ARNET IT Solutions
# SPDX-License-Identifier: Apache-2.0
#
# Pins the release rehearsal to the signing workflow of the current commit. GitHub reads a called
# workflow only under .github/workflows of a repository, so the tree tools/release-workflows of HEAD
# becomes a commit on the branch release-workflows of Secruna/secruna (its root is that tree), and
# .github/workflows/release-rehearsal.yml names that commit. Commit the changed file afterwards; job
# pin of the rehearsal refuses a pin whose tree differs from tools/release-workflows.
# Usage, from the repository root, with tools/release-workflows committed: tools/release-workflows/rehearsal-pin.sh
set -eu
remote=${REMOTE:-origin}
branch=release-workflows
file=.github/workflows/release-rehearsal.yml
tree=$(git rev-parse HEAD:tools/release-workflows)
parent=$(git ls-remote "$remote" "refs/heads/$branch" | cut -f1)
if [ -n "$parent" ] && git fetch -q --no-tags "$remote" "$parent" && [ "$(git rev-parse "$parent^{tree}")" = "$tree" ]; then
  pin=$parent
else
  set -- -m "ci(release): signing workflow of $(git rev-parse --short HEAD) for the rehearsal"
  if [ -n "$parent" ]; then set -- -p "$parent" "$@"; fi
  pin=$(git -c user.name=Secruna -c user.email=hello@secruna.com commit-tree "$tree" "$@")
  git push -q "$remote" "$pin:refs/heads/$branch"
fi
sed -i.bak -E "s#(uses: Secruna/secruna/\.github/workflows/build-sign\.yml@)[0-9a-f]{40}#\1$pin#" "$file"
rm -f "$file.bak"
grep -q "build-sign.yml@$pin " "$file"
echo "rehearsal pinned to $pin (tree $tree)"
