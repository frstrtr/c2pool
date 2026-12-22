#!/usr/bin/env bash
# Usage: ci/pr_scope.sh <base_sha> <unrelated_ere>
#
# Decides whether a pull request touches a lane. Prints "relevant=1" when at
# least one file changed between <base_sha> and HEAD does NOT match
# <unrelated_ere> (an extended regex over repo-relative paths), "relevant=0"
# when every changed file matches it. On any error (base not fetchable, empty
# diff) it prints "relevant=1": the lane runs.
#
# The checkout is shallow; only the base commit is fetched, and the diff reads
# the two trees directly.
set -u
base="${1:-}"
unrelated="${2:-}"
if [ -z "$base" ] || [ -z "$unrelated" ]; then
  echo "relevant=1"; exit 0
fi
if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
  git fetch --no-tags --depth=1 origin "$base" >/dev/null 2>&1 || { echo "relevant=1"; exit 0; }
fi
files="$(git diff --name-only "$base" HEAD 2>/dev/null)" || { echo "relevant=1"; exit 0; }
if [ -z "$files" ]; then
  echo "relevant=1"; exit 0
fi
if printf '%s\n' "$files" | grep -Evq -- "$unrelated"; then
  echo "relevant=1"
else
  echo "relevant=0"
fi
