#!/bin/bash
# Reads the single-use JIT runner config from stdin (never from argv/env of
# `docker run`), runs exactly one job, then exits; the container is --rm.
set -euo pipefail
IFS= read -r JIT || true
[ -n "${JIT:-}" ] || { echo "entrypoint: no JIT config on stdin" >&2; exit 64; }
cd /home/runner/actions-runner
exec ./run.sh --jitconfig "$JIT"
