#!/usr/bin/env bash
# End-to-end demo on a scratch copy of a bundled fixture: scan -> plan -> patch -> verify.
# Nothing in the repository is modified; everything is written under a temporary directory.
set -euo pipefail
cd "$(dirname "$0")/.."
KL=.venv/bin/kyberlift
WORK="$(mktemp -d)"
cp -R examples/go/classical-tls "$WORK/repo"
PLAN="$($KL plan "$WORK/repo" --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["plan_id"])')"
echo "plan $PLAN (review it with: $KL plan $WORK/repo)"
$KL patch "$WORK/repo" --recipe go-tls-pq-readiness --output-dir "$WORK/patch" --approve-plan "$PLAN" > "$WORK/patch.txt"
status=0
$KL verify "$WORK/repo" --patch-dir "$WORK/patch" --output "$WORK/evidence.json" || status=$?
echo "patch files and evidence report: $WORK"
exit "$status"
