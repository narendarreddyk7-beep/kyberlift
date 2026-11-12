#!/usr/bin/env bash
# End-to-end Kyberlift demo on a scratch copy of a bundled fixture:
#   scan -> CBOM -> risk report -> usage graph -> migration plan -> reviewed patch -> verification -> evidence
#
# Usage: scripts/demo.sh [output-directory]      (default: ./demo-output, replaced on each run)
#
# Nothing in the repository is modified. Every step uses the local CLI; no network access,
# no AI provider and no GitHub credentials are needed. Exit status is 0 only if verification PASSED.
set -euo pipefail
cd "$(dirname "$0")/.."
KL="$PWD/.venv/bin/kyberlift"
[ -x "$KL" ] || { echo "Run 'make setup' first." >&2; exit 2; }

OUT="$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "${1:-demo-output}")"
case "$OUT" in "$PWD"|"/"|"$HOME") echo "Refusing to use $OUT as the output directory." >&2; exit 2;; esac
rm -rf "$OUT"
mkdir -p "$OUT"
cp -R examples/go/classical-tls "$OUT/repo"
step() { printf '\n== %s\n' "$1"; }

step "1. Scan (findings: $OUT/findings.json)"
"$KL" scan "$OUT/repo" --format json --output "$OUT/findings.json" --exit-zero
python3 - "$OUT/findings.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
for f in r["findings"]:
    print(f"  {f['file_path']}:{f['start_line']}  {f['source_evidence']['rule_id']}  {f['algorithm']}  risk={f['risk_level']}")
PY

step "2. CycloneDX 1.7 CBOM, validated against the bundled schema ($OUT/cbom.cdx.json)"
"$KL" cbom --from-findings "$OUT/findings.json" --output "$OUT/cbom.cdx.json"

step "3. Risk report with an example context ($OUT/report.md)"
"$KL" report --from-findings "$OUT/findings.json" --context examples/context.example.json --format markdown --output "$OUT/report.md"
grep -E "^Context:" "$OUT/report.md" || true

step "4. Usage graph ($OUT/graph.json)"
"$KL" graph --from-findings "$OUT/findings.json" --output "$OUT/graph.json"

step "5. Migration plan ($OUT/plan.json)"
"$KL" plan "$OUT/repo" --format json > "$OUT/plan.json"
PLAN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["plan_id"])' "$OUT/plan.json")"
echo "  plan id: $PLAN (a person approves this exact plan in the next step)"

step "6. Patch, approved by plan id ($OUT/patch/)"
"$KL" patch "$OUT/repo" --recipe go-tls-pq-readiness --output-dir "$OUT/patch" --approve-plan "$PLAN" > "$OUT/patch-summary.txt"
ls "$OUT/patch"

step "7. Verification: baseline and patched builds and tests, handshake checks ($OUT/evidence.json)"
status=0
"$KL" verify "$OUT/repo" --patch-dir "$OUT/patch" --output "$OUT/evidence.json" || status=$?

step "Result"
python3 - "$OUT/evidence.json" <<'PY'
import json, sys
e = json.load(open(sys.argv[1]))
print(f"  verification status: {e.get('status')}")
PY
echo "  all artifacts: $OUT"
echo "  next: review $OUT/patch, then open a pull request with 'kyberlift github pr' (needs a GitHub App, see docs/security/github-app.md)"
exit "$status"
