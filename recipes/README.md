# Migration recipes

Recipe definitions live in `packages/kyberlift/recipe_engine/definitions/*.json` so they ship
with the Python package. Each has a matching precondition checker in
`packages/kyberlift/recipe_engine/checks.py`; a recipe is only offered when every documented
precondition is satisfied.

| Recipe | Applies to | Change proposed |
|---|---|---|
| `go-tls-pq-readiness` | `tls.Config` with an explicit classical-only `CurvePreferences` list | add `tls.X25519MLKEM768`, keep the classical groups as fallback |
| `go-toolchain-pq-readiness` | default TLS groups in a module whose `go.mod` `go` line is below 1.24 | raise the `go` line to 1.24 |

List them with `kyberlift recipes`.
