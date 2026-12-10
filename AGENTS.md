# AGENTS.md — sov-agent

Stateless multi-family model execution broker, `bwrap` workspace sandbox, lane policy enforcer, and attestation ledger for SovWorks Gen 5.1.

## Rule-to-Enforcer Table
| Rule | Deterministic Enforcer |
|---|---|
| Strict typing (`0` errors) | `pyright sov_agent_lite` |
| Lint & formatting | `ruff check sov_agent_lite tests` |
| Module import boundaries (leaf modules cannot import `router`/`server`) | `tach check` (`tach.toml`) |
| Dead-code detection | `vulture sov_agent_lite --min-confidence 80` |
| Hard LOC caps (`<=3000` src, `<=1500` test, `<=500`/file, authoritative in `sov-program.toml`) | `python3 -W error -m sov_qa.policy size-gate` |
| AST test integrity & red-then-green | `python3 -W error -m sov_qa.test_gate` + `sov_qa.red_green` |
| Staging gate before production deploy | `/usr/local/sbin/sov-deploy --staging` + `/usr/local/sbin/sov-verify-staging` |
| Policy, attestation, and sandbox tests | `python3 -W error -m unittest discover -s tests -v` |

## Runtime Environment
- `SOV_MIRROR_REFRESH_CMD` (optional): operator-configured command invoked (with per-mirror lock + 10s debounce) when a requested git ref is missing from the local bare mirror.
- Caller PO MCP gating: `agile_mcp_role: "po"` requires `"allow_po_mcp": true` in server-side `caller_policies` and restricts lane selection to lanes with `"po"` in `allowed_roles`; `human` and `admin` remain forbidden.

