# ARTEX Sandbox MVP (`docker-compose.sandbox.yml`)

The sandbox overlay separates the privileged **panel** (`artex`, holding
PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json`, and LLM keys)
from disposable per-task **worker** containers (`artex-worker:local`).

## Components

1. **`artex` (panel)**: API, UI, DB-only tools (`report_finding`, `insert_assets`,
   `record_fact`). Never mounts `/var/run/docker.sock` and never executes agent
   commands locally when `ARTEX_SANDBOX=required` (default).
2. **`artex-runner` (`:8789` on internal `runner-net`)**: The **only** service
   mounting `/var/run/docker.sock`. Requires `Authorization: Bearer $ARTEX_RUNNER_TOKEN`
   on every endpoint including `GET /v1/health`. Creates and tracks one worker +
   one egress proxy per task by Docker label (`artex.task=<id>`).
3. **`artex-worker-<id>` (`artex-worker:local`)**: Runs as `10001:10001`,
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
   `--pids-limit 512`, `--memory 2g`, `--cpus 2`, bounded `tmpfs` on `/tmp` and
   `/home/exec`, mounted **only** with `/app/data/tasks/<id>:/workspace:rw`,
   attached **only** to the per-task `internal: true` network `artex-task-<id>`,
   and its resolver (`HostConfig.Dns`) points at the egress proxy's address on
   that network, so `dig`, `host`, `nslookup` and `nmap` answer for in-scope
   names instead of failing on a network with no upstream DNS.
4. **`artex-egress-<id>` (`artex-egress-proxy:local`)**: Attached to
   `artex-task-<id>` and `egress-net`. Enforces the task's domain suffix and CIDR
   allowlists (deny by default, blocking RFC1918, loopback, link-local, metadata
   endpoints `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`,
   and IPv6 unless explicitly in `ARTEX_SCOPE_CIDRS`) on both HTTP/HTTPS CONNECT
   (`:3128`) and SOCKS5 (`:1080`) with DNS pinning (no rebinding window). Also
   serves the worker's resolver on `:53` (UDP and TCP): a name the policy allows
   resolves to the address the proxy will dial, and every other name is
   NXDOMAIN, so the resolver cannot reach anything the proxy would refuse. No
   host port is published for `:53`; it is reachable only from the task network.
   Logs one JSON line per connection (and per resolver answer) to
   `/app/data/egress-audit/<id>/egress.jsonl` and stdout.
   The allowlist is reloaded in place from `/app/data/egress-audit/<id>/scope.json`
   (see **Live scope reload** below), so an operator approval reaches a running
   task without recreating the proxy or restarting the task's worker.

### Live scope reload

The runner writes the task's effective scope to
`/app/data/egress-audit/<id>/scope.json` at `ensureTask` and again on every scope
change:

```json
{"task_id":"<id>","domains":["example.com"],"cidrs":["203.0.113.7/32"],"updated":"..."}
```

`artex-egress-<id>` mounts that directory at `/audit` (the same mount that holds
`egress.jsonl`) and re-reads `scope.json` every
`ARTEX_SCOPE_RELOAD_MS` (default 2000 ms, `ARTEX_SCOPE_FILE` overrides the path).
A reload swaps the `sandbox.EgressPolicy` behind a mutex that the CONNECT and the
SOCKS5 handler and the resolver take, so the change takes effect on the next
connection, and on the next DNS query, with no container recreate and no lost
task context.

- `ARTEX_SCOPE_DOMAINS` / `ARTEX_SCOPE_CIDRS` remain the **initial** scope, so a
  container created before this file existed behaves exactly as before.
- Default-deny is unchanged: a reload can adopt exactly the approved entries and
  never widens past them.
- A missing, empty, foreign (wrong `task_id`) or invalid file (bad JSON, object
  with neither `domains` nor `cidrs`, unparseable CIDR) leaves the policy in
  force; it is never read as "no scope". An explicitly empty `domains`/`cidrs`
  pair is a real scope and denies everything (that is how an approval is
  removed).
- The file lives in the proxy-only audit directory, which is never mounted into
  the worker: a worker-writable scope file would let a sandboxed task grant
  itself egress. If the file cannot be written, the runner falls back to the old
  behaviour and recreates the proxy so the new scope still reaches it.

## Running with the sandbox

The runner, worker and proxy are part of `docker-compose.yml` and
`docker-compose.ghcr.yml`. `install.sh` and `update.sh` generate
`ARTEX_RUNNER_TOKEN` and build the three images:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, from a source checkout (put `ARTEX_RUNNER_TOKEN` in `.env` once):

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

From the published images:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` is kept as a compatibility overlay; it is no longer
required.

## Breaking change: `ARTEX_SANDBOX=required` by default

Starting with this release, `ARTEX_SANDBOX` defaults to **`required`**. If
`artex-runner` is unavailable, ARTEX refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ARTEX_SANDBOX=off
```

## Security Hardening Notes

- **Tamper-proof egress audit log**: `artex-egress-<id>` writes JSONL connection logs to a proxy-only bind mount (`/app/data/egress-audit/<id>/egress.jsonl`, mounted at `/audit:rw` inside the proxy) and stdout. The worker container only mounts `/app/data/tasks/<id>:/workspace:rw` and cannot read, truncate, or forge the egress audit log.
- **Kernel-backed kill-switch (no agent-writable state)**: `artex-worker-<id>` runs `/usr/local/bin/artex-exec-wrap --init` as PID 1 (reaping all orphaned children). On `POST /v1/tasks/{id}/kill`, `artex-runner` executes `/usr/local/bin/artex-exec-wrap --kill-uid 10001` as uid `10001` (preserving `--cap-drop ALL`) scanning `/proc` directly (defeating `setsid`, `nohup`, nested double-forked daemons, `trap '' TERM`, and `/tmp` tampering), verifies zero non-PID-1 uid-10001 processes remain, and falls back to force-removing the worker container if any check fails.
- **Browser & `WebFetch` containment**: In `ARTEX_SANDBOX=required` mode, local stdio MCP servers (including the default private browser MCP) are skipped on the panel; `WebFetch` enforces the task's `sandbox.EgressPolicy` on every URL, redirect hop, and pinned dial (with direct retry disabled); and the opt-in panel-hosted shared browser MCP is only attached when `target_gate` is enabled or an explicit egress proxy is configured, with every browser navigation URL gated against the task's `sandbox.EgressPolicy` (execution containment + scope-gated panel fetch/browser; full subresource browser network isolation requires running the shared browser behind `egress-guard` in `EGRESS_MODE=enforce`).

- **No scope drift (`approved_by_operator`)**: An explicit `task_scope` row (domain, CIDR, ip) grants sandbox egress to Bash, `WebFetch`, and the shared browser only when `approved_by_operator = true`, set exclusively via the operator API/UI. Agent-added (`add_task_scope`), auto-added (`insert_assets`), and expanded rows are coverage-only (`approved_by_operator = false`). **Company rows are the exception: the company declaration is the approval.** A task scoped to a company (any `task_scope` row of `kind = 'company'`) gets that company's `company_scope` rules frozen into `task_scope_egress` when the task starts, and those frozen rows are what the egress proxy reads. The freeze happens once per task, so a later `company_scope` write (including `add_company_scope`) cannot widen a task that already started; only an explicit operator re-approval (`AddOperatorScope`) refreshes it. Tasks with no approved scope and no company deny all egress by default.

### Operator Scope Writers & Archive Restore Semantics

| Write path | Sets `approved_by_operator` | Notes |
|---|---|---|
| `POST /api/tasks` (`TaskCreateOptions.CompanyIDs`, operator API) | `true` | Operator-selected companies at task creation |
| `POST /api/tasks/{id}/scope` (`AddOperatorScope`) | `true` | Operator API/UI; promotes existing unapproved coverage row if present |
| `POST /api/tasks/{id}/retarget` (`db.RetargetTask`) | `true` | Operator retarget to a newly provisioned target host |
| `add_task_scope` (`AddAgentScope`) | `false` | Agent coverage-only (even if `source="manual"` is passed) |
| `insert_assets` (`AddAutoScope`) | `false` | Auto-discovered coverage-only |
| `spawn_task` (`CompanyScopeByAgent: true`) | `false` | Agent-spawned subtask company links still grant the company's declared `company_scope` (frozen once at task start), because the company declaration is the approval; the row itself stays unapproved |
| Archive restore (`restoreTaskScopes`) | preserved (`false` if absent) | Post-0023 archives preserve `approved_by_operator`; legacy pre-0023 archives default to `false` (fail-closed — operators must re-approve scope rows before sandbox egress is granted) |

### Target-Gate Approval vs. Worker Egress (MVP Behavior)

In `ARTEX_SANDBOX=required` mode, **target-gate approval only clears the tool-call approval gate; worker egress (as well as sandbox `WebFetch` and shared-browser navigation) still requires an in-scope domain or CIDR: an operator-approved Task Scope entry (`POST /api/tasks/{id}/scope`), a company declaration frozen at task start, or a task allow rule.**

This behavior is surfaced explicitly rather than failing silently:
- Approving a pending target-gate request via `POST /api/intercept/pending/{id}/decide` or `POST /api/intercept/pending/batch-decide` includes `sandbox_egress_note` in the JSON response when `ARTEX_SANDBOX=required`.
- Every sandbox egress denial from the per-task proxy (`HTTP 403`), `WebFetch`, and the shared browser states verbatim that target-gate approval only clears the tool gate and directs the operator to approve the target in Task Scope.

### Upgrade Notes (Migration `0023`)

- Migration `0023_task_scope_operator_approval.sql` adds `task_scope.approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE` and backfills `approved_by_operator = TRUE` for all existing `source = 'manual'` rows so upgraded operator-scoped tasks retain sandbox egress immediately.
- Goal-derived/agent scopes (`source = 'agent'`, created via `add_task_scope`) and auto-discovered scopes (`source = 'auto'`, created via `insert_assets`) remain `approved_by_operator = FALSE` (coverage-only) and **must be re-approved once via the Task Scope UI (`POST /api/tasks/{id}/scope`)** if sandbox egress is required for those hosts.