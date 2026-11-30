# Roadmap / known gaps

Project documentation of what is and isn't built. See
[REQUIREMENTS.md](../REQUIREMENTS.md) for the full specification behind each
item.

## Implemented

- Console JSON API at `/api/v1`: session sign-in with the console password, CSRF, ETag /
  If-Match, viewer/admin roles, bearer tokens refused; overview, tools,
  identities, credential metadata, toolkits, requests, audit,
  stats, bundled docs and release notes, plus every console write and
  OAuth sign-in (`api/`)
- The console at `/app` (the only console since 1.0.0): Vite + React + TypeScript,
  types generated from the API schema, served by gatekeeper under a
  `script-src 'self'` + Trusted Types CSP, built in a Node-only Dockerfile
  stage, with its own CI job (`frontend/`). `/ui` paths redirect there
  (1.0.0); only the OAuth callbacks stay under `/ui/oauth/`, as the
  redirect URIs registered with Google and Microsoft
- Two-tier config (Tier 1 immutable / Tier 2 runtime-mutable)
- `docker` and `local` executors
- `http` executor — SSRF-safe, no redirects followed, credential-as-header
  injection, response size/field capping, external-data marking (`execute/http.rs`)
- `http` body fields from a file (`from_file`, 1.21.0) — a derived path under
  a Tier 1 `path_roots` root, regular files only, re-checked once opened,
  `max_file_bytes` before reading, a never-send name list; path and size in
  the audit, never content
- Strict tool definitions (1.21.0) — writes refuse fields nothing reads
- `path_roots` by proposal (1.22.0) — `admin.toolkit_update`, human-approved,
  existing directories only, refused while it would strand a tool
- Credential probe sends what the tools send (1.22.0), plus `cred_list`
  warnings for an `Authorization` header without `header_format`
- `truenas` executor — JSON-RPC 2.0 over WebSocket, RPC-method whitelist
  (`execute/truenas.rs`)
- `ssh` executor — reuses the `docker`/`local` binary+argv tool shape
  exactly (REQUIREMENTS.md §17), executed on a remote host over SSH;
  mandatory host-key pinning (`ssh_known_hosts`, no MITM-prone
  `known_hosts=None`), each argv element `shlex.quote`d before joining
  into the single command string SSH's exec channel requires
  (`execute/ssh.rs`). One toolkit = one host; no destinations support yet
  (see below).
- `microsoft` executor — Outlook mail over Microsoft Graph
  (`execute/microsoft.rs` + `scripts/microsoft/microsoft_api.py`): list
  messages, get message, list folders, send mail, whitelisted by
  action string per toolkit. The console signs in from
  `/app/credentials` (authorization code + PKCE against
  the `common` authority, so outlook.com/hotmail.com accounts work)
  and stores the refresh token and the granted scopes in the same
  `oauth2` credential kind the `google` executor uses.
- `opencode` executor — drives a headless opencode coding-agent server
  over its own HTTP API (`execute/opencode.rs`). Eight operations
  (`ask`/`run`/`fire`/`check`/`review_changes`/`abort`/`providers`/
  `health`), whitelisted by name per toolkit the way `truenas` whitelists
  RPC methods; one operation is a fixed multi-request workflow, so a task
  is one agent round trip rather than four. Reuses `execute/http.rs`'s
  SSRF check (resolved IP re-checked before *every* request), credential
  header injection, and JSON field capping. A `directory` parameter,
  checked against the toolkit's `path_roots`, becomes opencode's
  `x-opencode-directory` header — one toolkit therefore serves every
  project root listed there.
- `git` executor (1.14.0) — `push` of one `feat/*` branch from a
  repository listed in the toolkit's `repos:` to that repository's remote
  (`execute/git.rs`), fast-forward only; no force, delete or `main` exists
  in the module. The worker's checkout is only read (fetched into a
  throwaway bare repo), so its hooks and config never run; the token comes
  from the credential store as an env-config header. Output: old/new SHA
  and up to 20 pushed commits.
- `mcp` executor (1.34.0) — `tools/call` on one upstream MCP server over
  streamable HTTP (`execute/mcp.rs`), e.g. the FreeCAD/KiCad wrappers.
  Fixed endpoint (`base_url`) behind `allowed_cidrs`/`allowed_hosts`,
  tool-name allowlist `allowed_mcp_tools`, credential from the store as a
  header, one deadline, capped bodies, no redirects, output marked
  untrusted. Not yet: the legacy HTTP+SSE transport (a server that only
  offers `/sse` needs a streamable-HTTP front), server-initiated requests
  (sampling, elicitation) and `tools/list` passthrough.
- `kuma` executor (1.12.0) — Uptime Kuma monitors over Socket.IO
  (`execute/kuma.rs`), the only interface Kuma offers for them. Four
  operations, whitelisted by name per toolkit: `monitor_list` (projected
  fields only, no secrets), `monitor_add_http` (type, method and
  notifications fixed; name, URL, interval 30–3600 s and accepted status
  from a fixed set), `monitor_pause`/`monitor_resume` (one monitor
  by numeric ID; since 1.33.0 hand-made ones too), `monitor_edit`
  (1.32.0; any monitor, only `notificationIDList` = toolkit
  `kuma_notification_ids` and `maxretries`), `monitor_delete` (1.33.0; one
  non-group monitor by numeric ID, tools must be `write_external`). No bulk
  operation, and no change to a notification or settings object, exists in
  the module. Login is a `basic`
  credential in the store; the target check is `execute/http.rs`'s.
- `agent` executor — a mailbox between gatekeeper identities
  (`execute/agent.rs`, `messages.rs`). `agent.send_message` addresses
  another identity, `agent.read_messages` collects the caller's own and
  marks them read. Deliberately a **mailbox, not a push**: MCP gives a
  server no way to hand a running client an unsolicited payload, and the
  one notification a client acts on (`tools/list_changed`) carries none by
  design — so delivery is on the recipient's next call, without any
  client-side change. The sender is the authenticated identity and the
  mailbox is the calling one; neither is a parameter, and `catalog.rs`
  refuses a tool definition that declares them. Messages sit in plaintext
  in `mailbox_path` (known credential values scrubbed on the way in);
  `read_messages` output is marked `external_untrusted` (FR-8.12).
- Credential store — write-only, encrypted at rest (`credentials.rs`).
  Kinds: `api_key_header`, `bearer`, `basic`, `ws_api_key`, `url_path`,
  `url_query`, `docker_tls`, `ssh_private_key`
- Destinations — a `docker`/`http`/`truenas` toolkit may declare several
  named targets (e.g. two Docker hosts); tools expand at catalog-load time
  into destination-qualified, independently-grantable IDs
  (`docker.compose_up@nas1`) — REQUIREMENTS.md FR-8.3g-j (`tier1.rs`,
  `catalog.rs`)
- Toolkit reference — one copy-pasteable toolkit block per executor at
  `/app/toolkits/reference` (`toolkit_reference.rs`). The per-service
  Integrations library (`integrations.py`, `/app/tools/integrations`,
  `gatekeeper integration`) was removed in 1.4.0.
- `write_external` category — distinct rate-limit bucket, agent-facing
  "cannot be undone" warning, requires an explicit grant
- **Live catalog change notification (FR-1.5)** — `/mcp` advertises
  `tools.listChanged: true` and sends `notifications/tools/list_changed` to
  every connected session whenever a write changes what an agent may call
  (tool create/update/enable/disable/delete, grant and role changes, a
  deployed toolkit proposal, a SIGHUP reload). Both protocol eras are
  served: a `subscriptions/listen` stream at 2026-07-28+, the standalone
  `GET /mcp` SSE stream before it (`mcp/notifier.rs`)

- **Release-bound artifacts (`artifact` executor, 0.50.0)** — fixed
  repository paths built into the image and bound to the release commit.
  They are listed, read and checksummed over MCP, downloadable over
  authenticated HTTP, and transferable into a Tier 1 `handover_dir` with
  sha256 verification. The GitHub release carries the same manifest. No
  sources are declared since 0.52.0, when the Hermes recovery adapter (the
  only artifact) was removed.

- **One implementation, in Rust** (1.13.0, 1.17.0). The image runs the
  Rust crate in `rust/` since 1.13.0; the Python package it was ported
  from was removed in 1.17.0, its parity checks replaced by frozen
  fixtures of its output. Only the vendored Google and Microsoft CLI
  scripts (`scripts/`) are still Python.

## Not implemented (by design or not yet)

- **A browser smoke test of the console in CI.** The console migration is
  finished (JSON API 0.53.0, SPA 0.54.0, writes 0.55.0, request decisions
  0.56.0, parity 0.57.0, cutover 1.0.0), and vitest covers the pages, but a
  Playwright run against the built image is not in CI yet.

- **Artifact transfers as another user (`run_as`) and older artifact
  versions.** A transfer writes as the Gatekeeper process user. An image
  serves only its own release's artifacts.

- **Session recovery or continuation, by design (removed in 0.52.0).**
  Gatekeeper never wakes, continues or re-prompts an agent session. The
  recovery supervisor (0.48.0–0.51.0), its rescue and decision providers,
  `/recovery/*` and the Hermes recovery adapter were removed: deployments
  run unchanged official Hermes images, whose native orchestration already
  handles worker result → wake → check → targeted follow-up. Not to be
  rebuilt as a replacement supervisor.

- **Pushing a message into an agent's *running* session.** Not a gap in the
  mailbox above — a protocol limit. An MCP client does not listen for
  arbitrary server-initiated payloads; the only notification a client like
  Hermes acts on is `notifications/tools/list_changed`, and it carries no
  payload by design (see `mcp/notifier.rs`). So the earliest a message can
  reach agent B is B's next tool call, and `agent.read_messages` is that
  call. Closing this would mean changing the *client*, not gatekeeper — an
  out-of-band channel (a webhook into the agent's host, a session-side
  poller) rather than anything the MCP surface can offer. Deliberately not
  faked: a "notify" that only fires when the recipient happens to call
  something anyway is the mailbox with a misleading name.
- **Nested `params_template` values — done (1.23.0).** A `truenas` tool's
  `params` value may be an object or array whose leaf strings are
  templates, and a leaf that is exactly `{param}` of an integer or boolean
  parameter is sent as a number or boolean (`validate.rs`'s
  `build_rpc_call`). `zfs.snapshot.create`'s `{dataset, name, recursive}`
  and `pool.dataset.unlock`'s `datasets: [{name, passphrase}]` can be
  written now.
- **Secret parameters on other executors.** `secret: true` (1.23.0) is
  accepted on `truenas` tools, where the value travels in the RPC body,
  and since 1.25.0 on a `file` write's content. On `docker`/`local`/`ssh`
  it would have to reach the process on stdin, never in argv (1.25.0's
  `stdin` is fixed text, not a template); on `http` it would need the same
  care in the body and never in the path or query. Not built until a tool
  needs it.
- **OAuth2 — done for Google Workspace (0.38.0).** The `google` executor
  runs `google_api.py` as a local subprocess, materializes an `oauth2`
  credential bundle (client_id/client_secret/refresh_token, plus the
  scopes the grant covers) to a per-call tempfile, and parses JSON
  output. Starter tools cover Gmail, Calendar and Drive; the bundled
  `google_api.py` also dispatches `contacts`, `sheets` and `docs`, which a
  toolkit may whitelist as action strings although no starter tool ships
  for them. The refresh token is obtained in the console since 0.46.0
  (started from `/app/credentials` since 1.0.0; the callback is still
  `/ui/oauth/google/callback`), so no
  setup script outside gatekeeper handles it. Microsoft went the other way
  (0.46.3): its own `microsoft` executor and its own consent routes, a
  sibling of the Google pair rather than a toolkit on it, because the
  Google routes' endpoints and scope prefix are constants rather than
  configuration — the shared parts are factored into
  `ui._oauth_authorize`/`_oauth_callback` (see "Implemented" above).
- **`ssh` destinations** — a `docker`/`http`/`truenas`/`opencode` toolkit
  can declare several named destinations (see below); `ssh` toolkits can't
  yet (`tier1.rs` rejects a `destinations:` list on an `ssh` toolkit) — one
  toolkit per host for now, add another toolkit for a second host.
- **The opencode request paths track an external API.** They live in one
  table (`execute/opencode.rs`'s `_EP`) precisely so a future opencode
  release that moves an endpoint is a one-line change rather than a hunt
  through eight workflows. The response *readers* are deliberately
  tolerant for the same reason: several field names are accepted for each
  value, and an operation whose summary came back empty attaches the raw
  (capped) payload instead, so an upstream rename costs a less tidy answer
  and is visible in the response — never a silently empty one.
- **`git` pushes, nothing else.** No fetch or pull into the worker's
  checkout, no tags, no pull request: `gkrepo.push` is the one write, and
  opening a PR stays an `http` tool against the GitHub API. The remote's
  address is not checked against `allowed_cidrs` the way `http`'s is —
  git does its own lookup — which is why `remote` is a fixed Tier 1 URL,
  https only, with redirects off.
- **Kuma's next auth line is not supported yet.** The executor logs in
  with Kuma's socket `login` event (1.23 and 2.0). Kuma's development
  branch moves sign-in to an HTTP session cookie; once that ships, the
  login half of `execute/kuma.rs` needs a second path. A Kuma account
  with 2FA cannot be used at all (there is nobody to type the code).
- **No opencode session listing.** `check`/`review_changes`/`abort` all
  take a session id an agent got from `ask`/`run`/`fire`; there is no
  "list every session on this server" operation, which would hand one
  identity a view of work started under another.
- **TrueNAS SCRAM-SHA-512 mutual auth** — API-key auth
  (`auth.login_with_api_key`) is implemented and is the baseline; SCRAM is
  TrueNAS 26's preferred alternative and is a follow-up, not a blocker.
- **Persistent/pooled TrueNAS WebSocket connections** — each call currently
  opens its own connection, authenticates, sends one request, and closes.
  Simpler and correct for infrequent management calls; a pooled/reconnecting
  connection manager is a valid later optimization that would not change the
  tool definition contract (method + params).
- **Retention for decided proposals** — `pending.yaml` and
  `toolkit_proposals.yaml` keep every approved/rejected/stale/deployed item
  forever (466 on one deployment as of 0.47.4). Page loads no longer pay for
  that (0.47.3 caches the parse, shows the requests archive on
  demand), but every propose/decide still re-parses and rewrites the whole
  file — ~170 ms at that size, growing linearly. Moving items decided more
  than N days ago into a separate history file would cap it. Deferred: years
  from mattering at current growth, and the decisions are already in the
  audit log, so the open questions are where the archive view reads from
  and when the move runs. Revisit when approving a request feels slow.
- **API versioning** — MCP is the only interface; no separate HTTP API for
  tools.
- **Per-destination `allowed_cidrs`/`allowed_methods`/`allowed_path_prefixes`** —
  an `http` toolkit's SSRF/target restrictions (FR-8.9/8.15) are still
  toolkit-wide, shared across every destination it declares (`tier1.rs`'s
  `Destination` carries only the connection target, not the toolkit's other
  boundaries — FR-4.9). Doesn't let a call to one destination reach another
  (the target itself stays fixed per destination, FR-8.3i), but the CIDR
  allowlist a single destination's SSRF check accepts is wider than
  strictly necessary when destinations sit on different subnets. Narrowing
  this per destination is a deliberate follow-up, not done here to avoid
  widening `Destination`'s scope past "where," not "what," in the same
  pass that introduced it.
- **`Toolkit`/`Destination` as a tagged union per executor** — both remain
  flat dataclasses carrying every executor's fields at once (docker/http/
  truenas/ssh), relying on convention (irrelevant fields stay `None`/default)
  rather than the type system to keep e.g. a `docker` toolkit from also
  setting `base_url`. A `Toolkit.target: DockerTarget | HttpTarget |
  TruenasTarget` redesign would make that class of mistake unrepresentable,
  but touches every executor's call sites — a larger, riskier change than
  fits alongside a feature addition; a candidate for its own pass.
