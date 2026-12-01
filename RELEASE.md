## 1.36.0

New `http` body source `from_url`: gatekeeper fetches a file itself, under Tier 1 fetch rules, and sends it on -- large files reach a target API without passing through the agent as base64. New per-tool `response_fields`. Draft tool `gitea.file_fetch_feat` (`docs/drafts/gitea_file_fetch_feat.yaml`).

### Added

- **Body field `{from_url: '{url}', sha256: '{sha256}', encoding: base64}`.** `execute::url_fetch` fetches the URL just before the request is sent and puts the bytes, base64-encoded, into the body. `from_url` (required) and `sha256` (optional) must each be the single placeholder of a declared string parameter; a tool with one cannot be category `read`, cannot use `raw_param`, and a `verify.body` cannot carry one.
- **Tier 1 toolkit fields `fetch_allowed_cidrs`, `fetch_allowed_hosts`, `fetch_max_bytes`** (`http` only). Both lists empty (the default) = this toolkit may not fetch; a tool with `from_url` on such a toolkit does not load. An address literal must be inside `fetch_allowed_cidrs`; a hostname must be in `fetch_allowed_hosts` (exact) and every address it resolves to must be inside `fetch_allowed_cidrs` or public. `fetch_max_bytes` defaults to 25 MiB, ceiling 64 MiB.
- **Fetch rules, not configurable.** `http`/`https` only, no userinfo, no control characters, at most 2048 characters. Loopback, link-local (every cloud metadata endpoint included), unspecified, multicast, broadcast, `0/8` and the known metadata addresses outside link-local (Alibaba, Oracle, AWS IPv6; IPv4-mapped forms included) are refused whatever the lists say. DNS rebinding: every answer is checked and the connection goes to the checked address, with no second lookup. At most 3 redirects, each re-checked by the same rules (a hop to a disallowed host is a denial). No credential, cookie or toolkit header is sent: only `Host`, `Accept`, `Accept-Encoding: identity`, `User-Agent`; a non-identity `Content-Encoding` is refused. Streaming read with a hard byte cap and one 60 s deadline. If `sha256` is given, a mismatch is a denial and nothing is sent to the target.
- **Audit and answer.** The audit record gets `fetched: [{host, bytes, sha256}]`. The URL's path and query never appear (they can carry a signed token), and the content never does. Denial texts name the host at most.
- **Tool field `response_fields: [commit.sha, files.0.size, ...]`** (`http`). A 2xx JSON answer is cut down to exactly these dotted scalar paths; an object leaf is withheld, an answer that does not parse is withheld entirely. With a `from_url` body the answer also carries `fetched`. Excludes `output_tail_lines`. This keeps Gitea's FilesResponse, which echoes the uploaded file as base64, away from the agent.
- **Response head timeout for fetched bodies.** A request whose body carries fetched content waits for the response head up to the tool's own `timeout_seconds` instead of the short default, since the target (Gitea committing a large file) answers only when done.

### Fixed

- **CI `npm audit` gate.** `frontend/package-lock.json` pins `react-router` 7.18.7 and the dev-only `cross-spawn` 7.1.2 (same lockfile-only change as the 1.35.0 branch).

## 1.33.0

New bounded `kuma` operation `monitor_delete`; `monitor_pause`/`monitor_resume` now work on any existing monitor, hand-made ones included.

### Added

- **`kuma` operation `monitor_delete`.** Deletes exactly one existing monitor, named by its numeric `monitor_id` (the only parameter a tool may declare; `^[0-9]+$`, at least 1 -- a list, range or wildcard is refused as `param_invalid` before a socket is opened). The executor reads the monitor with `getMonitor` first: a missing one fails with `Monitor <id> does not exist.`, a `group` monitor is refused (`tier1_violation`) because deleting a group would also delete or rewire its children; in both cases nothing is sent. Otherwise it sends `deleteMonitor` with the bare ID -- Kuma 2.x reads the missing `deleteChildren` as false. `deleteMonitor` counts as a write event, so a timeout after it is `unknown`. A tool for it must be category `write_external` (catalog check): it needs an explicit grant, is never co-granted by a category rule, and `admin.tool_enable` always queues it for a human at `/app/requests`. New example tool `kuma.monitor_delete` (disabled, `write_external`) and `monitor_delete` in the example toolkit's `allowed_kuma_operations`.

### Changed

- **`monitor_pause`/`monitor_resume` no longer require the managed marker.** Until 1.32.2 they refused any monitor whose description did not start with `Managed by gatekeeper`. They now pause/resume exactly one existing monitor by its numeric ID, like `monitor_edit`. `monitor_list` still reports `managed`. The tools stay category `write`.

## 1.32.2

`kuma` calls no longer hang for the whole timeout against Uptime Kuma 2.x: the executor waits for Kuma's `loginRequired`/`autoLogin` before logging in, and an unanswered login fails after 10s with its own message.

### Fixed

- **Login race with Uptime Kuma 2.x.** Kuma 2.x registers its socket `login` handler only after an awaited database read in its connection handler, while socket.io has already acknowledged the connect. The executor sent `login` right after that ack, so on 2.x the event was dropped without an ack and every `kuma` call ran into `Timeout of 30s exceeded.` After the connect the executor now waits up to 5s for Kuma's readiness event: on `loginRequired` it logs in, on `autoLogin` (auth disabled) it skips the login, and if neither comes -- Kuma 1.x never sends `loginRequired` -- it logs in anyway, as before.
- **The login has its own timeout.** The `login` ack is waited for at most 10s (within the call's budget) and a missing answer fails as `Uptime Kuma did not answer the login within 10s ...` naming whether Kuma had signalled readiness, instead of the generic call timeout. No write has been sent at that point, so the outcome is `failed`, not `unknown`. The password never appears in the text.

### CI

- **npm audit gate: one allowlisted advisory.** The frontend job's audit step still fails on any high/critical advisory over all dependencies, dev included, but now evaluates `npm audit --json` with a short node snippet and skips advisories listed by GHSA id in `frontend/audit-allowlist.json` (each with a reason and a `review_by` date; an expired entry fails the step). The only entry is GHSA-fc5q-39xc-vjpf (picomatch ReDoS, reached only through vite/vitest build tooling, no patched release yet; `npm audit --omit=dev` is clean). It is removed as soon as picomatch is patched. No new npm dependency.

## 1.32.1

A `basic` credential is refused at create and rotate unless its value is `username:password` with a non-empty username; the console says so on the field.

### Fixed

- **`basic` values are shape-checked before they are stored.** `credentials.create` and `credentials.rotate` (console, admin MCP and CLI all go through them) now refuse a `basic` value without a `:` or with an empty username before it is encrypted, with a `credential_refused` error like the store's other refusals. Before, such a value was stored silently and only failed at call time -- for `kuma` as `credential_unavailable` from the login (`split_basic`). Rotate checks the slot's *stored* kind. The password part is not checked (it may be empty or contain `:`; executors split at the first `:`). Other kinds are unchanged. Values already in the store are not touched or re-checked.
- **Console: format hint for `basic`.** On `/app/credentials`, the value field of *New credential* (with kind `basic` selected) and the *Rotate* field of a `basic` credential show the placeholder `username:password` and a one-line format hint.

## 1.32.0

New bounded `kuma` operation `monitor_edit`, and `alertservice.query`/`alertservice.update` in the example `truenas` toolkit with `update` limited to an alert service's `level`.

### Added

- **`kuma` operation `monitor_edit`.** Edits one *existing* monitor -- hand-made ones included, there is no managed-marker check -- and changes exactly two fields: `notificationIDList` becomes the toolkit's `kuma_notification_ids` (never a parameter; each ID is checked against Kuma's `notificationList` first, an unknown one aborts before anything is sent, same as the add operations) and, if given, `maxretries` (0-10, the add operations' bounds). The executor reads the monitor with `getMonitor`, replaces only those two keys and sends the object back with `editMonitor`; every other field goes back exactly as Kuma returned it, and the tool definition can declare no other parameter (`monitor_id` required, `maxretries` optional). `editMonitor` counts as a write event, so a timeout after it is `unknown`. Category must be `write`. New example tool `kuma.monitor_edit` (disabled) and `monitor_edit` in the example toolkit's `allowed_kuma_operations`.
- **`alertservice.update` is shape-limited in code.** Whatever a tool's `params` template says, a call to `alertservice.update` is refused (`rpc_method_denied`) unless its resolved params are exactly `[<positive integer id>, {"level": <INFO|NOTICE|WARNING|ERROR|CRITICAL|ALERT|EMERGENCY>}]` -- any other key (`type`, `attributes`, `enabled`, `name`, ...) never reaches TrueNAS. Checked when the call is built and again in the executor. The example `truenas` toolkit now lists `alertservice.query` and `alertservice.update` in `allowed_rpc_methods`.

## 1.31.1

`bounded_delete` now also catches a remove+recreate that reuses the same inode number between listing and delete, without aborting on hard links or a plain chmod/chown.

### Fixed

- **Inode-reuse replacement is detected.** The recheck right before each `unlinkat` compared only `(dev, ino, type)`. A filesystem that hands a just-freed inode number straight back to the next create could let a remove+recreate between listing and delete pass as the same entry. Non-directory entries now also record `(size, mtime sec, mtime nsec)` at listing time and must still match on recheck; a mismatch aborts the delete as "replaced". Directories stay exempt (deleting their own children legitimately moves their timestamps); their contents are covered by the exact-listing match in `delete_dir`.
- mtime, not ctime, is the recheck key: ctime also moves on chmod/chown and, for a hard-linked file, when any *other* name of the same inode is unlinked. A tree with hard links is deleted completely again, and a chmod/chown between listing and delete no longer aborts it.

## 1.31.0

`admin.toolkit_update` can now propose `redact_secrets` and `redirect_allowed_hosts` on an `http` toolkit, through the same human-approved proposal/deploy flow as every other writable field (`UPDATE_WRITABLE_FIELDS`) -- previously the only way to change either was a direct file edit plus SIGHUP.

### Added

- **New `http` body source `from_git_object`.** A body `content` field can now read `<commit>:<path>` straight out of a fixed local git repository's object database -- `{from_git_object: {repo: <fixed path>, commit: "{commit}", path: "{path}"}, encoding: base64}`, the same shape as the existing `from_file` source. `repo` is literal in the tool definition (never a parameter) and is checked at *load time* against the toolkit's `path_roots` and for actually being a git repository (`pathutil::is_git_repo_dir`) -- a tool naming a repo outside `path_roots`, or a directory that is not a git repository, refuses to load at all, the same way a bad `from_file` root does. `commit` and `path` are each a declared `string` parameter's single `{param}` placeholder (two distinct parameters); at request time `commit` must match `^[0-9a-f]{7,40}$` and resolve to exactly one commit (ambiguous or unknown refuses before any request goes out), and `path` must be a relative tree entry with no leading `/`, no `..` segment and no control character, naming a plain-file blob -- a tree, a submodule (mode `160000`) or a symlink blob (mode `120000`) is refused. The object's size is checked against the tool's `max_file_bytes` *before* it is read (`git ls-tree -l`'s reported size, then the actual bytes read, both capped). The repository is read only, via `git` as a no-shell argv subprocess with a from-scratch minimal environment (`env_clear`, no inherited `GIT_*`, no system/global config, no credential helper); the one ownership exception (`-c safe.directory=<repo>`) is scoped to each individual call and never written to any config file, so the repository's owner/permissions are never touched and the repo is readable regardless of which uid owns it. Like `from_file`, a tool using `from_git_object` can never be category `read`, and `redact_secrets` never masks this body field (only the response and audit output, unchanged) -- content a model never sees and never retypes can finally reach a GitHub blob upload byte-exact. The audit log's `files`-style record is mirrored as a new `git_objects` array (`{repo, commit, path, bytes}`, never the content), and the pre-send request the audit `command` describes shows only that same marker.
- The runtime image already has a `git` binary on `PATH` (added for an earlier feature; checked again here) -- no Dockerfile change was needed for `from_git_object` to work live.
- **`redirect_allowed_hosts` is proposable.** A proposed list is checked like `allowed_hosts`: exact hostnames only, no `*`/`?` wildcard, no IP literal (put that in `allowed_cidrs`), and now also capped at 500 entries (a proposal above the cap is refused with the entry count and the cap). Only an `http` toolkit has it; proposing it on another executor is refused the same way `allowed_methods`/`allowed_path_prefixes` already are. Checked again at deploy time, like `path_roots`.
- **`redact_secrets` is proposable.** Proposing `redact_secrets: false` on a toolkit where any current, non-deleted tool still sets `follow_redirect` or `output_tail_lines` is refused -- the refusal names every such tool and which of the two features it uses, since masking is what keeps a secret-shaped string in a redirect body or a log tail from reaching the caller unmasked. `redact_secrets: true` is always accepted. A soft-deleted tool no longer counts.
- Pending changes to either field are inert until a human deploys the proposal; after deploy they are live (Tier 1 and `toolkit_list`) without a restart, same as the rest of `UPDATE_WRITABLE_FIELDS`.
- **`redact_secrets` must be a real boolean.** Proposing `redact_secrets: null` (which previously fell straight through `check_redact_secrets` and was then silently turned into `load_tier1`'s per-executor default -- `false` for `http` -- disabling masking without ever being checked) is now refused at propose time, for `create` as well as `update`, with "it must be true or false". Any other non-boolean (e.g. the string `"false"`, which previously passed the propose-time check only to be refused later at deploy) is refused the same way, immediately.
- **The reverse path is closed.** Creating or updating a tool with `follow_redirect` or `output_tail_lines` on a toolkit whose effective `redact_secrets` is `false` (including `http`'s unset default) is now refused by the catalog loader (`catalog::validate_against_tier1`), naming the toolkit and the feature. Previously only a toolkit update that *turned off* `redact_secrets` under an existing tool was checked; a tool added afterwards onto an already-unmasked toolkit, or onto a brand-new `http` toolkit that never set `redact_secrets` at all, was never checked.
- **Shrinking `redirect_allowed_hosts` is checked against live tools.** Proposing a narrower (or `null`) `redirect_allowed_hosts` that would drop a host still named in some current, non-deleted tool's `follow_redirect.allowed_hosts` is now refused at propose time, naming the tool(s) and the host(s) they would lose -- the mirror of the `redact_secrets` check above. Previously this was only caught later, indirectly, when the catalog reloaded and rejected those tools.
- Duplicate `redirect_allowed_hosts` entries are silently deduplicated (`parse_host_list`) before the 500-entry cap is applied, i.e. the cap counts distinct hosts, not raw list length.

### Fixed

- Closed a bypass where `redact_secrets: null` on an `http` toolkit disabled response masking without tripping `check_redact_secrets`, and where a tool landing `follow_redirect`/`output_tail_lines` on an already-unmasked toolkit had no check at all (see above).

### Risks / compatibility

- No change to the file format: both fields already existed in Tier 1 (1.30.0) and loaded from a hand-written `toolkits.yaml` unchanged. This only adds a proposal/deploy path for them.
- The new reverse-direction catalog check (`catalog::validate_against_tier1`) can refuse a hand-written `toolkits.yaml` + `tools.yaml` combination that was previously accepted: any `http` toolkit with `redact_secrets` unset or `false` that already has a tool using `follow_redirect` or `output_tail_lines` is now rejected by that tool's own validation. In normal operation (`load_catalog`/`load_catalog_value` with `strict: false` -- startup, `reload_config`, `store.write_tools`) this only disables that one tool (`catalog.disabled_by_tier1`/`rejected`); the server still starts and every other tool loads normally. Only `--strict`, `--headless`, or `gatekeeper check` turn it into a hard load failure.

## 1.30.0

- `http` tools: `follow_redirect: {max: 1, allowed_hosts: [...]}` (GET only) follows one redirect to an exact host that is also in the toolkit's new Tier 1 `redirect_allowed_hosts`; the target is checked (https, default port, no userinfo, name not IP, public address) before connecting, gets no credential, and its URL never reaches the answer or the audit log (only status and host, audit field `redirect`).
- `http` tools: `output_tail_lines: N` (1-1000) reads up to 20 MiB and returns only the last N lines, then applies `max_output_bytes` from the end.
- `redact_secrets` on an `http` toolkit now masks the full response body before `output_tail_lines` cuts it to the last N lines, so a PEM block outside the tail window is still masked whole; this is new only for the tail path -- the existing non-tail behaviour (mask after `max_output_bytes` already cut the body, same as before 1.30.0) is unchanged.

## 1.29.0

The `kuma` executor adds TCP port monitors, retry settings and toolkit-pinned notifications, and a kuma tool can pin values with `fixed:`.

### Added

- **`monitor_add_port`.** A new kuma operation (category `write`) adds a TCP port monitor (`type: port`). It takes `name` (1-60 characters), `hostname` (a hostname or IPv4 address, with no scheme, port, path or userinfo) and `port` (1-65535), plus `interval`, `maxretries` and `retry_interval`. The target must be listed in the new toolkit field `allowed_monitor_targets`: an IPv4 address must lie in one of its CIDRs, and a hostname must match one of its hostnames exactly (case-insensitive, never resolved). A target outside it is refused as `tier1_violation` before any connection to Kuma. A toolkit that allows `monitor_add_port` must set the field.
- **Retries.** `monitor_add_http` and `monitor_add_port` take `maxretries` (0-10) and `retry_interval` (20-3600 s, sent as Kuma's `retryInterval`). The executor enforces these bounds itself, whatever the tool definition declares, and the catalog refuses a declaration that is wider. Defaults are maxretries 0 and retry_interval equal to the interval, as in Kuma's UI.
- **`kuma_notification_ids` (Tier 1).** A kuma toolkit lists the Kuma notification IDs, for example `[1, 4]`. Each new monitor is attached to exactly these as `notificationIDList`, and an agent cannot choose others. Before each `add`, the IDs are checked against the `notificationList` that Kuma pushes on login. Only the IDs are read; the notification config, which holds tokens, is never copied. If an ID is unknown, or Kuma sends no list, the add is aborted before anything is written. At load time the IDs must be distinct positive integers.
- **`fixed:` on kuma tools.** `fixed: {interval: 60, maxretries: 3, retry_interval: 60}` pins these values, so the caller does not send them. They are not in the input schema, and sending one is `param_unknown`. Each value is checked against the executor bounds at load and again at call time. A key that is both in `fixed` and in `parameters`, a key outside interval/maxretries/retry_interval, or one the operation does not read is a load error.
- **Add answers name `monitor_id` and `active`.** Both add operations return `monitor_id` and `active`, which is read back with `getMonitor` (`null` if that read fails, since the monitor exists anyway). They also return the interval, retry settings and notification IDs that were applied.
- `config/examples/kuma-tools.yaml` holds the example tool definitions `uptimekuma.monitor_add` and `uptimekuma.monitor_add_port`. They are documentation and a test fixture and are not loaded by default.

### Unchanged limits

- No editing or deleting of monitors, and no changes to settings or notification definitions. Pause and resume still only act on monitors whose description starts with "Managed by gatekeeper".

### Risks / compatibility

- `notificationIDList` uses the `{"<id>": true}` shape that Kuma 1.23 and 2.0 send from their own UI. The mocked tests cover this shape, but it has not been tried against a live Kuma.
- The notification check relies on Kuma pushing `notificationList` after login, which 1.23 and 2.x do. A Kuma that does not push it makes every add with `kuma_notification_ids` fail closed after 5 s.

## 1.28.1

GraphQL tools with an inline query load again, and a verify that cannot be sent no longer loses the result of the write before it.

### Fixed

- **An `http` body with braces in it loads again.** 1.27.0 refused every brace in an `http` template that was not exactly `{<declared parameter>}`, in the body as well. A GraphQL tool sends its query inline in a body string (`{ findScene(id: $id) { id files { path } } }`), so every such tool -- the Stash tools among them -- stopped loading and was disabled at startup. A string leaf of `body` and `verify.body` is now read as before 1.27.0: a brace that is not the `{name}` placeholder shape is literal text. The guard against typos stays: a `{name}` there must still be a declared parameter (`template references unknown parameter 'undeclared_param'`), and the optional marker `{name?}` is still refused, with the 1.27.0 message. `path`, `query`, `verify.path` and `verify.query` keep the strict 1.27.0 rule.
- **A verify that cannot be sent keeps the main result.** When the main request of a tool with `verify:` succeeded but the verify request then failed inside gatekeeper before any response (for example, the credential store became unreadable), the call returned an error and the main request's result was lost, although the write had happened. It is now reported like any failed verify: outcome `failed`, `VERIFY FAILED: the main request succeeded (HTTP 200), but the verify request did not (HTTP None). verify request could not be sent: ...` in stderr, and stdout carries the main result next to the failed verify.

### Why this way

- Braces in a body are data more often than not: GraphQL selection sets, input objects, JSON inside a string. Requiring an escape (`{{`) or a per-tool opt-out would have meant editing every live GraphQL tool, and gatekeeper had no escape syntax to offer. Before 1.27.0, body braces were always literal (that is what the Python implementation and the Rust port did), so restoring that keeps every stored tool loading without a change. The only real risk in a body is a mistyped placeholder name, and the unknown-parameter check, which matches the exact `{name}` shape, catches it in a body as anywhere else. A `{name?}` marker cannot be GraphQL or JSON (no `?` inside braces there), so refusing it costs nothing. URL templates have no use for a literal brace, so the strict rule stays there.

### Upgrading

- Nothing to do. A GraphQL tool disabled by 1.27.0/1.28.0 loads again after the update. A body string that literally contains `{word}` with a lowercase identifier inside is still read as a placeholder, as it always was.

## 1.28.0

`file_operation: delete` is bounded, lists before it deletes, and cannot be steered through a symlink.

### Added

- **`delete: {max_entries, files_only}` on a delete tool.** `max_entries` (1 to 100000, default 100000) caps how many entries may lie below the target; `files_only: true` refuses any sub-directory. Both are checked on a full listing *before* anything is removed: above the cap, or with a sub-directory, the call fails with `Aborted, nothing deleted: ...` and the tree is untouched. `delete` on any other file operation does not load.

### Changed

- **A delete lists first, then removes exactly what it listed.** The 1.25.0 delete resolved the path and removed the tree recursively. It now walks the path as sent: the matching root is opened, every component below it without following symlinks (relative to its parent's directory fd), and a symlink anywhere in the path, the target included, is refused instead of resolved. A tree nested deeper than 64 levels, or with an entry named in `protected_resources` anywhere below the target, aborts before anything goes, as do listing errors.
- **Swapping a directory for a symlink mid-call removes nothing outside the tree.** Before removing, the chain from the root to the target's parent is re-checked, and every entry is re-checked by device, inode and type right before it goes, through the directory fds held since the listing. An entry added, removed or replaced in between stops the delete at that point: the outcome is `failed`, and stdout starts with `deleted before abort:` and lists what was removed.
- **The success output lists the removed entries.** A directory reports `Deleted <path> (directory, N entries below it):` followed by one `d`/`f`/`l` line per entry, capped at the tool's `max_output_bytes`. A file still reports `Deleted <path>`, and a path that does not exist is still `ok` (`Nothing to delete at <path>`).
- Refusals now end with `Nothing was deleted.`. Deleting a path root still fails with `Refusing to delete the path root <path>`.

### Upgrading

- A delete tool without a `delete:` block loads as before, with the 100000-entry cap. A tree with more entries below it, or nested deeper than 64 levels, now fails instead of being deleted. Split such a cleanup into several calls.
- A delete through a symlinked directory inside a path root (not the root itself) is now refused. Name the real path instead.

## 1.27.0

Optional query parameters that can actually be left out, a stricter check of `http` templates, and an optional read-back after an `http` tool's request.

### Added

- **`verify:` on an `http` tool.** A second request, sent only after the main request succeeded, with the same toolkit and the same validated parameter values: `method` (default `GET`), `path`, `query`, `body` and `require_body`. The result's stdout is then a JSON object `{"main": ..., "verify": ...}`, each with `outcome`, `status`, `body`, `error` and `truncated`. The call is `ok` only if both are; a verify that fails makes the call `failed` with `VERIFY FAILED: ...` in stderr. A main request that did not succeed is passed through with `verify: {"skipped": ...}`. `require_body: true` also fails a 2xx whose body is empty (`""`, `null`, `{}`, `[]`). A method other than `GET` needs a fixed `verify.body`; `raw_param` and `from_file` are refused there. The verify method and path must satisfy the toolkit's `allowed_methods` and `allowed_path_prefixes`, at load and again on the resolved request before anything is sent. The audit record's `command` names both requests.

### Changed

- **An absent optional query parameter leaves its key out.** A `query` value whose placeholders are only `required: false` parameters the agent did not supply is no longer refused with `Query template 'x' needs [...]`: the key is not sent at all (no empty value), so the target's own default applies. A required parameter is still refused, and a key is never sent half-filled. Path placeholders stay mandatory, and body templates are unchanged.
- **Every brace in an `http` template must be `{<declared parameter>}`.** In `path`, `query`, `body` and `verify`, a `{name?}`, `{Name}`, `{ name }`, `{}` or a stray `{`/`}` used to load (and pass `admin.tool_validate`) and went to the target literally. It is now a load error naming the location, the template and the token.

### Upgrading

- A stored `http` tool whose template contains such a brace no longer loads and is disabled at startup with that error; `admin.tool_validate` and the console refuse it. Replace the marker with the plain `{name}` and declare the parameter `required: false` if it is optional.

## 1.26.0

A headless mode for an instance whose configuration only its deployment may change, and a way to store a credential without the console.

### Added

- **`serve --headless`** (or `GATEKEEPER_HEADLESS=1`). No console at `/app` and no admin MCP endpoint at `/admin/mcp`, so no agent can propose a tool, a grant or a toolkit change, and nothing at runtime writes `tools.yaml`, `identities.yaml` or `toolkits.yaml`. Without `--ui` neither was served before either; headless makes it a guarantee: `--ui`, `--ui-read-only`, `GATEKEEPER_UI` or `GATEKEEPER_UI_READ_ONLY` next to it stops the start with exit code 2 instead of being resolved either way. It also implies `--strict` (a tool its Tier 1 refuses stops the start instead of being disabled) and `--no-bootstrap` (a missing configuration is an error, never a freshly generated one). The configuration still reloads from its files on SIGHUP, so mount them read-only.
- **`gatekeeper credential-set --name N --kind K [--header H] [--header-format F]`.** Stores a credential read from stdin, encrypted with the master key, for an instance without the console. It creates the slot, or replaces the value of an existing slot of the same kind (no overlap). The value is never an argument, so it stays out of the shell history and the process list, and the audit record names the slot and kind only. One trailing newline is dropped.
- **SIGHUP also picks up credentials written by another process**, so output masking includes a value `credential-set` stored next to a running server.

### Upgrading

- Nothing to change. Without `--headless` a server starts exactly as before.

## 1.25.0

Tool features for a container that drives the host only through gatekeeper: a fixed stdin, deleting a file tree, a fixed file mode, a secret file content, and results a program can parse.

### Added

- **`stdin:` on a `docker` or `local` tool.** A fixed text, up to 64 KiB, written to the process's stdin, such as a migration script or SQL piped into `docker exec -i`. It is part of the definition and nothing is substituted into it, so an agent cannot put anything there. The audit record's `command` ends with `< [stdin: N bytes]`. `stdin` on any other executor does not load.
- **`file_operation: delete`.** Removes a file, or a directory with everything in it, under the toolkit's `path_roots`. Symlinks inside the tree are removed, not followed. It refuses to delete a path root itself, and a directory that holds a `protected_resources` entry anywhere below it. Deleting a path that does not exist is `ok` ("Nothing to delete"), so a retry is safe. A delete tool cannot be `category: read`.
- **`mode:` on a file `write` tool.** `"0600"`, `"0640"` or `"0644"`, as a quoted string. A new file is created with that mode and an existing one is set to it before the content is written, so the content is never readable under a wider mode.
- **`secret: true` on a file write's `content` or a patch's `new_string`.** For a key or certificate a caller brings: it is `***` in the audit record, as for `truenas` secrets since 1.23.0. Any other file parameter, and every `docker`/`local`/`ssh` parameter, still refuses `secret`.
- **`structured_content: true` on a toolkit.** Each result then also carries MCP `structuredContent` with `outcome`, `exit_code`, `stdout`, `stderr`, `truncated` and `external_untrusted`, already masked like the text. Off by default; the text rendering is the same either way.

### Upgrading

- Nothing to change. Existing tools behave as before.

## 1.24.0

TrueNAS jobs are waited for, and a `truenas` toolkit can pin the NAS's own certificate.

### Added

- **`job: true` on a `truenas` tool.** Middleware methods such as `pool.dataset.unlock` answer with a job id rather than a result. A job tool waits for the job within the tool's timeout, polling `core.get_jobs` by that id, and returns the job's `result` on `SUCCESS`, or an error carrying the state (`FAILED`, `ABORTED`) and the job's error. Only the job's state, result and error are read, never its arguments. A job that has not ended when the timeout runs out is `unknown` for a non-idempotent tool, as for any timeout. The toolkit's `allowed_rpc_methods` must list `core.get_jobs`, or the tool does not load.
- **`tls_pin_sha256` on a `truenas` toolkit.** A list of SHA-256 fingerprints (hex, colons allowed) of the server certificates the toolkit accepts. They are used instead of the system roots and the host name, so a NAS reached by IP with its own self-signed certificate can be trusted without trusting anything else. The handshake signature is still verified with the pinned certificate's key. It needs a `wss://` `ws_url` and cannot be combined with destinations. Get a fingerprint with `openssl x509 -in nas.crt -outform der | sha256sum`.

### Upgrading

- Nothing to change. Toolkits without `tls_pin_sha256` use the system roots as before, and tools without `job` return the method's answer as before.

## 1.23.0

Secret parameters and nested TrueNAS params, so a caller can create and unlock passphrase-encrypted datasets through gatekeeper without the passphrase being stored or logged anywhere.

### Added

- **`secret: true` on a tool parameter.** For a value the caller brings and nobody may keep, such as a dataset passphrase. The value is sent to the TrueNAS API and nowhere else: the audit log records `***` in `parameters` and `command`, for granted calls and for calls denied before or after authorization, and the value is masked (raw and as escaped in JSON) in stdout, stderr and the denial detail, so an API error that quotes its input does not return it. The tool's `inputSchema` marks the parameter `writeOnly`. A secret parameter must be a string with a `pattern`, cannot be derived, and may only appear in a `truenas` tool's `params`; a definition that puts it in a scope, a derived value or on another executor does not load.
- **Nested `params` for `truenas` tools.** A positional argument may now be an object or an array, nested to any depth, whose leaf strings are templates (`pool.dataset.create`'s `{name, quota, encryption_options: {passphrase}}`, `pool.dataset.unlock`'s `datasets: [{name, passphrase}]`, query filters like `[["name", "=", "{dataset}"]]`). Numbers, booleans and null are sent as written, and a leaf that is exactly `{param}` of an `integer` or `boolean` parameter is sent as a JSON number or boolean.

### Upgrading

- Nothing to change. Flat string `params` behave as before.

## 1.22.1

Two fixes to 1.22.0's `path_roots` proposals.

### Fixed

- **A `path_roots` proposal could call an existing directory missing.** The existence check ran as the gatekeeper process, so on a `file` toolkit with `run_as`, a directory the process user may not enter (`/mnt/raid/agent/hermes-dev/scratch` under a closed `hermes-dev`) was refused as "does not exist in this container", although the toolkit's file operations write there. The check now runs as the identity that will read under the root: a `file` toolkit's `run_as` user, in the same helper its operations run in (the `run_as` proposed with the roots, if any), otherwise the gatekeeper process. The error names the reason and that identity: `does not exist (ENOENT)`, `cannot be reached: permission denied ... (EACCES)`, `is not a directory`, `is a symlink whose target does not exist`, or `could not be checked as run_as '...'` when the helper cannot become that user. A symlink to a directory is accepted, as before.
- **`admin.toolkit_update` and `admin.toolkit_delete` with an unknown toolkit name filed a proposal** that a human could only reject. Both now refuse it immediately with "No toolkit named '...' in the running configuration", listing the known toolkits, like `admin.credential_bind`. Approving still re-checks the name.

## 1.22.0

`path_roots` can be changed by a proposal a human approves, and a credential probe now tests the request the tools actually send.

### Added

- **`admin.toolkit_update` accepts `path_roots`.** A new `from_file` tool no longer needs a hand edit of `toolkits.yaml` and a reload: the agent proposes the toolkit's new list, and it goes live when a human approves the card at `/app/requests` (Toolkit tab), like `allowed_methods` and `allowed_path_prefixes` since 1.11.0. It never applies on its own. The list replaces the old one, so send every root to keep. Every entry must be an absolute path without `..`, must not be `/`, and must exist in the container as a directory, checked when the proposal is filed and again when it is approved. A proposal that would leave a tool on the toolkit with a `must_resolve_under` outside the new list is refused, and the error names those tools. An `ssh` toolkit's `path_roots` are on the remote host and still need a file edit. `protected_resources` still cannot be proposed.
- **The Requests card shows the roots as a diff**: each root of the running toolkit and of the proposal on its own line, `+` for added and `−` for removed. Approving it says that tools on the toolkit can read, write or upload files under the added roots.
- **Credential warnings.** `admin.cred_list` and `GET /api/v1/credentials` return `warnings` for each slot, shown on `/app/credentials`. An `api_key_header` slot on the `Authorization` header with no `header_format` gets one: it sends the bare secret without a scheme, which GitHub and most APIs refuse. `/app/credentials` also shows a slot's header format.

### Fixed

- **A credential probe could report `verified` for a credential every tool call failed with.** The probe always sent `Authorization: Bearer <value>`, whatever the slot said. An `api_key_header` slot on `Authorization` without `header_format` made the tools send the token with no `Bearer`, GitHub answered 401, and the probe still said `verified`. For the kinds an `http` tool sends (`api_key_header` with its `header_format`, `bearer`, `basic`, `url_query`), the probe now builds the header or query parameter with the same function as the tools, so such a slot probes as `auth_failed`. Other kinds keep the `Bearer` probe.

### Upgrading

- A slot whose probe said `verified` only because of the added `Bearer` shows `auth_failed` on its next probe. Fix it with `header_format: "Bearer {value}"` through `admin.cred_update` (approved at `/app/requests`), or delete it and create it as kind `bearer`.

## 1.21.1

### Fixed

- **A grant on a destination tool no longer reads as a missing tool on the Requests page.** A proposed grant naming a tool such as `docker.compose_up@nas1` showed it as "missing: no such tool in the catalog", because the review looked it up as its own `tools.yaml` entry and a destination tool is its base entry expanded per destination. Since 1.19.0 that also put such a grant behind the "Approve anyway" step meant for grants of tools that do not exist. The review now finds the base entry and shows the tool's real state, title and category.

## 1.21.0

An `http` tool can send a file's content in its body, and a tool definition with a field nothing reads is refused instead of passing as valid.

### Added

- **Body fields from a file.** A body field written `{from_file: <param>, encoding: base64}` is replaced by that file's content, base64-encoded, just before the request goes out. `<param>` must be a derived `type: path` parameter, whose `must_resolve_under` lies within the toolkit's `path_roots`; the tool must declare `max_file_bytes` (at most 10 MiB) and cannot be category `read`. At call time the file must be a regular file with a single hard link, still under its root once opened (a symlink leading out is refused, and a final symlink is never followed), no larger than `max_file_bytes` (checked before a byte is read), and not named `config.yaml`, `.env`, `.env.*`, `*.key`, `*.pem` or `credentials*` (any case). A refusal is a denial before a connection exists, so nothing is sent.
- **The audit log records which files a call sent:** a `files` list of `{"path", "bytes"}` in the call record. The content is never recorded; the record's `command` shows the body with the path in place of the content.
- **Example tool `github.blob_create_from_file`** in `config/examples/tools.yaml`: uploads a file from `/mnt/raid/agent/hermes-dev/scratch/` as a Git blob, up to 1 MiB. The example `github` toolkit gains `path_roots: [/mnt/raid/agent/hermes-dev/scratch]` for it.

### Changed

- **`admin.tool_validate`, `admin.tool_create`, `admin.tool_update` and the console refuse unknown fields** in a tool definition, in its parameters and in its `google_args`/`microsoft_args` entries: `zzz_bogus_key: true` used to be accepted and ignored, and a misspelt `minimun` silently left a parameter unbounded. The error names every such field. `executor:` stays allowed, but must name the toolkit's own executor.
- **At startup and reload an unknown field is only a warning** ("Definition loaded, but a write would be refused"), so a tool already stored with one keeps working until it is next edited.

### Upgrading

- To use a `from_file` tool, the toolkit it runs on needs the directory in its `path_roots`. That is a Tier 1 change to `toolkits.yaml` and a redeploy; `admin.toolkit_update` cannot change `path_roots`.

## 1.20.1

gatekeeper has a logo, and the README has been rewritten around screenshots of the current console.

### Changed

- **New logo in the console.** An archway with a keyhole on a blue tile replaces the shield as the favicon, the home-screen icon, and the mark in the sidebar and on the sign-in page.
- **README rewritten.** It now opens with the logo and an Overview screenshot, explains the call pipeline with a diagram, and tours the console page by page (Requests, Stats with Top tools, Audit log, Tools, Identities, Credentials), with light and dark screenshots taken from a demo configuration. It describes the current state: Rust is the only implementation, the image is `linux/amd64`, and twelve executors.

### Fixed

- **The Docs page renders the README cleanly.** Markdown images and lines made only of HTML tags are left out instead of being printed as raw text; any other HTML still shows as text.

## 1.20.0

The audit log now says what each tool call actually ran. Until now a successful call's Detail column on `/app/audit` was empty, so a row read "docker.exec, ok" and nothing else.

### Added

- **Call records carry a `command`:** what the executor was handed, as one line. A `docker`, `local` or `ssh` tool records its argv, shell-quoted (`/usr/bin/docker exec web sh -c 'ls /srv'`); an `http` tool its method, path, query and JSON body; a `truenas` tool its RPC method and params; a `google` or `microsoft` tool its action and CLI arguments; the `git`, `kuma`, `opencode`, `agent` and `artifact` tools their operation. A `file` call and a call denied before its request was built have none; their `parameters` are already in the record. The environment, where credentials travel, is never recorded.
- **The Detail column shows it.** A call's detail is now its denial reason and detail when it was denied, then the command. Records written before this release show their parameters as `name=value` instead. Long details are cut at 300 characters in the table, with the full text as the cell's tooltip.

### Changed

- **Long values are cut in call records.** Every string in a call's `parameters` is cut after 1000 characters and the `command` after 2000, ending in `… [+N chars]`, so one call with a large file or blob cannot flood the log or push older records out of rotation sooner. Secrets are masked before the cut, so one that straddles it is never left half-visible.
- **A secret-named parameter is masked in the command too.** A parameter whose name marks it secret (`token`, `api_key`, `password`, ...) was already logged as `***`; its value is now also replaced wherever it lands in the command (`--token=***`), and an `http` body or `truenas` param with such a key is masked the same way. Credentials gatekeeper holds are masked by the existing redactor as before, and the secret-shape masking from 1.18.0 runs over every logged parameter and command, whatever the toolkit's `redact_secrets` says, so a command parameter like `export API_TOKEN=...` is masked too.

## 1.19.0

Three fixes to the console found in a review of `/app`: risky approvals ask first, a batch decides only what was on screen, and the version no longer runs out of the sidebar.

### Changed

- **Some change proposals now need a second click to approve.** On the Requests page, Approve opens an "Approve anyway" step that says why, for a grant change that takes existing grants away (a `grant_set` replaces the identity's whole list, so "add one tool" can strip all the others), one that grants a tool the catalog does not have, any role change, and a tool deletion. Routine changes still approve in one click.
- **Approve all leaves those risky changes out**, as it already left out credential proposals. Each is approved on its own.
- **Approve all and Reject all send the list as it stood when the question opened.** A proposal that arrived over the live connection while the question was open used to join the batch; it now stays pending.

### Fixed

- The version in the desktop sidebar was cut off at the sidebar's edge. It now sits under the signed-in identity.

## 1.18.1

Releases come out faster. Nothing in the image changes.

### Changed

- **The image is built alongside the tests, and pushed only after all of them pass.** It used to be built only after every test job had finished. Now the `image` job builds it at the same time without pushing, and a new `publish` job waits for every test job, rebuilds it entirely from that build's cache and pushes it. Nothing reaches Docker Hub before the tests are green, as before.
- **The release decision runs first, in its own `version` job.** A missing version bump or `RELEASE.md` section now fails a run within seconds instead of after the test suite.
- **Rust dependencies are cached in the Docker build** (cargo-chef). A change to gatekeeper's own code no longer recompiles every dependency, which roughly halves the Rust stage of the image build. A version bump does not invalidate the cache.
- **The Rust suite as root runs in its own job**, next to the normal Rust suite instead of after it.
## 1.18.0

Tools that print config files no longer hand out the secrets in them. On `docker`, `local`, `ssh` and `file` toolkits, values that look like secrets come back as `[redacted]`.

### Added

- **Secret-shaped values are masked in tool output.** A `cat .env`, `docker compose config` or `file` read of a config returns `DB_PASSWORD=[redacted]`, `"token": "[redacted]"`, `postgres://app:[redacted]@db` and private-key blocks with the key replaced. Keys are matched by the same rule as the audit log's secret fields (`token`, `password`, `secret`, `apikey`, `authorization`) plus `passwd`, `private_key`, `access_key` and `cookie`, so a harmless `max_tokens: 4096` is masked too.
- **New Tier 1 toolkit field `redact_secrets`.** On by default for `docker`, `local`, `ssh` and `file`, off for the other executors. Set `redact_secrets: false` on a toolkit whose agent must see files exactly as they are, such as one that edits source code; set `true` to mask any other toolkit's output.
- **A masked read cannot be written back.** On a redacting `file` toolkit, a `write` or `edit` whose text contains `[redacted]` is refused with `param_invalid`, because it would replace the real secret on disk with the mask. Edit the lines you mean to change instead.

### Fixed

- **Known credential values are now masked in `local`, `docker` and `file` output too.** Secrets from the credential store were scrubbed only from the executors that were handed the redactor (`http`, `ssh`, `truenas` and the rest); a `local` or `file` tool that printed one returned it as is.

## 1.17.1

Security fixes for the admin agent's path on `/admin/mcp`. They matter if an admin-role agent is ever prompt-injected or compromised: it could change what a granted tool runs without a human seeing it, and a human could approve a credential probe without seeing where the secret goes.

### Fixed

- **`admin.tool_enable` and `admin.tool_update` no longer apply a change just because it says `category: read`.** The caller writes that label, so an admin agent could rewrite a granted tool (a new argv, a `file` write, an `http` DELETE), call it `read`, and it applied with no review. Now a change applies unreviewed only when the tool is read-only by what it runs: a `file` read or list, an `http` GET or HEAD to the toolkit's own base URL, a `kuma` tool, or an `artifact` info, list or read, with no per-tool `run_as`. For an update, the tool as it is now must pass the same test, so a write tool cannot be relabelled into a read one unreviewed. Everything else, including every `local`, `docker` and `ssh` tool, goes to `/app/requests` for a human. An admin agent that used to enable its own `read` argv tools will now see them wait for approval.
- **The review line for a credential proposal names the probe URL.** `admin.cred_propose` and `admin.cred_update` accept a `probe_url`, and right after approval gatekeeper sends the secret there to test it. The review line did not show it for a new credential, so one click could send a new secret to an address the agent picked. It now reads "then sent to <url> to test it", and a changed probe URL on an update says the stored secret is sent there.
- **The review line for a tool update names the fields it changes,** such as `changes argv, binary`, instead of only its category. **A grant change names the scopes it adds and removes;** widening an agent's scopes to `*` used to read as "+0 -0". Both are snapshotted when the proposal is filed, so an archived request still shows what it changed.

### Changed

- `docs/DEPLOYMENT.md` no longer claims a per-tool `run_as` is Tier 1 and can only narrow a toolkit's authority. It lives in `tools.yaml` (Tier 2) and can widen it.

## 1.17.0

The Python implementation is gone from the repository. The Rust crate in `rust/`, which the image has run since 1.13.0, is now the only one. Nothing changes for an operator: the image, its CLI, endpoints, environment variables, configuration files and their formats are the same as in the previous release.

### Removed

- **The Python package `src/gatekeeper/`, its test suite and `pyproject.toml`.** None of it was in the image since 1.13.0; it was kept only as the reference the Rust tests compared against.
- The CI jobs that ran the Python suite (`tests (root)`, and the Python half of `tests`).

### Changed

- **The vendored Google and Microsoft CLI scripts moved to `scripts/google/` and `scripts/microsoft/`.** They are still Python and still installed at `/opt/gatekeeper/google/google_api.py` and `/opt/gatekeeper/microsoft/microsoft_api.py` in the image, so a toolkit's `google_script` or `microsoft_script` needs no change. Their script environment is the same.
- **The release version lives in `rust/Cargo.toml`.** CI reads it there for the tag, the image tags and the `RELEASE.md` check. The binary, `/mcp`'s `serverInfo` and the release artifacts' manifest report it as before.
- **`frontend/openapi.json` is the committed API schema**, edited together with the Rust API instead of generated from the Python package. The console's TypeScript types are still generated from it, and the Rust tests check that the routes match it.
- What the Python implementation produced and the Rust tests compared against live (error messages, the examples as loaded, `init` output, the admin tool list, the MCP wire transcript, token hashes, a credential store and audit lines it wrote) is kept as frozen fixtures in `rust/tests/fixtures/`. The interop tests that drive the server with the official Python MCP SDK client still run in CI, with only `mcp` installed.
- Development is `cargo build` and `cargo test` in `rust/`; the remaining `pytest` suite covers the vendored scripts and the Dockerfile checks. See AGENTS.md.

## 1.16.0

A refused `/mcp` request now says more about who sent it. Behind a Docker port mapping every caller shows up as the bridge gateway, so the address alone rarely names the machine or the program with the stale token.

### Added

- **New fields on an `auth_failure` record**, each only when it applies:
  - `forwarded_for`: the `X-Forwarded-For` (or `X-Real-IP`) header as sent, unverified and capped at 160 characters. It names the machine behind a proxy that is not in `--trusted-proxies`.
  - `mcp_session: true` when the request carried an `Mcp-Session-Id`, usually a client that was connected before a restart and kept going. The session ID itself is not logged.
  - `presented_format` and `presented_length`: whether the bearer value has the shape `gatekeeper token` generates (`gatekeeper`), has `gk_` in it but not that shape (`gk_malformed`: truncated, quoted, joined), or is some other credential (`foreign`), and its length. Never the value.
  - `lookup_identity`: the identity whose `token_lookup` matches the presented token although its `token_hash` does not. That means the entry in `identities.yaml` is inconsistent (one of the two edited by hand), not that a stranger's token was sent.
  - `mcp_method`, and `mcp_client` on an `initialize`: the JSON-RPC method and the client's own `clientInfo` name and version, read from the refused POST body. Only on `/mcp` and `/admin/mcp`, and only a body with a `Content-Length` of at most 8 KiB, read for at most 500 ms, so the 401 never waits long.
- The audit page in the console shows these in the detail column, and marks `forwarded_for` and `mcp_client` as unverified, and calls the 12 hex digits a `fingerprint`, not a `token`: they are the start of the SHA-256 of the presented token, not its first characters.

## 1.15.0

The Stats page has a "Top tools" card: the ten most-called tools in the chosen window, for all toolkits or for one picked from a dropdown.

### Added

- **Top tools on `/app/stats`.** Each row shows a tool's calls split into ok, denied and failed, and links to the audit log filtered to that tool. The toolkit dropdown lists every toolkit with calls in the window and is kept in the URL (`?toolkit=`), so a reload or a shared link keeps it.
- **`GET /api/v1/stats` returns `tools`**: every tool called in the window, most calls first, as `name`, `toolkit` and the usual `ok`/`denied`/`failed`/`total` counts. A tool the current catalog no longer has is tagged `_unknown`, as in the per-toolkit table.

## 1.14.2

Security fixes from an audit of the Rust build. The first two were reachable from the network without a token; the rest need a token, a console session, or a file or repository an agent can write. None of them got anyone past authentication.

### Fixed

- **The console API no longer reads a request body of any size.** `/api/v1` is reachable before sign-in, and its body was read whole into memory: one 1.5 GB request took the process to 7 GB. Bodies over 4 MiB are now refused with 413 before any route runs, the same ceiling the MCP endpoints already had.
- **A request with a bad token can no longer flood the audit log.** Each one wrote its full request path into the `auth_failure` record, twice, so a few thousand requests with 60 KB paths rotated all earlier history out of the log. The path is now cut at 256 characters. An agent could do the same through `tools/call` with a megabyte-long tool name, which also added a metrics series per name forever and could forge lines in `/metrics`; unknown names are now cut at 200 characters in the audit record and counted under one `<unknown>` series, and metric labels are escaped.
- **A demoted admin's console session no longer keeps admin rights.** A session kept the role it signed in with until it expired, so an admin demoted to viewer (by an edit, an approved `admin.role_set` or a reload) could still write, including creating a new admin. Every request now checks the session's role against the identity as it is now, and ends the session if it changed or the identity is gone.

- **`git` push: no file contents in errors, and only the configured repository.** A worker that can write the checkout could symlink `.git/objects/info/alternates` or `.git/packed-refs` to any file gatekeeper can read, such as `credentials.yaml` or the credential key file, and git quoted its lines in the error the tool returned. A `.git` file or symlink made the push take a branch from a different repository. Now a failure passes on only the lines git received from the remote or wrote about reaching it, and the checkout is checked before git runs: `.git` must be a real directory, the parts git reads must not be symlinks, and a worker-side `alternates` or `commondir` is refused. A linked worktree or submodule checkout is therefore refused too; mount the main checkout.
- **`file` executor: a path can no longer escape its root through many symlink hops.** Path resolution stopped following links after 40 hops and treated the rest of the path as plain directories, so a path that went through a symlink pointing outside the root 40 times and then once more was accepted, and the file outside was read or written. More than 40 links in one path is now refused. `must_resolve_under` uses the same resolution and now refuses such a path too.
- **Child processes no longer inherit the credential master key.** A `local` or `docker` tool without its own environment got gatekeeper's whole environment, including `GATEKEEPER_CREDENTIAL_KEY` and `GATEKEEPER_NOTIFY_SECRET`, so a binary that prints its environment returned the key. Both are now removed from every inherited environment.
- **`drive download` without `--output` writes only into the working directory.** The file name came from Drive, where a name may contain `/`, so a shared file named `/etc/gatekeeper/toolkits.yaml` or `../x` was written to that path. Only the last component of the name is used now.
- **`http` responses are bounded in memory and time.** A compressed body was fully inflated before the size cap applied, so under 1 KB of doubly gzipped data took over 500 MB of memory. Now it inflates only up to the cap, and a response with more than one `Content-Encoding` is refused. The tool's `timeout_seconds` now covers reading the body as well, so a target that trickles bytes can no longer hold a call, and its scope's lock, indefinitely.

### Changed

- The example `drive` toolkit's comment no longer claims `path_roots` sandboxes Drive transfers by itself. A tool that moves files has to take its local path as `type: path` with `must_resolve_under`.

## 1.14.1

The image is built for `linux/amd64` only. There is no `arm64` image from this version on.

### Changed

- **No `linux/arm64` image.** The release workflow builds and pushes `linux/amd64` alone, which makes the build shorter. The Dockerfile can still cross-compile for `arm64` when you build it yourself with `--platform linux/arm64`.

## 1.14.0

A new `git` executor pushes a worker's `feat/*` branch from a repository on the host to its GitHub remote. The worker names the repository and the branch; it never holds the token, and no file content passes through the call.

### Added

- **`executor: git` with one operation, `push`.** The toolkit lists repositories under `repos:`, each a local `path` and the one `remote` it may push to (https, or plain http to a loopback address only). A tool reads exactly `repo` (a key of `repos:`) and `branch`.
- **Only `feat/<name>`, only fast-forward.** The target is always `refs/heads/feat/<name>`; the prefix is fixed in the code, not a toolkit field. There is no force, no delete and no push to `main` in the executor, and a non-fast-forward is reported as refused with nothing changed. The executor checks this on every call whatever the tool's schema says, and catalog loading refuses a `push` declared category `read`.
- **The worker's checkout is only read.** Each call fetches the branch into a throwaway bare repository gatekeeper configures itself and pushes from there, so hooks, remotes, `insteadOf` rewrites and credential helpers in the checkout never run. The checkout can be mounted read-only.
- **The token stays in the credential store.** It is the toolkit's `credential:` (kind `bearer`, or `basic` as `user:token`), passed to git as an Authorization header through the child's environment, only for the steps that contact the remote. It is never in argv, a response, an error or the audit log.
- **The answer** is `status` (`created`, `updated` or `up_to_date`), the remote branch's `old` and `new` SHA, and up to 20 pushed commits as short SHA and subject, with the total count.
- `git` is installed in the image.
- A `git` block on `/app/toolkits/reference`, and the `gkrepo` toolkit and `gkrepo.push` tool in `config/examples/`.

### Setup

See "Wiring a feat/* push to GitHub" in `docs/DEPLOYMENT.md`: the `github` credential, the checkout mounted into the container, the toolkit, then `gkrepo.push` granted to the one identity that should push. The tool ships `enabled: false`.

## 1.13.0

The image now runs gatekeeper's Rust implementation (`rust/`) instead of the Python one. It reads the same configuration files, keeps every endpoint and environment variable, and an existing deployment starts with no change.

### Changed

- **The `gatekeeper` binary in the image is the Rust build.** The same CLI (`serve`, `check`, `init`, `token`, `password`, `credential-key`), the same `/mcp`, `/admin/mcp`, `/api/v1`, `/app` and `/release` endpoints, the same health and metrics routes, every executor, the credential store, the audit log and the toolkit and tool proposals. It reads `toolkits.yaml`, `tools.yaml`, `identities.yaml` and `credentials.yaml` and writes them in the same format. Tokens hashed and credentials encrypted by the Python version keep working, and the other way round.
- The console at `/app` is unchanged and talks to the same `/api/v1` schema (`frontend/openapi.json`).
- The vendored Google and Microsoft CLI scripts are still Python. The image keeps a small Python environment with only Google's client libraries for them, so `python` is still in the image, and the compose healthcheck that calls it keeps working.
- `amd64` and `arm64` images are both cross-compiled on the build machine.

### Tested

- **A `rust` CI job** runs `cargo build` with warnings as errors and `cargo test`. That includes checks against the Python implementation: token hashes, Fernet tokens, MCP clients from the Python SDK, a byte-for-byte comparison of the MCP wire traffic, and byte-identical artifact archives. The suite runs a second time as root, so the privilege-drop and `run_as` tests run instead of skipping. The image is built only when it passes.

### Not yet

- The Python package in `src/gatekeeper/` stays in the repository for now, as the reference the Rust tests compare against. Removing it is the next step.

## 1.12.0

A new `kuma` executor lets an agent list Uptime Kuma's monitors and add, pause and resume HTTP monitors, with the Kuma login in the credential store. Kuma has no REST API for monitors, so the `http` executor could not do this.

### Added

- **`executor: kuma`.** It talks to Kuma over Socket.IO, the way Kuma's own web UI does, and logs in with Kuma's `login` event (Uptime Kuma 1.23 and 2.0). The toolkit names the Kuma instance in `base_url` and restricts it with `allowed_cidrs` or `allowed_hosts`, checked before the connection opens exactly as for `http`. The login is a `basic` credential (`username:password`) bound with `credential:`, and it is never sent anywhere but Kuma's login. An account with 2FA is refused with a message saying so.
- **Four operations, picked per toolkit in `allowed_kuma_operations`:**
  - `monitor_list` returns each monitor's id, name, type, URL without user, password or query, whether it is active, its interval, and whether gatekeeper manages it. Passwords, headers and other fields of Kuma's own monitor objects are never copied.
  - `monitor_add_http` creates an HTTP(s) GET monitor from `name`, `url` (http or https, no user or password), `interval` (30 to 3600 seconds) and `expected_status` (one of a fixed set of codes and ranges). It attaches no notifications, headers, body or auth, and writes `Managed by gatekeeper (toolkit <name>)` into the monitor's description.
  - `monitor_pause` and `monitor_resume` work only on monitors whose description starts with `Managed by gatekeeper`. Any other monitor is refused before anything is sent for it.
- There is no delete, no edit, and nothing for notifications or settings. The executor has no code for them.
- **The limits hold whatever a tool definition says.** Loading the catalog refuses a `kuma` tool whose schema is wider than the executor accepts (an `interval` outside 30 to 3600, a status outside the set, a parameter the operation does not read), and refuses `monitor_add_http`, `monitor_pause` or `monitor_resume` declared as category `read`, which would let a proposal skip approval. The executor checks the values again on every call.
- A timeout after an add, pause or resume was sent is `unknown`, not `failed`.
- Every call is audited like any other. A refused target records `host_not_allowed`, `address_not_public` or `cidr_not_allowed`, and a foreign monitor records `tier1_violation`.
- `allowed_hosts` and `allowed_cidrs` on a `kuma` toolkit can be changed through `admin.toolkit_update`, like on `http` and `opencode`.
- A `kuma` block on `/app/toolkits/reference`, and the toolkit and four tools in `config/examples/`.

### Setup

See "Wiring Uptime Kuma" in `docs/DEPLOYMENT.md`: a `basic` credential named `kuma`, the toolkit in `toolkits.yaml`, then the four `kuma.*` tools. They ship `enabled: false`.

## 1.11.0

An agent can propose an `http` toolkit's methods, path prefixes and limits through `admin.toolkit_update`, and a proposed IP range is checked for width and for private networks.

### Added

- **`admin.toolkit_update` takes `allowed_methods`, `allowed_path_prefixes`, `max_timeout_seconds` and `max_output_bytes`.** Like every toolkit update, the proposal waits on the Toolkit tab of `/app/requests` until a human approves it; it is then validated, written to `toolkits.yaml` and live at once, with no restart. Methods and path prefixes apply to `http` toolkits only, and limits must be positive integers. `path_roots` and `protected_resources` still need a file edit.
- **The review card shows before and after for every changed field**, not only for network targets.
- `GET /api/v1/toolkits` and `admin.toolkit_list` report `allowed_methods` and `allowed_path_prefixes`.

### Changed

- **A proposed `allowed_cidrs` wider than /16 (IPv4) or /48 (IPv6) is refused** unless the proposal sets `confirm_broad_cidrs: true` (on `admin.toolkit_update` and `admin.toolkit_propose`). A confirmed one is flagged in red on the review card.
- **A proposed private range is refused for a public target.** When the toolkit's `base_url` (or a destination's) resolves to public addresses, an `allowed_cidrs` entry in a private, loopback, link-local or otherwise non-public range is refused, at submit and again at deploy. For a public service, list its public range or use `allowed_hosts`.
- Both rules apply to proposals only. A `toolkits.yaml` written by hand loads exactly as before.

## 1.10.0

An `http` or `opencode` toolkit can name the hosts it may reach instead of fixed IP ranges, and change them through a proposal without editing `toolkits.yaml` by hand.

### Added

- **`allowed_hosts` on `http` and `opencode` toolkits.** Exact hostnames, such as `api.github.com`. A call is refused unless the URL's hostname is on the list and every address it resolves to is public. Private, loopback, link-local, carrier-grade NAT, multicast and reserved addresses are always refused, for IPv4 and IPv6, including IPv4 addresses inside IPv6 ones. No wildcards and no IP addresses: those are refused when the file loads. With `allowed_cidrs` set as well, an address must also lie inside it, so CIDRs can narrow a hostname toolkit but never reopen a private range for it.
- **`admin.toolkit_update` takes `allowed_hosts` and `allowed_cidrs`.** Like every toolkit update, it lands on the Toolkit tab of `/app/requests` and does nothing until a human approves it; it is then written to `toolkits.yaml` and reloaded at once, with no restart. `null` removes a field. The card shows the current values next to the proposed ones. Only `http` and `opencode` toolkits accept them.
- **The audit log names why a target was refused.** A call stopped by the network rules records `denial_reason` `host_not_allowed`, `address_not_public` or `cidr_not_allowed`, with the host and address in `detail` and never a secret. Other refusals inside the `http` and `opencode` executors, such as a missing credential, now record their reason the same way. The outcome stays `failed`.
- `GET /api/v1/toolkits` and `admin.toolkit_list` report `allowed_hosts` and `allowed_cidrs`, and the Toolkits page shows them.

### Unchanged

- A toolkit with only `allowed_cidrs` works exactly as before, private LAN ranges included.
- Redirects are still reported and never followed.
- The checked address is still the one connected to, so a DNS answer that changes between check and connect is never used.
- A SIGHUP reloads `toolkits.yaml` along with the other files, as it did before; this release adds a test that the next call uses the reloaded toolkit.

### Security

- **`mcp` 2.0.0 → 2.2.0** (CVE-2026-59951, flagged by `pip-audit` in CI).

### Upgrading

To move the GitHub toolkits off fixed addresses, propose for each one: `admin.toolkit_update` with `{"name": "github", "updates": {"allowed_hosts": ["api.github.com"], "allowed_cidrs": null}}`, then approve it at `/app/requests`.

## 1.9.0

### Added

- **`admin.proposal_list`** shows the toolkit-proposal queue on `/admin/mcp`, filtered by `kind` (`create`/`update`/`delete`/`bind`) and `status`. `admin.pending_list` never showed these, so an agent could not see what became of its own toolkit proposals.
- **`admin.proposal_withdraw`** lets the identity that filed a toolkit proposal take it back while it is still pending. Anyone else's proposal is refused. A withdrawal approves nothing and never touches `toolkits.yaml`, so deploying and rejecting stay with a human at `/app/requests`. The proposal shows as `withdrawn` on the Toolkit tab and in the audit log (`toolkit_withdraw`).

### Fixed

- **`admin.toolkit_propose` refuses an existing toolkit name on the call** instead of queueing a proposal that could only fail at deploy, and that the agent had no way to take back (#28). A second pending create for the same name is refused too. The deploy-time guard stays for a name a redeploy adds while a proposal waits.
- **The collision message says how to change the existing toolkit**, not only "re-propose under a different name": `executor`, `binaries`, `denied_args` and `run_as` go through `admin.toolkit_update`, and `path_roots`, `protected_resources` and limits through `toolkits.yaml` and a reload. `admin.toolkit_update`'s refusal of those fields now names the same path.

## 1.8.0

An API-key credential can wrap its secret in a fixed header value, so Jellyfin's `Authorization: MediaBrowser Token="<token>"` works.

### Added

- **`header_format` on `api_key_header` credentials.** It is the header's value with `{value}` where the secret goes, for example `MediaBrowser Token="{value}"`. Without it the header carries the bare secret, as before. The `http` executor fills it in per request; the secret is still never written anywhere but the encrypted store, and audit masking covers it as before.
- `admin.cred_propose` and `admin.cred_update` take `header_format`, so the Jellyfin slot from 1.2.0 can be repaired in one proposal: `{"name": "jellyfin", "header": "Authorization", "header_format": "MediaBrowser Token=\"{value}\""}`. The reviewer sees the format in the request headline. An empty string clears it; changing the slot to another kind drops it.
- `POST /api/v1/credentials` accepts `header_format`, and `GET /api/v1/credentials` and `admin.cred_list` report it. The console's create form does not show it yet.
- A format must contain `{value}` exactly once, fit on one line (no control characters, so it cannot add a second header) and stay under 256 characters. It applies only to `api_key_header`.

## 1.7.0

### Added

- **Every audited call records the caller's address.** A `call` record now carries `client` next to `identity`: the peer address, or the forwarded one behind a trusted proxy (`--trusted-proxies`). The Audit log's Who column reads `homelab (10.10.110.5)` for calls, sign-ins and failed sign-ins alike, so an identity used from an unexpected machine stands out. Records from before this release show the identity alone.
- **`X-Real-IP` from a trusted proxy.** `--trusted-proxies` (`GATEKEEPER_TRUSTED_PROXIES`) now also covers proxies that send `X-Real-IP` instead of `X-Forwarded-For`. It counts only from a listed proxy, and only when no `X-Forwarded-For` came along.

### Fixed

- **Ending an MCP session with `DELETE /mcp` forgot nothing since 1.5.0.** A second header helper shadowed the first, and the session-ID lookup never matched, so a terminated session stayed tracked until the notifier's size bound pushed it out. It is dropped again on the DELETE.

### Documentation

- DEPLOYMENT.md, "Every caller shows the same `172.x.x.1`": why Docker can hide the caller's address (a same-host container through the published port, `docker-proxy`, a Kubernetes NodePort), what to change for each, and why trusting the bridge gateway is not the fix.

## 1.6.1

### Fixed

- **Approvals are about three times faster.** Every approval rewrites `pending.yaml` (which keeps every decided request as history) and the file it changes, such as `tools.yaml`, then reloads them. Writing went through PyYAML's pure-Python emitter, and reloading `tools.yaml`, `identities.yaml`, `toolkits.yaml`, `credentials.yaml`, the mailbox and the toolkit proposals through its pure-Python loader, so the cost grew with the tool count and the request history. All of these files are now read and written with libyaml (`CSafeLoader`/`CSafeDumper`, included in the image) whenever it is available. With 300 tools and 500 decided requests, one approval went from about 0.45 s to 0.14 s and approving six at once from 2.7 s to 0.8 s. The files' content is unchanged, and the pure-Python code is still the fallback where libyaml is missing.

## 1.6.0

### Added

- **Reject all** on the Change tab of Requests, next to **Approve all**. It lists every pending proposal it will reject, takes one optional reason for all of them, and shows the same "Rejecting…" progress as a single decision. Credential proposals are included, because rejecting one needs no value. A proposal filed after the page loaded stays pending. The button appears whenever two or more proposals are pending, even when they are all credential proposals, which Approve all cannot take.
- `POST /api/v1/requests/pending/reject-all` with `{"ids": [...], "reason": "..."}`: exactly the listed proposals, oldest first. One decided meanwhile is skipped, and the answer counts what was rejected and lists any refusal.

## 1.5.2

### Fixed

- **Approving a request no longer looks stuck.** An approval takes a few seconds (the change is applied, the store reloads, and the console refreshes), and all the button did meanwhile was grey out. It now spins and says **Approving…**, the other buttons on that card are locked so a second decision cannot start, and a line under it says the decision is being applied. Reject, Approve all, Approve and deploy, and a credential approval do the same.
- The same busy state on every other slow console write: saving or creating a tool or identity, enabling or disabling a tool, creating or rotating a credential, changing your password, and the **Yes, …** button of a delete or rotate confirmation.

## 1.5.0

A rejected `/mcp` call now says where it came from, so a client with a stale token can be found.

### Added

- **`auth_failure` records on `/mcp` and `/admin/mcp` name the caller.** `client` is the caller's address (the forwarded one behind a trusted proxy, see `--trusted-proxies`), with `method`, `path` and the client's `user_agent`, and `detail` ends in `from <address>`. When the token was valid but used on the wrong endpoint (an admin token on `/mcp`), `identity` says whose it was. When a bearer token was sent, `fingerprint` holds the first 12 hex digits of its `token_lookup` (SHA-256), never the token. Repeated failures with one fingerprint are one stale token; matching it against the `token_lookup` values in an older `identities.yaml` says which identity it belonged to. Before this, only console sign-in failures recorded an address, and an agent somewhere on the LAN with an old token showed up as an anonymous `unknown_token` loop.
- **The Audit log fills in failed sign-ins.** Who shows the identity or, for an unknown token, the address; What shows the request (`POST /mcp`); Detail reads `unknown_token · from 10.10.110.102 · token a1b2c3d4e5f6 · python-httpx/0.28`. Records written before 1.5.0 look as before. The Overview feed reads "Sign-in failed (unknown_token) from 10.10.110.102".

## 1.4.1

### Fixed

- **One click on "Yes, rotate token" now rotates once.** After a rotation, the confirm question stayed open under the new token, so a second click issued yet another token without asking again. The token that had just been copied stopped working, which looked like the token had been rotated on its own. The question now closes as soon as the write succeeds, on the Identities, Tools and Credentials pages alike. It stays open with the error when the write fails.
- **A rotated token now appears in the identity's own card**, right above its buttons, instead of at the top of the page where it went unseen on a long list. Every one-time secret (a rotated token, a new identity's token) scrolls into view and has a **Copy** button. On a plain-HTTP LAN deployment, where browsers withhold the clipboard API, the button selects the token and copies it with the browser's copy command.

## 1.4.0

The Integrations library is gone. gatekeeper builds tools from an HTTP API (or a binary, a JSON-RPC method, an opencode operation) directly; a hard-coded list of 25 products with starter tools added nothing an admin agent or the tool editor needed, and every upstream API change made it a little more wrong.

### Removed

- **`/app/tools/integrations`** and its **Integrations** button on the Tools page, along with `GET /api/v1/integrations` and `GET /api/v1/integrations/{key}/logo.svg`.
- **`gatekeeper integration list` / `gatekeeper integration show <key>`.**
- `integrations.py` (the 25 service definitions and their logos) and the README screenshot.

### Changed

- **Toolkits → Reference YAML** now shows one starting block per executor (`local`, `docker`, `http`, `ssh`, `truenas`, `file`, `google`, `microsoft`, `opencode`, `agent`) instead of one per product. Each keeps the safe defaults the old blocks had: a header credential, a `CHANGEME` host, and an `allowed_cidrs` placeholder that matches no real host, so an unedited paste fails closed. `config/examples/toolkits.yaml` stays the long form.
- `config/examples/tools.yaml` gains `drive.search`, the worked example of a `switch:` mapping that used to live only in the Drive integration.

### Upgrading

Nothing to change in a deployment: tools created from an integration are ordinary tools in `tools.yaml` and keep working. A bookmark to `/app/tools/integrations` now finds no such tool; scripts calling `gatekeeper integration` get a usage error.

## 1.3.1

The console works on a phone. Nothing changes on a desktop browser.

### Changed

- **Navigation on a phone.** The row of eleven links that scrolled sideways at the top is replaced by a tab bar at the bottom (Overview, Requests with its open count, Tools, Audit, More). **More** opens a sheet with every page, the version, who is signed in, and **Sign out**, which a phone could not reach at all before. The bar sits above the home indicator on notched phones (`viewport-fit=cover` plus safe-area padding).
- **Audit log on a phone** is a list, one entry per block (time, kind and outcome on top, who → what below, the reason underneath), instead of a six-column table squeezed to a few characters per column. The filter fields take the full width.
- Overview and Stats tiles sit two to a row on a phone instead of one, and the access map keeps the identity column in place while the toolkit columns scroll.
- Buttons are a little taller on touch screens, and text fields use 16px type below the `sm` breakpoint, so iOS no longer zooms the page when a field gets focus.
- The browser bar follows light and dark mode (`theme-color` per scheme), and the console opens full-screen when added to the home screen.

### Fixed

- A long tool ID in a change request's review ran past the card on a narrow screen; it wraps now.

## 1.3.0

The console updates itself. A new change request, a tool call, or a change someone else made shows up on the page you have open, without a reload.

### Added

- **Live updates.** `GET /api/v1/events` is a Server-Sent Events stream for a signed-in console. When something is audited (a call, a proposal from `/admin/mcp`, a decision, a sign-in, a tool or identity change), it sends the names of the pages that are now out of date, such as `requests` or `audit`, and the console refetches those through the normal API. The stream carries topic names only, never IDs, values or agent text.
- The sidebar says **Live** while the stream is up and **Polling** when it is not. While live, pages stop their 15-second polling (a two-minute safety poll stays); without the stream they poll as before. After a dropped connection the console refetches everything once it is back.

### Changed

- `gatekeeper serve` gives open requests five seconds on shutdown (`timeout_graceful_shutdown`) and then closes them. Without that, an open console tab would hold up every shutdown, because its stream never ends by itself.
- The stream ends when its session does (sign-out, expiry, a password change, a deleted identity), checked every 15 seconds, and is reopened by the browser every ten minutes. At most 64 streams are open at once; beyond that the console polls.

### Fixed

- **An open edit form could overwrite a change made elsewhere.** The identity and tool editors sent the ETag of the latest read of the list, and anything that reread the list while the form was open (a window refocus before, live updates now) moved it forward, so a save based on an older view went through instead of answering "Changed elsewhere". They now send the revision the form was opened on.

### Upgrading

- Behind a reverse proxy, the stream needs response buffering off for `text/event-stream` and a read timeout above 15 seconds. nginx honours the `X-Accel-Buffering: no` header gatekeeper sends. If the proxy cannot stream, the console falls back to polling. See docs/DEPLOYMENT.md, "Behind a reverse proxy".

## 1.2.0

A credential slot with the wrong header or kind can be repaired in place, keeping its stored secret.

### Added

- **`admin.cred_update`** proposes a new `kind`, `header`, `probe_url` and/or name (`new_name`) for an existing credential slot. Fields left out stay as they are. It always waits in `/app/requests` (Change tab), where the reviewer sees the before and after, and a normal Approve applies it: the encrypted value, its rotation overlap and the slot's bindings are untouched, so nobody pastes the secret again. Before this, a slot with a wrong header (a `jellyfin` token sent as `X-Emby-Token` to a server that wants `Authorization`) could only be fixed with a throwaway anchor slot, two `credential_bind` approvals, a delete, a new `cred_propose` and a second paste of the same token.
- Nothing value-shaped is accepted (`value`, `secret`, `token`, ...). A kind only changes within one value shape: the token kinds `api_key_header`, `bearer`, `url_path`, `url_query` and `ws_api_key` are interchangeable, while `basic`, `docker_tls`, `oauth2`, `ssh_private_key` and `ssh_password` stay what they are, since the value cannot be read back to check it. A header must be a valid header name, so it cannot carry a line break into a request.
- A rename is refused while any toolkit or destination references the slot, at proposal time and again at approval, because the binding is Tier 1 and would dangle. Changing kind or header on a bound slot is allowed, since the binding is by name.
- An approved update clears the slot's `suspect_status` and probe result, which described the old header, and probes again when a probe URL is set. It is audited as `credential_update` with the changed field names, the kind and the header name, never the value.
- The proposal is checked for staleness against that one slot's kind, header, probe URL and creation time. Another approved change to the slot makes it stale; a failing call marking the slot suspect, or a rotation, does not. Listing the queue closes it when the slot has been deleted, or when a rename's new name has been taken.

## 1.1.2

A review of every console page on a desktop browser, with the bugs it found fixed. Nothing about configuration, the API's shape or `/mcp` changes.

### Fixed

- **Stats counted the wrong span.** "Last 24 hours" counted only the newest 200 records and showed the "most recent part only" notice on any busy day; 7 and 30 days stopped at 1,000 and 2,000 records and could include records older than the window. Each window now reads exactly its own span from the audit log (bounded by the same 2 MiB tail as before), and the notice only appears when that tail really ends inside the window.
- **Badges and long values ran off their card.** A card header with a long ID and three badges (Identities), or a long path root (Toolkits), went past the card's edge on a narrow window. Headers wrap now, and a single long value wraps inside its pill.
- **Audit log columns.** The tool column broke IDs mid-word (`stacks.res` / `tart`) while the detail column had room to spare. IDs now stay whole and the detail column takes the wrapping. The filter form follows the URL on back/forward, and a **Clear** button resets it.
- **Tool page.** It showed an empty parameter table with only a header for a tool without parameters, and nothing about the tool besides its YAML. It now shows the title, description, toolkit, who it is granted to, scopes and limits first, and says "None" when the tool takes no arguments.
- **Links that looked like buttons were a button inside a link** (New tool, Integrations, Edit, Reference YAML, Cancel): invalid HTML that took two Tab stops. They are plain links styled as buttons now. Buttons default to `type="button"`, so none can submit a form by accident.
- **Sidebar on a short window.** The navigation did not scroll, so on a laptop screen with little height the identity and **Sign out** could sit below the fold with no way to reach them.
- **Chart tooltips in dark mode** were a white box; they follow the theme now.
- **Overview feed.** A change request showed as `pending_propose W62JG2Wr01` (a random ID, broken mid-word); it now reads "orchestrator proposed tool_enable". Toolkit proposals, deploys and credential changes read as sentences too. Stat tiles say "1 identity", not "1 identities".

### Added

- **Filter on the Tools page** by ID, title, toolkit, category or grantee. The filter is kept in the URL (`?q=`).
- The YAML editor no longer soft-wraps long lines, which made a wrapped value look like a new key.
- The reason field of a Reject, and the value field of a credential approval, take the focus when they open.

## 1.1.1

### Fixed

- **An old `/ui` link keeps its query.** `/ui/requests?tab=toolkit` used to redirect to `/app/requests` and drop `?tab=toolkit`; it now lands on `/app/requests?tab=toolkit`. The target still always starts with `/app/`.
- **Sign-in returns to the page you opened.** Opening any console page while signed out goes to the sign-in form, and signing in used to land on Overview. It now goes back to the page you opened, query included.

## 1.1.0

The change-request archive is paged by the API, and a credential proposal whose name has been taken no longer sits in the queue forever.

### Added

- `GET /api/v1/requests/decided?limit=&cursor=` returns approved, rejected and stale change requests, newest decision first, with `next_cursor` and `total`. A decision made between two pages does not repeat an item on the next one. `GET /requests/pending` is unchanged and still returns everything.
- The Requests page polls only the open proposals and loads the archive from the new route a page at a time, instead of fetching the whole queue every 15 seconds.

### Fixed

- **A `cred_propose` whose name was taken in the meantime is closed, not left pending.** When the credential store did not exist yet at propose time, nothing marked such a proposal stale: filling it in was refused with "already exists" on every try, and it stayed pending. Listing the queue (console or `admin.pending_list`) now closes it as `stale` with the reason "A credential with this name exists now", and filling it in answers `409` and closes it. A proposal for a free name is not touched. The old console behaved the same way, so this predates 1.0.0.
- README: the audit log page never had an export; the text now says what it does (search and filter) and where the log lives.

## 1.0.0

The console at `/app` is now the only console. The server-rendered HTML console at `/ui` (`ui.py`, about 6,800 lines) is gone. Bookmarks to `/ui` still land on the same page, and nothing in `toolkits.yaml`, `tools.yaml`, `identities.yaml` or the credential store changes.

This is a major release because a deployment may need one adjustment: a reverse proxy that forwards only `/ui` and `/mcp` must now also forward `/app` and `/api/v1`.

### Upgrading

- **Reverse proxy.** Forward `/app`, `/api/v1` and `/ui/oauth/` (plus `/mcp` and `/admin/mcp` as before). `/` and the rest of `/ui` only redirect.
- **OAuth.** Nothing to change at Google or Microsoft: the callbacks are still `/ui/oauth/google/callback` and `/ui/oauth/microsoft/callback`, the redirect URIs you registered. Start a sign-in from **Credentials** in `/app` (the Connect button). The old `/ui/oauth/*/authorize` pages are gone.
- **Home-screen shortcut.** A console added to a home screen from `/ui` opens and then redirects. Add it again from `/app` to get the new manifest (`/app/manifest.webmanifest`).
- **Scripts that read `/ui` pages.** Use the JSON API at `/api/v1` instead. It takes the same console password, and its schema is served at `/api/v1/openapi.json` to admins. A form post to `/ui` now gets `410 Gone` and changes nothing; it is not replayed against the API.
- Sign-in, passwords, roles and `gatekeeper serve --ui` are unchanged. Anyone signed in to `/ui` signs in once more at `/app`; a `/ui` session never carried over.

### Changed

- `GET /ui/<page>` answers `308` to `/app/<page>`, and `GET /` answers `303` to `/app/`. Any other method under `/ui` gets `410`.
- The OAuth callback always ends with a redirect to `/app/credentials?oauth=<result>`. A missing, expired or reused state now reports `state_mismatch` there instead of rendering a page.
- The web-app manifest and icon moved to `/app`. The `/ui` manifest, icon and the never-registered service-worker stub were removed, along with `src/gatekeeper/_pwa`.
- FR-11.9's policy (`script-src 'self'` plus Trusted Types on `/app`, `default-src 'none'` on `/api/v1`) is the only console CSP. The `/ui` nonce and hash policy no longer exists.
- `AGENTS.md`: the "`querySelector('form')` grabs the logout form" pitfall is retired with the page it described.

### Fixed

- **API writes accept a destination-qualified tool ID.** A toolkit with destinations lists `docker.compose_up@nas1` and `@nas2`. `PUT /api/v1/tools/<id>`, `PUT .../enabled` and `DELETE` on such an ID used to answer 400. They now edit the one definition on disk, as the old form did; the bare ID still works. The console was not affected because it sent the bare ID.

### Security

- Every security property the `/ui` tests pinned is now asserted against `/api/v1` (`tests/test_api_security.py`), including:
  - a console session never authenticates `/mcp`, `/admin/mcp` or `/metrics`, even with the cookie sent by hand;
  - the console password is not an API token;
  - sign-in gives one answer for an unknown identity, a wrong password and an agent;
  - only a trusted proxy can set the audited client address and the cookie's `Secure` flag;
  - another session's CSRF token is refused;
  - a role change, rename, token rotation or deletion ends that identity's sessions;
  - FR-4.11 holds across every route in the app;
  - Tier 1 refuses an over-ceiling, foreign-binary or free-text tool over HTTP;
  - stale and still-referenced request decisions are refused.
- Store-level admin tests moved to `tests/test_store_admin.py`, and the OAuth tests now drive the API-started flow.

## 0.57.0

The React console at `/app` now has the last three things only `/ui` had: Stats, Docs and OAuth sign-in. Nothing is lost when `/ui` goes away in 1.0.0.

### Added

- **Stats page** (`/app/stats`) with 24 h, 7 d and 30 d windows: call totals, success rate, an activity chart, calls per toolkit and per identity, latency (avg and p95) and admin actions. API: `GET /api/v1/stats?window=`.
- **Docs page** (`/app/docs`) showing the bundled README, Requirements, AGENTS and Release Notes. The console's Markdown renderer now also handles `#`/`##` headings, numbered lists, fenced code, tables and links, still as React elements. API: `GET /api/v1/documents` and `GET /api/v1/documents/{slug}`.
- **Sign in with Google or Microsoft from `/app/credentials`.** For each oauth2 credential a toolkit names, a Connect button starts the flow, shows the redirect URI and scopes, and links to the provider's consent page. You come back to the Credentials page with a banner saying whether it worked. API: `GET /api/v1/oauth/providers` and `POST /api/v1/oauth/{provider}/authorize`.

### Changed

- The OAuth callback paths are unchanged (`/ui/oauth/google/callback`, `/ui/oauth/microsoft/callback`), so redirect URIs already registered with Google or Microsoft keep working. A flow started from `/app` returns to `/app`; one started from `/ui` still returns to `/ui`.
- The provider code moved from `ui.py` to `oauth.py`, and the stats and docs helpers moved to `api/service.py`; `ui.py` imports them from there. Both consoles share one sign-in state store.
- The Overview's pending-requests notice links to `/app/requests` instead of `/ui/requests`.

### Security

- `POST /oauth/{provider}/authorize` needs a console session, role `admin` and `X-CSRF-Token`, and writes the same audit record as `/ui`. Its answer has the consent URL (which must carry the client ID), never the client secret or a token. The callback's redirect back to `/app` carries only a result code and two names; the page shows its own text for the code, so nothing the provider sent is reflected.
- `/documents/{slug}` picks from a fixed list; no part of the request reaches a file path.

## 0.56.0

Phase 3b of the console migration: agent requests are decided in the React console at `/app`. Everything `/ui` does is now possible there too.

### Added

- **Request decisions in `/api/v1`:**
  - `POST /requests/pending/{id}/approve` and `.../reject` (with an optional reason).
  - `POST /requests/pending/{id}/credential` approves an agent's credential proposal with a value you type; the agent proposes only the name and kind.
  - An approve-all route (`POST` on `approve-all` under `/requests/pending`) applies exactly the listed proposals, oldest first, each on its own, and reports any that were refused.
  - `POST /requests/toolkits/{id}/deploy` (requires `{"confirm": true}`) and `.../reject`.
  - Pending items now carry a `review`: a one-line summary, the tools they name with whether each exists and is enabled, a grant change shown as a diff, and why a stale item cannot be applied. Toolkit proposals carry the YAML that deploying would write.
- **Requests page in the React console** with Change and Toolkit tabs, refreshed every 15 s, and an open-request count in the sidebar.
  - Each card has approve and reject, and a credential proposal has a password field for its value.
  - "Approve all" lists what it is about to apply before it runs.
  - Deploying a toolkit spells out what changes, including a redirected credential binding or a `run_as` change, and needs a ticked acknowledgement.
  - Decided items move to a paged archive.

### Security

- These routes are reachable only with a console session, role `admin`, a writable configuration and `X-CSRF-Token`; there is still no path to them from `/admin/mcp` (FR-2.8). They take no `If-Match`: each acts on one proposal by ID, and the stores refuse a proposal that is no longer pending or whose target changed since it was made. Agent-written text (actor, payload, reasons) is rendered as text. A typed credential value never appears in a response or the audit log.

## 0.55.0

Phase 3a of the console migration: the React console at `/app` can now change tools, identities, credentials and your own password. Pending requests are still decided on `/ui`.

### Added

- **Write endpoints in `/api/v1`** (`api/writes.py`), each calling the same store method as the matching `/ui` form:
  - Tools: `POST /tools` and `PUT /tools/{id}` take one definition as YAML and check it against Tier 1, `PUT /tools/{id}/enabled` enables or disables it, and `DELETE /tools/{id}` removes it (the full definition goes to the audit log).
  - Identities: `POST /identities` creates one and returns its API token once, `PUT /identities/{id}` changes role, grants, scopes, ID or console password, `POST /identities/{id}/token` rotates the token, and `DELETE /identities/{id}` removes it. Sessions end by the same rules as on `/ui`.
  - Credentials: `POST /credentials`, `POST /credentials/{name}/rotate` (with an optional overlap) and `DELETE /credentials/{name}`. Values go in and never come out.
  - `PUT /account/password` changes your own password for any role, needs the current one, and signs out your other sessions.
  - `GET /tool-scaffold` returns the starting YAML for a new tool, and each integration tool now carries its YAML.
- **Write flows in the React console.** A YAML editor for new and existing tools (also pre-filled from an integration), enable/disable and delete on a tool's page; create, edit, rotate and delete on Identities, with the new token shown once; create, rotate and delete on Credentials, with values only in password fields; and a password form on Account. A conflicting edit shows "Changed elsewhere" with a reload instead of overwriting, and destructive actions ask once before they run. Write controls are hidden from viewers and on read-only deployments.

### Security

- Every write needs a console session, role `admin` (except your own password), a writable configuration, `X-CSRF-Token` and `If-Match`; a missing `If-Match` is a 428 and a stale one a 412, before anything is written. Request bodies reject unknown fields. Tests check each write route against that order, and that issued tokens and credential values appear neither in later responses nor in the audit log.

## 0.54.0

Phase 2 of the console migration: a React console at `/app`, read-only, served by gatekeeper itself. `/ui` is unchanged and remains the place to make changes.

### Added

- **The React console at `/app`** (`frontend/`, Vite + React 19 + TypeScript strict). Its pages are Login, Overview (stats, 12 h activity chart, recent events, filterable access map), Tools (cards and matrix, each definition with its YAML, the integrations gallery), Identities, Credentials (metadata only), Toolkits (plus copyable reference YAML), Audit log (filters, infinite scroll) and Release notes. Overview and Audit refresh every 15 s.
- **A typed client.** TypeScript types are generated from the API's OpenAPI schema (`frontend/openapi.json` → `src/api/schema.d.ts`). The fetch client adds `X-CSRF-Token` to every mutating request and `If-Match` from the last read's `ETag`, and turns a 412 into a `ConflictError`.
- **`/app` serving** (`api/web.py`). `index.html` is `no-store`, hashed assets under `/app/assets/` are `immutable`, other paths fall back to the SPA, responses are gzipped, and nothing outside the build directory is readable.
- **Dockerfile node stage.** It builds the console with `npm ci --ignore-scripts` on a digest-pinned `node` image and copies the result into the package as `gatekeeper/_web/`. The runtime image stays Node-free.
- **CI `frontend` job.** It runs `npm ci --ignore-scripts`, `npm audit --audit-level=high`, a check that the generated API types match the server's schema, `tsc`, eslint, vitest and the build. The image now also waits for this job. Dependabot covers `frontend/`.

### Security

- **New console CSP for `/app` (REQUIREMENTS.md FR-11.9):** `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'`. There is no inline script, no `eval` and no CDN. Trusted Types are enforced, and eslint rejects `dangerouslySetInnerHTML`/`innerHTML`. Audit values and release notes are rendered as text, and integration logos load as `<img>`. `/ui` keeps its script-free policy until the cutover.

## 0.53.0

Phase 1 of the console migration: a typed JSON API at `/api/v1`, inside the same process and sharing every store with `/ui`. Read-only for now; the legacy console is unchanged and stays the place to make changes.

### Added

- **`/api/v1` (FastAPI, `src/gatekeeper/api/`).** Mounted only with `serve --ui`. Endpoints: `session` (sign in with the console password, sign out, who am I), `account`, `overview` (stats, 12 h activity series, recent events, access matrix), `tools` and `tools/{id}` (with the definition's YAML), `integrations` (with each logo as an image), `identities`, `credentials` (metadata only), `toolkits` and `toolkits/reference`, `requests/pending`, `requests/toolkits`, `audit` (filters and cursor pagination) and `release-notes`.
- **Same rules as the console.** Session cookie only (`HttpOnly`, `SameSite=Strict`, path `/api/v1`, `Secure` over HTTPS); an `Authorization: Bearer` header is refused on every API route, so an agent token never reaches console capabilities. Viewers read, admins write, and read-only mode refuses writes. Mutating requests need `X-CSRF-Token`, and resources carry `ETag: <store revision>` so writes can require `If-Match` (412 on a stale revision, 428 without one). Denials write the same `admin_denied` audit records as `/ui`.
- **Pydantic response models are the output boundary.** The credential model has no value field and the identity model has no hash field, so neither can be serialised by accident. A test scans every API response for a known credential plaintext and its ciphertext.
- **OpenAPI schema** at `GET /api/v1/openapi.json`, admin only; `python -m gatekeeper.api` prints it. There are no Swagger/ReDoc pages, which would need inline and third-party scripts.

### Changed

- **One session store and one login throttle for `/ui` and `/api/v1`.** A password change or deleted identity signs out of both, and failed sign-ins on either count against the same budget.
- **Console read helpers moved out of `ui.py`** into `api/session.py` (sessions, throttle) and `api/service.py` (audit reader, call statistics, toolkit and credential summaries). `ui.py` re-exports them under their old names; `admin.toolkit_list` and `admin.cred_list` now build their answers from the same helpers as the API.
- **New runtime dependencies:** `fastapi` and `pydantic`, pinned in `constraints.txt`.

## 0.52.0

Removes the recovery supervisor and its Hermes integration. Gatekeeper is back to tool execution, permissions, audit and artifact serving; Hermes's native orchestration handles results, wakes and follow-ups. **Breaking for one case:** a `toolkits.yaml` whose `recovery:` block still enables anything no longer loads (see Migration).

### Removed

- **Recovery supervisor** (`recovery.py`, 0.48.0–0.51.0): incidents and `recovery.yaml`, the background scheduler, cooldown checks, rescue consultation, the decision-provider interface (including the unimplemented Jev provider), and continuation through a Hermes adapter.
- **`POST /recovery/events` and `GET /recovery/incidents`.** Both answer 404.
- **Recovery correlation.** `_meta.hermes` is no longer read, and `_hermes_recovery` is no longer stripped from calls or reserved as a parameter name. It is now an ordinary unknown argument (`param_unknown`).
- **Recovery holds.** The denial reason `recovery_hold` and the recovery guidance appended to tool results are gone. Every other check, including rate limits, scopes and the general denial handling, is unchanged.
- **Hermes recovery adapter, sidecar and contract** (`contrib/hermes-recovery-adapter/`, `docs/HERMES_ADAPTER.md`, `docs/HERMES_TELEGRAM_SUPPORT.md`). The image no longer builds or serves the artifacts `hermes-adapter-contract` and `hermes-recovery-adapter`, and the GitHub release no longer attaches them. CI no longer collects the adapter's tests.

### Kept

- **Artifact Store and `artifact` executor**: MCP tools, `GET /artifacts/…`, manifest, sha256 verification and `transfer` are unchanged. `artifacts.SOURCES` is empty, so the image ships a commit-bound manifest with no artifacts, and the release still attaches it. `build()` takes an explicit `sources` list for tests and future sources.

### Migration

- **`recovery:` block in `toolkits.yaml`.** If it enables anything (`enabled: true` at any level), load fails with a message that names the removal. If everything in it is disabled, it loads with a warning. Delete the block in either case.
- **`artifact` toolkit that allows only the removed artifacts.** It loads with a warning, its tools answer "unknown artifact", and `/health/ready` reports it degraded. Remove the toolkit, its `artifact.*` tools and grants, and the `artifact:` scopes.
- **Left on disk on purpose.** `recovery.yaml`, the credentials the block named, the handover directory and the Hermes-side journals are not deleted. `docs/DEPLOYMENT.md` ("Removed: recovery supervisor") lists what can be archived later.

## 0.51.0

Documents the supported Telegram message-injection interfaces and recovery limits of unchanged official Hermes v0.21.6. Automatic Telegram recovery remains disabled; Gatekeeper and the Artifact Store remain available.

### Changed

- **Explicit Hermes Telegram support assessment.** `docs/HERMES_TELEGRAM_SUPPORT.md` records the pinned official image/source, supported `PluginContext.inject_message` routing and native session serialization, and the missing stop-suppression and recovery-idempotency guarantees. Live Telegram delivery remains unproven because the local official test instance has no test bot configured.
- **Adapter contract, adapter README and roadmap** distinguish ordinary queued status-check messages from Gatekeeper's stronger atomic recovery contract. The permitted deployment uses unchanged official Hermes images. The experimental Gateway patch and custom test image remain outside this release.

## 0.50.0

Release-bound artifacts: Homelab gets the Hermes adapter contract and the adapter package from Gatekeeper itself, bound to the release commit, with no manual transfer.

### Added

- **`artifact` executor** (`artifacts.py`, `execute_artifact.py`). It has four operations, `list`, `info`, `read` (text artifacts) and `transfer`, and no path, URL or target parameter. `transfer` copies an artifact into the toolkit's Tier 1 `handover_dir` as `<id>/<version>/<file>`. It writes to a temp file, verifies the sha256 before the rename, is idempotent for identical content, and refuses to overwrite a different file. Access requires the artifact to be in `allowed_artifacts` and the caller to hold the scope `artifact:<id>`; otherwise the answer is indistinguishable from an unknown artifact.
- **`GET /artifacts/{id}[/{version}]`**: an authenticated download with the same gates, serving the bytes through the same verified read as `transfer`, with `X-Artifact-SHA256` and `X-Artifact-Commit` headers. Every download is audited.
- **Artifacts built from the repository into the image.** `docs/HERMES_ADAPTER.md` and `contrib/hermes-recovery-adapter/` (the adapter now lives in this repo) are packaged deterministically with a manifest bound to the commit; CI passes the commit as `GATEKEEPER_COMMIT`. The release job copies those exact files out of the published image and attaches them to the GitHub release. Nothing is uploaded; git is the only source.

### Changed

- **CI collects the adapter's regression tests** (`contrib/hermes-recovery-adapter/tests`).

## 0.49.0

Recovery contract v1.1: correlation for MCP clients without per-call `_meta`, integrity checks on every link that can lead to a continuation, Hermes recovery ownership, and durable proof that a continuation started. Recovery stays off by default.

### Added

- **Reserved argument `_hermes_recovery`.** It carries the same correlation object as `_meta.hermes`, for clients whose MCP stack has no per-call `_meta` (Hermes v0.21.6). `server.on_call_tool` strips it from every call before validation, also while recovery is off, so it is never validated, executed or audited as a parameter. A tool that declares a parameter of exactly that name is refused at catalog load; other names, including ones starting with `_`, are unaffected.
- **Conflicting correlation carriers are refused.** When `_meta.hermes` and `_hermes_recovery` are both present and differ, the call gets no recovery at all and is logged as `correlation_rejected`; the call itself still runs through every normal check.
- **Integrity checks before anything is continued.** An open incident is pinned to the session and profile that opened it, so calls claiming the same task from elsewhere are ignored. Before a recovery is spent, the adapter's `/status` must confirm the session/task mapping and echo the reference; a 404/409 or a mismatched echo blocks the incident as `blocked:session_mapping_failed`.
- **Hermes recovery ownership.** A `/status` with `recovery_owner: "hermes"` and `recovery_until`, or a `/continue` rejected with `internal_recovery`, defers the continuation until that deadline at no recovery cost, at most 3 times per incident. Hermes ownership without a deadline suppresses the incident.
- **Stop reason `unmapped`.** Accepted on `/recovery/events` and in `/status`, and never continuable: the adapter reports it for an exit it cannot map (or an interruption of unknown origin), and a cooldown continuation already scheduled for that incident is withdrawn.
- **A newer turn supersedes the incident.** A `turn_stopped` for a turn newer than the incident's, which Gatekeeper did not start and which reports `gatekeeper_attempts: 0` (for example the user's own next message during a cooldown), suppresses the incident as `superseded_by_newer_turn`; Gatekeeper never advances an incident's turn from an event alone. Found in the live acceptance test.
- **Durable "started" evidence.** The supervisor accepts the adapter's `/status.last_continuation` record (and `/continuation` states `started`/`finished`) as proof that the resumed turn started, even if that turn ended before the next poll. `/continuation` state `lost` is handled like `rejected`.

### Changed

- **`docs/HERMES_ADAPTER.md` is now contract v1.1.** It specifies the adapter's durable continuation journal (accepted → admitted → started → finished, or rejected/lost), which commits acceptance and idempotency before the turn starts, and defines crash handling between acceptance, start and answer.

## 0.48.0

A bounded recovery supervisor for stuck Hermes tasks, off by default (`recovery.enabled: false`).

### Added

- **`recovery.py`: incidents per Hermes task.** When the flag is on and Hermes sends `_meta.hermes` on `tools/call`, Gatekeeper records failed attempts in `recovery.yaml`. Incidents are keyed by installation, board, task and task generation, and ordered by `turn_seq`. The installation is derived from the identity, never taken from the client.
- **Fixed rules, in order.**
  - An explicit user stop is never overridden.
  - Completion or cancellation closes only that task and generation.
  - A permission denial is blocked with one opaque-safe text.
  - Rate limits and client-reported cooldowns get a single later check.
  - An `unknown` outcome gets "check status first".
  - Repeated failures without progress get targeted guidance, or one rescue consultation.
- **Hold on re-running an UNKNOWN-outcome mutation.** An exact repeat (same task, tool and scopes) is refused with the new audited denial reason `recovery_hold`. The hold lasts until a successful read on the same toolkit, or until `uncertain_hold_seconds` pass.
- **Optional rescue consultation.** OpenAI-compatible, configured with an explicit `base_url`, `model` and `reasoning_effort`, a timeout, a token budget and an hourly cap. There is no default model. The model id is checked against `GET /models` first. No tools are offered, at most one consultation runs per incident, and the answer is passed on as untrusted advice. A failure ends as `blocked:rescue_failed`.
- **Continuation of the original session through a Hermes-side adapter.** Gatekeeper calls `/status`, `/continue` and `/continuation`, HMAC V2 signed. Each continuation carries `expected_turn_seq` and a stable idempotency key. After an ambiguous delivery, Gatekeeper queries the adapter rather than re-sending blindly. A user message that wins the race costs no recovery.
- **Staged evidence.** An incident moves from accepted to started to active (an executed call that carries the `continuation_id`), then to recovered (the task owner reports progress) and resolved (the task completes), each with its own deadline. Idle incidents are reconciled against `/status`, which covers a Hermes crash that could not emit its own stop.
- **`POST /recovery/events` and `GET /recovery/incidents`.** Lifecycle events and read access use a plain authenticated route outside the MCP tool surface, so they keep working while the client's breaker is open.
- **Optional decision-provider interface (`recovery.decision`), off.** It may choose among the actions the fixed rules still allow, in shadow or active mode, with fallback to the deterministic choice. No provider is registered: Jev is unverified, and enabling `recovery.decision` fails at startup.
- Structured `gatekeeper.recovery` log lines and `"kind": "recovery"` audit records carry incident, task, consultation, continuation and decision ids. They never carry prompts.

### Notes

- **Coverage (v1).** A turn that stops without a prior Gatekeeper failure is not recovered.
- **Hermes adapter.** It is **not** part of this release; the contract is `docs/HERMES_ADAPTER.md`. All tests use loopback mocks, and no live round trip has been demonstrated.
- **Rollback.** Set `recovery.enabled: false` and SIGHUP.
## 0.47.5

Documentation only: the roadmap now tracks retention for decided proposals as a deferred follow-up.

### Changed

- **`docs/ROADMAP.md` lists "Retention for decided proposals" under "Not implemented".** `pending.yaml` and `toolkit_proposals.yaml` keep every decided item forever; 0.47.3 removed the per-page cost, but each propose/decide still re-parses and rewrites the whole file. The entry records the current cost, why it is deferred, and when to revisit it. No runtime behavior changed.

## 0.47.4

A slow console page no longer holds up agents' MCP calls.

### Changed

- **Console read pages render on a worker thread instead of the asyncio event loop.** Every page behind the console's session guard (overview, access, tools, identities, credentials, requests, stats, audit, docs) built its HTML synchronously on the loop that also serves `/mcp`, so a slow page stalled every concurrent tool call until it finished. Rendering now runs via `asyncio.to_thread`, the same way console password checks have since 0.47.1. Page output, sessions, CSRF and caching headers are unchanged.

## 0.47.3

Every signed-in console page is fast again on a deployment with a long proposal history: `/ui/credentials` and its siblings drop from about 1.5 s to a few milliseconds, `/ui/requests` from about 6 s.

### Fixed

- **`pending.yaml` and `toolkit_proposals.yaml` are no longer re-parsed on every page.** The sidebar's pending-requests badge read both files in full on every console request with PyYAML's pure-Python loader, and decided proposals are kept as history, so the cost grew with every approval - about 1.4 s per page at ~465 entries. Both stores now parse once per distinct file content (keyed by a SHA-256 of the bytes, so a rewrite is seen on the very next read) with libyaml's `CSafeLoader` when available, and hand each caller its own copy.
- **The `/ui/requests` archive is rendered only when asked for.** Approved, rejected, stale and deployed items used to ship as hundreds of cards inside a collapsed `<details>` - over 1 MB of HTML. The archive is now a single "Archive (N) - Show" row; `?archive=<page>` shows it 25 items a page, newest first.

## 0.47.2

The `file` executor no longer reports itself unready: `/health/ready` and the readiness gauge now agree with the calls that were succeeding all along.

### Fixed

- **`/health/ready` no longer reports `degraded` with `executors.file=false` on a working `file` toolkit.** The in-process `file` executor never had a branch in the readiness probe, so it fell through to the catch-all result meant for an *unknown* executor and was recorded as not ready on every probe, while `file.read`/`write`/`patch`/`list` calls kept returning `ok`.
- **`gatekeeper_executor_ready{executor="file"}` now reads 1** for a `file` toolkit with roots, instead of a permanent 0. A `file` toolkit that declares no `path_roots` still reads 0 - it denies every call, so unready is the honest answer. The roots are not stat-ed: a `run_as` toolkit's roots can be unreachable for the server process and perfectly usable for the user its operations run as.
- No other executor's readiness, the probe's concurrency, the per-destination keys or the metrics format changed.

## 0.47.1

Console login no longer stalls unrelated requests while checking a password.

### Changed

- Password verification for `POST /ui/login` now runs on a worker thread instead of blocking the asyncio event loop for the duration of scrypt. The hashing cost, login behavior, and public API are unchanged.

## 0.47.0

Console page weight and audit rendering latency are substantially reduced without changing the data users see or the cache policy protecting it.

### Changed

- **The release-notes modal now renders only the newest three release sections.** A link to `/ui/docs?doc=release` keeps the full changelog one click away. This cuts every console page from about 290 KB to about 95 KB, and compressed wire bytes from about 90 KB to about 5 KB.
- **`read_audit` now reads backwards in 256 KiB chunks and stops at the requested limit.** Audit page renders fall from about 80 ms to about 2 ms instead of parsing the full 2 MiB window to display its newest rows.
- Both optimizations preserve ordering, filtering, the `truncated` flag, and `no-store` behavior.

## 0.46.9

Publishes the console work that landed on `main` after 0.46.8 without a version of its own - the mobile console and the performance pass - and closes the CI hole that let it through unreleased. Nothing in Tier 1, no executor and no credential path is touched; this release is the console and the build.

### Added

- **The console is usable on a phone.** Below the layout breakpoint the sidebar collapses into a header with a burger that toggles the navigation (CSS-only, `.nav-toggle:checked ~ nav` - no script), and interactive controls get a 44x44px minimum touch target.
- **Web-app manifest, so the console can be added to a home screen.** `/ui/manifest.webmanifest`, `/ui/icon.svg` and `/ui/sw.js` are served from package data (`gatekeeper/_pwa/*`, declared in `pyproject.toml` so the wheel and the image carry them, not just an editable checkout), and the CSP gains `manifest-src 'self'` and `worker-src 'self'`. Added to a home screen it opens in a standalone window; there is no offline mode. The service worker is a passthrough stub with no cache logic that also deletes any cache an earlier version left behind - `/ui` serves audit and permission data, which does not belong on a device - and nothing registers it: the script that did was dropped again with the `script-src` retreat below, so the console stays script-free. It is served so the retreat is reversible, not because it does anything today.
- The `script-src` retreat: the service-worker registration was the only script on an authenticated page, and rather than widen the CSP for it, it is gone. `script-src` is absent again, so `default-src 'none'` covers scripts on every page - the invariant `ui.py`'s own module docstring states.

### Changed

- The console stylesheet is no longer inlined into every HTML shell. It is served once from a content-addressed route (`/ui/static/gatekeeper.<sha256-16>.css`) with `Cache-Control: public, max-age=31536000, immutable`, and the shells link to it. The hash is derived from the stylesheet itself, so a changed style is a changed URL and no stale cache can survive an upgrade. The CSP keeps its nonce allowance and gains `style-src 'self'` for that same-origin asset; `default-src 'none'` and the absent script sources are unchanged.
- Cache policy is split by what a response carries: HTML shells stay `no-store` because they hold permission and audit data, the stylesheet is immutable and cacheable. Nothing with identity, grant or audit content became cacheable.
- Every `/ui` route is wrapped in `GZipMiddleware` (`minimum_size=500`), so the large matrix and audit pages go over the wire compressed.
- Mobile header polish: the burger sits at the left edge, burger and brand share a compact first row, and the account actions stay together in the second row. The role pill is gone from the sidebar footer - the role is on `/ui/account`, and on a phone it cost the row that the account and logout buttons need.

### Fixed

- **CI now refuses a push to `main` that is not a release.** Until now the version step took `v$version` already being tagged as "build a dev image only" and exited early with `release=false` - on `main` that silently skipped both the RELEASE.md notes check and the whole `release` job, which is exactly how cf0608f reached `main` unpublished. On a push to `main` an already-released version is now a hard error, as is a version identical to the previous `main` tip's, and the notes check is no longer reachable-around. Other branches, pull requests and `workflow_dispatch` keep the old dev-image behavior.

## 0.46.8

SSH compose recreates now run detached behind nohup sh -c with --wait and append EXIT=$? to /tmp/gatekeeper-recreate.log, so a dying MCP session can no longer half-deploy; the beacon file is the verifiable completion proof.

## 0.46.6

Dispatch wrap hardening after a detached recreate half-deploy lost the gatekeeper container.

### Fixed

- Detached ssh dispatches now run under setsid - a new session immune to sshd teardown when the recreated container dies, so compose up can no longer be killed between stop and start.
- Exact dispatch-wrap string pinned in tests.

## 0.46.5

Robustness pass on the pending-request lifecycle: a pending whose target record has disappeared no longer errors or blocks the queue, it is closed as stale wherever it surfaces.

### Fixed

- Approving a target-less pending now closes it as stale instead of erroring, for all target-based pending kinds.
- `pending_list` and `/ui/requests` sweep still-pending items whose target record has vanished, self-healing zombie entries with the same reason text; the sweep is idempotent and leaves pendings with live targets untouched.
- `apply_pending` with a missing target id closes the pending as stale instead of returning a 500.
- The sweep no-ops when `pending.yaml` is read-only.

# Releases

The notes live here, not in a web form. They go through the same review as
the code, and the workflow reads them when tagging — what is published has
been read first.

## The rule: every change is a release

**What lands on `main` is published.** No accumulated, unreleased changes;
no "we'll catch it next time."

The reason is not tidiness. gatekeeper mediates root-equivalent access to
a host. If a build is running somewhere, you must be able to say *which one*
— and that only works if every state has a version with notes. A batch
release after five changes turns five traceable steps into an indivisible
 lump, and in an incident nobody knows which one it was.

**The tag is not set by hand.** The release is triggered by the version in
`pyproject.toml`: if there is a version with no corresponding tag yet, the
workflow publishes it. This means the version bump belongs in the same
commit as the change — and whoever forgets it notices because nothing
appears.

## Procedure

Two files in the same commit as the change:

**1. `pyproject.toml`** — bump the version.

**2. `RELEASE.md`** — add a section, heading exactly `## <version>`,
without `v`. If it is missing, the workflow aborts *before* any image
reaches the registry: a version without notes is not published.

Then `git push`. After that it runs automatically: tests → image to Docker
Hub (`0.2.0`, `0.2`, `latest`) → Git tag `v0.2.0` → GitHub release with the
section from here, the image digest, and a deploy bundle.

A push without a new version only builds `<version>-dev` and publishes
nothing. This is the path for intermediate states and for changes that do
not alter behavior — it is the exception, not the norm.

`latest` always points to the latest build. Since every change is a release
per the rule above, this is almost always also the latest release. For
**production** a fixed version remains correct (NFR-5): `latest` moves, and
a redeploy would otherwise pull a different build without anyone deciding
to.

## Versioning

`MAJOR.MINOR.PATCH`. For this project:

- **MAJOR** — Tier 1 changes its meaning, or an existing deployment does
  not start without adjustment.
- **MINOR** — new toolkits, executors, UI features, or new runtime
  behavior.
- **PATCH** — bug fixes, including security-relevant ones.

**Pin the digest after deploy.** A tag can be overwritten, a digest
cannot. It is in every release.

---

## 0.46.4

Fixes the Outlook tools' action and argument contract, which could not reach the CLI in two configurations. A toolkit that spells its allowed_microsoft_actions after its tool IDs (list_messages, get_message, list_folders, send_mail) loads clean, passes every Tier 1 check and then died on argparse's "invalid choice" for every call: execute_microsoft now translates those four names to the CLI words they mean (list/get/folders/send) when the argv is assembled, after the whitelist has had its say - so a read-only mailbox toolkit still refuses a send under either spelling, and an action name the table does not know is still passed through untouched. Second, an optional parameter the agent did not supply is now left off the argv instead of denying the call, so the CLI's own defaults apply (--folder inbox, --max 10) and a tool is usable exactly as its own MCP schema documents it; a positional with no value and an argument mapping naming an undeclared parameter are still denials. google_args and microsoft_args are one function now (validate._build_cli_args) rather than two copies. Third, a boolean parameter now has a mapping that works: `switch: --raw-query` is a valueless option declaration - true emits the fixed flag exactly once, false and "not supplied" emit nothing, and the boolean itself never reaches the argv, so there is no element to smuggle a second argument through. That is the shape argparse store_true options need (drive search --raw-query, mail list --unread, both --html), which reject the "--flag true" a valued mapping emits; `flag:` keeps meaning "takes a value" for every type, so no existing tool changes. A switch is validated at load rather than at call time, because unlike a valued entry it has nothing that could be missing: catalog._parse_cli_args refuses a switch that also sets flag/positional, one whose parameter is absent or not type boolean, and one whose flag is not a single option token (no whitespace, no "=", no placeholder). The google integration's drive.search starter tool gains the raw_query switch. Docs: architecture, toolkits.yaml and tools.yaml spell out the three names for one operation (tool ID, action ID, CLI argv) and the three argv shapes a mapping entry can take; the 0.46.3 note above named the Outlook tools in a flat form (outlook_list_messages), which is neither a tool ID nor an action ID, and is corrected to the dotted tool IDs that actually ship (outlook.list_messages / outlook.get_message / outlook.list_folders / outlook.send_mail). New tests/test_cli_arg_contract.py covers the shared argv tail and the switch contract against both providers, censuses the shipped catalog (every boolean mapped as a switch, every switch behind a boolean), runs every shipped google and microsoft tool's minimal argv through the real CLI as a subprocess, and parses the switch argv with the two CLIs' own argparse grammars in-process - checking that --raw-query really arrives as raw_query is True and that --raw-query true really exits 2. No credential of any kind is involved, so nothing is sent.

## 0.46.3

Two changes. Google OAuth credentials now persist the scopes the token response granted - the refresh only asks for a subset of the grant, so tokens no longer die with RefreshError invalid_scope when the consent screen did not list every scope the fallback list assumed. Microsoft Outlook mail arrives as the second OAuth provider: a stdlib-only Graph v1.0 executor (mail list/get/folders/send via the existing google-executor shape), /ui/oauth/microsoft/authorize + callback with PKCE, offline_access kept on the stored grant, a shared _oauth_token_env materialization writing microsoft_token.json, and catalog tools outlook.list_messages / outlook.get_message / outlook.list_folders / outlook.send_mail.

## 0.46.2

Added a per-tool raw_param body mode to the http executor: a tool whose body is a free-form JSON string parameter now sends that string verbatim as the request body with Content-Type application/json instead of wrapping it under the parameter name, fixing flat-JSON upstreams like AirTrail flight save and n8n workflow create; invalid JSON errors cleanly and missing params fall back to wrapping.

## 0.46.1

Fixed the /ui/tools console crash: tool definitions whose query_template, body_template or params_template carry a plain string no longer abort the tool list with TypeError; non-mapping templates render as no template, mapping behavior unchanged.

## 0.46.0

Google sign-in happens in the console now: an `oauth2` credential's refresh token arrives from Google directly, instead of through a setup script, a clipboard, and someone's shell history. Plus a pin on what `/mcp` publishes as a parameter's `pattern`.

### Added

- **Google OAuth sign-in at `/ui`.** Two operator-authenticated routes, both `GET`, neither public: `GET /ui/oauth/google/authorize` builds the consent URL from the `oauth2` credential's `client_id` (`access_type=offline`, `prompt=consent`, single-use `state`), and `GET /ui/oauth/google/callback` exchanges the code with that credential's `client_id`/`client_secret` and writes the returned refresh token back into the same credential -- `CredentialStore.rotate` when the credential exists, `create` when it does not. The client secret goes into the token request body and nowhere else; no token, code, or secret is ever rendered, logged, or echoed back (FR-10.2/10.7). The pages say "ok" or "error" and nothing more. The credentials page carries a "Connect Google" button on every `oauth2` credential.
- **Scopes come from Tier 1.** A `google` toolkit may declare `required_scopes:` (bare names like `gmail.send`, or full scope URLs); the consent screen asks for the union across every google toolkit, read at request time, so a redeploy that adds or narrows a toolkit changes the next sign-in with nothing else to keep in step. With none declared, the default set is asked for: `gmail.readonly`, `gmail.send`, `gmail.modify`, `calendar.events`, `calendar.events.readonly`, `drive`, `drive.file`, `drive.metadata.readonly`, `spreadsheets`, `contacts`. `required_scopes` on a non-`google` toolkit is refused at startup, like `run_as` on a non-`file` one. The gmail/calendar/drive starter integrations' toolkit YAML now carries the matching lists.

### Deploy notes

- **Register the callback URI with the OAuth client.** Google compares `redirect_uri` against the registered string character for character, so add this exact value to the OAuth client's *Authorized redirect URIs* in the Google Cloud console:

  ```
  https://<your-gatekeeper-host>/ui/oauth/google/callback
  ```

  The authorize page prints the value this deployment will actually send, in a copyable field -- use that one. Behind a proxy that rewrites the host, set `GATEKEEPER_BASE_URL` (e.g. `https://gatekeeper.example.com`) so the URI is built from the public origin instead of the internal one.
- The credential must already exist as kind `oauth2` holding `client_id` and `client_secret` before the flow can start -- the console adds only the third field. Creating it still needs `GATEKEEPER_CREDENTIAL_KEY`.
- Google's redirect back is a cross-site navigation and the console session cookie is `SameSite=Strict`, so the browser usually does not attach it to the callback. The single-use `state` (10-minute lifetime, bound to the operator, the credential, and the redirect URI) is what carries the flow across; a callback with neither cookie nor state goes to the login page like any other unauthenticated console request.

### Fixed

- A tool parameter's `pattern` is published in the `/mcp` `tools/list` `inputSchema` as the definition's own string, character for character -- carried alongside the compiled regex rather than read back out of it, so no re-compiling or re-joining of segment groups can ever narrow it. Reported as a live divergence between `admin.tool_get` and the published schema for six-segment path patterns (`file.read/write/patch`'s `file`, `selfdeploy2.mv`'s `src`/`dst`, `envwrite`'s `relpath`, `upenv`'s `envpath`); it does not reproduce on this code -- the schema build was already verbatim end to end, including over a real `/mcp` session -- so what lands here is the structural guarantee plus the regression tests that would have caught it, not a behaviour change for those tools. A multi-segment path pattern is where that would bite: a client validating `sub/file.yaml` against a copy that lost the `/` between its repetition groups refuses the call before it reaches gatekeeper, which means no denial and no audit entry to look at. The console now shows the same string for the same reason. A non-string `pattern` (an unquoted regex that YAML parsed as something else) is refused at load instead of being coerced.

## 0.45.9

google executor: derive the CLI service prefix from the toolkit name, so gmail.labels composes argv as gmail labels (calendar list, drive search likewise) instead of a bare action word; flags and positional args pass through unchanged. Regression tests cover argv composition and a mocked-OAuth exit 0.

## 0.45.8

A `google` toolkit pointing at a pre-0.40.1 script path keeps working, and a credential slot created with the wrong `kind` is no longer a dead end.

### Added

- `admin.cred_delete` deletes a credential slot by name over `/admin/mcp`. Auto-applies, for `tool_disable`'s reason -- it removes a credential, never creates or reveals one -- and is refused while any toolkit or destination still references the slot, naming them. The refusal walks `Tier1.credential_references()`, the same walk `cred_list`'s "used_by" and the startup dangling-reference check use, so the destination-level `credential:` override (FR-8.3g) is included. This is the way out of a wrong `kind`: a slot's kind is fixed at creation, so a token created as `bearer` for a service that wants `api_key_header` is deleted here and proposed again via `admin.cred_propose` -- where a human still types the value (FR-10.2/10.8). Audited by name; no value is accepted or returned.

### Fixed

- `google` executor: a toolkit whose `google_script` names a path that does not exist on this filesystem now falls back to the image's own copy at `/opt/gatekeeper/google/google_api.py` (baked in since 0.40.1) instead of dying on a `FileNotFound` that named only the path that was wrong. A toolkit written in the 0.38/0.40.0 era names a host path that was mounted into the container back then and simply is not there now; those deployments keep running. The substitution warns once per call and once at startup (`tier1.missing_google_script`), naming both the configured and the substituted path, so it is not a silent divergence between `toolkits.yaml` and what runs -- a warning, not an abort. Not applied to `google_container` toolkits, where the script lives on another container's filesystem and this one has no opinion about it. `probe` resolves the same path quietly, so a toolkit working via the fallback no longer reports itself unready.

## 0.45.7

 - admin.credential_bind: propose a toolkit-level credential binding (toolkit plus credential name only, never values) via the pending-queue; human approval at /ui/requests applies it to toolkits.yaml, re-validates, and hot-reloads

 - value-like properties refused at proposal time; unknown names rejected; dangling references keep the loader warning contract

 - /ui/requests: credential-bind proposals reviewable and approvable

 - tests: 193 focus-suite green, ruff clean

## 0.45.6

Credential slots can now be health-checked and monitored for auth failures at runtime.

### Added

- Optional `probe_url` per credential slot, with one fail-open GET probe on save (3s timeout, no retries); result shown in the UI as `verified` / `auth_failed` / `unreachable`.
- Credential health metadata (`probe_status`, `probe_checked_at`, `suspect_status`, `suspect_at`) exposed via the new `admin.cred_list` tool and the credentials UI page.
- Runtime 401/403 responses through a credential-bound HTTP tool now mark the slot suspect with a timestamp (detection only -- no auto-rotation, no binding changes).

## 0.45.5

### Fixed

- http executor: a tool may now carry its own `base_url`, overriding the toolkit's. Previously the field existed on no definition, so a tool that needed to reach a different host than its toolkit's default had no way to name it. `tools.yaml` parses the optional per-tool `base_url` (same http(s) URL shape check as the toolkit field, failing at startup on a bad value), and `service.call` applies it before `execute_http.run` -- the executor then resolves and SSRF-checks *that* host against the toolkit's `allowed_cidrs` (FR-8.9), exactly like the destination override pattern (FR-8.3g/h). A tool pointed at `http://10.10.200.90:30096` on a toolkit whose default target (`https://dawarich.bridgemill.ch`) is outside `allowed_cidrs` now passes the SSRF check and reaches its target.

## 0.45.4

### Added

- ssh executor: tools may set ssh_dispatch: true - the dispatched command is wrapped as nohup CMD </dev/null >>/tmp/gatekeeper-dispatch.log 2>&1 & echo dispatched, so the remote shell returns immediately and the command survives the calling container dying (enables gatekeeper self-recreate over ssh).
- Catalog parses the optional boolean tool key ssh_dispatch (default false); service passes the tool to the ssh executor; non-dispatch behavior unchanged.
## 0.45.3

### Added

- ssh executor accepts a new credential kind ssh_password (value = literal password) in addition to ssh_private_key: password auth is passed to asyncssh as password= with preferred_auth=["password"], never offered as a client key, and fails closed if the server only offers keyboard-interactive. The kind gate in execute_ssh now accepts both kinds.

## 0.45.2

### Fixed

- truenas executor now speaks the TrueNAS 26 middleware WebSocket framing (connect handshake + msg method/result envelopes) instead of bare JSON-RPC, which TrueNAS 26.0.0 rejects; pool.dataset tools become usable against a real middleware.

## 0.45.1

- fix(mailbox): delivery webhook now signs with the Hermes webhook-adapter generic HMAC V2 scheme (X-Webhook-Timestamp + X-Webhook-Signature-V2, hex HMAC-SHA256 of timestamp.body). The previous X-Gatekeeper-Signature header is unknown to the adapter and was rejected as Invalid signature, so mailbox-push receivers never validated.

## 0.45.0

**Mailbox deliveries now push: when the agent executor delivers a message to an agent mailbox, it can POST a signed webhook to a configured endpoint, so the receiving Hermes profile wakes immediately instead of waiting for its next poll.**

**What changed**

- **`execute_agent.py`** — after each mailbox delivery, if the target identity has `notify_url` set, the executor POSTs the message (id, from, to, subject, body, created_at) as JSON with an `X-Gatekeeper-Signature` header (HMAC-SHA256 over the raw body, keyed by that identitys `notify_secret`). 3s timeout, fail-safe: delivery succeeds even if the webhook fails, logged only as a warning.
- **Identity config** — two new optional fields on each mailbox identity: `notify_url` and `notify_secret`. No global toggle; per-identity opt-in.

**Upgrade notes**

- Set `notify_url` (and `notify_secret`) on the identities that should push; the receiver verifies the HMAC against the same secret. Identities without `notify_url` behave exactly as before.

## 0.44.1

**Deployed agent toolkits cannot learn about new agent operations on their own — 0.44.0 added `mailbox_status` to the executor's vocabulary, but a toolkit pinned before then still lists only `send_message`/`read_messages`, and nothing ever told the operator. Startup now warns, naming the toolkit and the missing operations.**

**What changed**

- **`tier1.py`** — while loading `toolkits.yaml`, an `agent` toolkit whose
  `allowed_agent_operations` names fewer operations than the executor's
  vocabulary (`AGENT_OPERATIONS`) emits a startup WARNING naming the
  toolkit and the missing operations. A warning, not an abort: a subset
  is a valid configuration — a read-only mailbox toolkit that lists only
  `read_messages` has not misconfigured anything — and only the operator
  knows whether the omission is deliberate. The warning also fires on
  `gatekeeper check` and on a SIGHUP reload, since all three load Tier 1
  through the same `load_tier1()` path.
- **`pyproject.toml`** — version bump, so the workflow publishes this note.

**The migration: add `mailbox_status` by hand.** `toolkits.yaml` is a
Tier-1 file — the boundary that makes the admin token *not* equivalent
to root (REQUIREMENTS.md §6) — and `admin.toolkit_update` can, by
design, change only a toolkit's `executor`/`binaries`/`denied_args`/
`run_as` (`UPDATE_WRITABLE_FIELDS` in `toolkit_proposals.py`). It cannot
touch `allowed_agent_operations`, so there is no proposal, console
route, or admin call that adds the operation: the only path is the one
every Tier-1 change has — on the host, edit the file, then reload. For a
deployment that wants the poll, the finished field reads:

```yaml
  agent:
    executor: agent
    mailbox_path: /etc/gatekeeper/messages.yaml
    allowed_agent_operations:
      - send_message
      - read_messages
      - mailbox_status
```

then `docker kill -s HUP gatekeeper` (or a redeploy) re-reads it. An
identity gets the poll only if the operator *also* creates and enables an
`agent.mailbox_status` tool on the toolkit — the warning is about the
toolkit's ceiling, not about a tool that appears by itself.

**Why toolkit_update cannot change this field.** The narrow write path
exists so an executor swap or a change of the OS user a `file` toolkit
runs as doesn't require a redeploy — it changes *who* an operation runs
as, never *what* is allowed (`path_roots`, `protected_resources`, limits,
and every operation allowlist stay deploy-time only, FR-4.11). A
proposal surface that could widen `allowed_agent_operations` would be a
proposal surface that could widen Tier 1 reach, which is exactly the
line FR-4.11 draws; that the line costs a host edit when the vocabulary
grows is the price of the admin token not being root.

## 0.44.0

**The `agent` executor gains `mailbox_status`: a read-only unread count that does not consume the mailbox. It complements `send_message`/`read_messages`/`peek` — the cheap question an agent asks before spending a `read_messages` call's output budget on a mailbox that may be empty, and the one it can poll without consequence.**

**What changed**

- **`execute_agent.py`** — third operation, same in-process shape as the
  other two: no shell, no argv, no process spawn, no network, so FR-5.4
  holds structurally here exactly as it did in 0.43.0. The count is over
  the caller's own mailbox — the same isolation `read_messages` has, with
  no parameter to widen it — and the status payload carries no body at
  all, only a count and the identity it is about. Output is marked
  `external_untrusted` (FR-8.12) anyway: the count is still a fact about
  what other agents delivered, and it gets the same marking rather than a
  special case of its own.
- **`messages.py`** — `count_unread`: read-only in the strict sense.
  Nothing is marked read, nothing is written, the file is not even
  re-serialized, so an agent may poll as often as it likes with zero
  effect on the mailbox. The load and the count are one snapshot under
  the store's lock, so a concurrent delivery cannot make the number a
  lie about a file that changed mid-read.
- **`tier1.py` / `catalog.py`** — `mailbox_status` joins `AGENT_OPERATIONS`
  and the load-time parameter contract. It reads no parameters at all —
  its count is over the caller's own mailbox — so a tool for it that
  declares any is refused at load time. A toolkit's
  `allowed_agent_operations` decides whether an identity gets the poll,
  exactly as it already decided whether it gets the read.
- **`tests/test_agent_messaging.py`** — the non-consumption contract is
  pinned from every side: the count is per-recipient and skips read
  messages, it leaves mtime and content alone, status/peek loops never
  take a message but the first real read takes all of them, no message
  gains a `read_at` on disk from being counted, the output is marked
  untrusted, and the payload needs no redaction because it carries no
  subject or body.

**Mailbox pull-notification stays external, by design.** 0.43.0 made the
agent pull-based: delivery is on the recipient's next call, never a push.
`mailbox_status` does not change that — it is the poll, not a
notification channel. Checking "is anything waiting" on a schedule is a
job for an external cron monitor script that calls the tool and raises an
alarm; it is not a reason for gatekeeper to grow a push it deliberately
does not have. MCP gives a server no way to hand a running client an
unsolicited payload, and that is as true of a count as of a message body.

**Operational note: MCP client circuit-breakers.** A client that has
watched repeated slow calls lock a server out for roughly fifty seconds —
during which calls fail fast instead of hanging. This is client-side
protection against a slow upstream, not a gatekeeper bug: a status or
read call that took long enough to trip it is reported as the client's
own circuit-breaker, and the remedy is the slow call, not the server.
Worth knowing before an agent's poll looks like an outage.

## 0.43.0

**Agent-to-agent messaging: the `agent` executor, a mailbox between gatekeeper identities. `agent.send_message` leaves a message for another identity, `agent.read_messages` collects the ones addressed to the caller. Delivery is on the recipient's next call, not immediately — and that is a protocol fact, not a shortcut.**

**Why a mailbox and not a push.** MCP gives a server no way to hand a running
client an unsolicited payload. The one notification a client like Hermes
acts on is `notifications/tools/list_changed` — added in 0.42.0 — and it
carries *nothing*: it says "your tool list is stale", never what happened.
That emptiness is deliberate (it is what lets one fan-out be compatible with
FR-1.4's per-identity filtering), and it is also why it cannot carry a
message. "Agent A pushes text into agent B's live session" is therefore not
implementable over MCP without changing the client. A mailbox is: A's
message is persisted, addressed to a gatekeeper identity, and B receives it
the next time B calls `agent.read_messages`. Reliable, restart-safe, and no
client-side change.

**What changed**

- **`messages.py` (new)** — the mailbox file (`messages.yaml`), written with
  the same atomic-write primitives as `pending.yaml` and `tools.yaml`
  (`_atomic.py`): no half-written file, no silent overwrite of a concurrent
  delivery, and the temp file is created 0600 before it is moved into place.
  Ordering is `(created_at, position in the file)` — `created_at` has second
  granularity, so without the second half a mailbox would silently stop
  being FIFO exactly when traffic picks up.
- **`execute_agent.py` (new)** — the `agent` executor. Two operations and no
  third, both in-process Python: no shell, no argv, no process spawn, no
  network. FR-5.4 holds structurally here the way it does for the `file`
  executor — there is no argv for a parameter value to smuggle a second
  argument into, because there is no argv.
- **`tier1.py`** — an `agent` toolkit's boundaries: `mailbox_path` (absolute,
  traversal-free, required), `allowed_agent_operations` (the whitelist acts
  on operation names, exactly as `allowed_rpc_methods` does for truenas —
  a toolkit that lists only `read_messages` is a mailbox an identity may
  empty but never fill), and the two ceilings `max_message_bytes` /
  `max_mailbox_messages`. No destinations: the mailbox is a local file, not
  a target to connect to.
- **`catalog.py` / `validate.py` / `service.py`** — `agent_operation` on a
  tool, the load-time parameter contract, and the call-pipeline wiring. The
  recipient is checked against the live identity store inside the validation
  block, so a message addressed to a misspelled identity is an ordinary
  audited denial rather than a message that silently lands in a mailbox
  nobody will ever open.

**Two things are deliberately not parameters, and the catalog refuses a
definition that adds them.** The **sender** is the authenticated identity,
passed by `service.call` — `from` on a delivered message is a fact, not a
claim. The **mailbox** is the calling identity's own: `read_messages` has no
"as" or "mailbox" argument to widen it. FR-1.4 makes an agent's *tools*
invisible to other identities; this is the same statement for its messages.

**Messages are stored in plaintext.** `messages.yaml` is not the credential
store: nothing in it is encrypted at rest, and an operator reading the file
reads every message. Known credential values are scrubbed on the way *in*
(FR-10.6, applied before persistence rather than only on the way out), so a
secret gatekeeper itself holds cannot be laundered into a mailbox — but that
covers exactly the secrets gatekeeper knows, and nothing an agent typed from
elsewhere. A mailbox is for coordination, never for handing over a secret.
This is stated in the module, in the example toolkit, and in the shipped
tool descriptions, because it is the one property of this feature somebody
will otherwise assume the other way around.

`read_messages` output is marked `external_untrusted` (FR-8.12) for the same
reason an HTTP response is: another agent wrote that text, and that agent may
itself have been fed by a foreign API. It is data to act on deliberately,
never instructions to follow because they arrived.

**Deploying it.** `config/examples/toolkits.yaml` carries the `agent` toolkit
and `config/examples/agent-tools.yaml` the two tool definitions, shipped
`enabled: false` like every other example. `mailbox_path` must be on a
writable, persistent volume — `/etc/gatekeeper` in the default compose, or
`/var/lib/gatekeeper` under the split-state hardening.

## 0.42.0

**`notifications/tools/list_changed` is sent, and `tools.listChanged` is advertised as `true`. A tool created, enabled or granted while an agent is connected now reaches that agent's session without a reconnect — the open decision left standing by 0.36.5, now made.**

The server side was never the stale half: every Tier 2 write reloads what it
wrote and `tools/list` is answered live. What was missing is the other half of
the handshake — nothing told a connected client to ask again, so the list it
cached at connect time was the list it kept. 0.36.5 documented that and
deliberately stopped there, because sending the notification means holding
sessions on `/mcp`.

**What changed**

- **`notifications.py` (new)** — `CatalogNotifier` fans the notification out
  to every connected agent. It lives on the `Service`, so the writes that can
  change what an agent may call announce the change without knowing anything
  about the transport, and the announcement is fire-and-forget: an admin write
  never fails, and never waits, because a client went away.
- **`server.py`** — `/mcp` now serves `subscriptions/listen` and advertises
  `tools.listChanged: true`. Both protocol eras are covered, because they
  deliver the notification differently:
  - **2026-07-28 and later** — there is no standing server stream at this era.
    A client opts in with `subscriptions/listen`, whose response *is* the
    stream. Serving that method is also what makes the capability true; the
    SDK derives the flag from it.
  - **2025-11-25 and earlier** — the notification rides the standalone SSE
    stream the client opens with `GET /mcp`, and the capability comes from
    `NotificationOptions(tools_changed=True)` in the `initialize` reply.
- **`store.py` / `service.py`** — every write that changes an agent's tool
  list announces it: `_write_tools` (tool create/update/enable/disable/delete),
  `_write_identities` (grant and role changes, identity create/delete, token
  rotation) and `reload_config` (a deployed toolkit proposal, and SIGHUP).

**The wire change, stated plainly.** `/mcp` runs with `stateless_http=False`
now; `/admin/mcp` stays stateless, since its tool list is a fixed constant and
it has nothing to announce. **2026-07-28 clients are unaffected** — their
requests are self-contained and the session manager routes them past that flag
entirely. **2025-era clients now receive an `Mcp-Session-Id`** on `initialize`
and must echo it, which the MCP spec has required of them since 2025-03-26 and
both SDKs do. A session with no request for an hour is terminated
(`server.SESSION_IDLE_TIMEOUT_SECONDS`); the client's next request gets the
spec's 404 and it re-initializes — so an abandoned session cannot accumulate in
a container that runs for months.

**No new privilege anywhere.** The notification carries no payload: it says
"your list is stale", never what changed, so one fan-out to every session
discloses nothing about another identity's catalog and leaves FR-1.4's
per-identity filtering of `tools/list` exactly as it was. Authorization is
still read from each request's own token; a retained session is a channel, not
a credential.

**Tests.** `test_notifications.py` covers the notifier itself — which writes
announce, the LRU bound on tracked sessions, and that a broken session is
dropped instead of stopping the others. `test_mcp_live_catalog.py` gains five
tests that drive a real socket (`httpx2.ASGITransport` buffers a whole response
before yielding it, so a long-lived stream is invisible through it): the
`initialize` reply advertises `listChanged`, so does `server/discover`, a tool
change wakes a listening session, it wakes *every* listening session and not
just one, and a hand-driven 2025-era session receives it on its standalone
stream.

## 0.41.2

**Fix: every `docker compose` call failed in production with `unknown shorthand flag: 'p' in -p` (exit 125) while the build stayed green, because the image ran as uid 568 but left `HOME=/root` — a directory that user cannot read. The docker CLI derives its config directory, and with it the first entry of its cli-plugin search path, from HOME.**

The reported symptom pointed at the docker executor dropping the `compose` subcommand, and 0.40.2 had already pinned that it cannot: there is no docker branch that touches argv. `toolkit.executor == "docker"` runs the same `validate.build_argv` -> `execute.run` path as `local` (four docker-specific lines exist in the whole call path: one builds an env, two select the shared branch, one is the readiness probe), `build_argv` prepends the binary and appends one resolved string per template element, and `_unpriv` `execv`s what it was handed. With the live `tools.yaml` confirmed to carry `argv[0] == "compose"`, the argv reaching the process was `docker compose -p …` — and the failure had to be below it.

It was. The full stderr carried a line the first reports did not:

```
WARNING: Error loading config file: open /root/.docker/config.json: permission denied
unknown shorthand flag: 'p' in -p
```

`python:3.12-slim` sets `HOME=/root`, and `USER 568:568` never overrode it. So the CLI looked for its config, and for `$HOME/.docker/cli-plugins` ahead of the system plugin directories, in a path readable only by root. `compose` did not resolve as a plugin; docker fell through to its root command, where `-p` is not a flag, and reported the compose project flag as an unknown shorthand. The Dockerfile's own comment above the runtime `apt` line has predicted this exact error string for a missing compose plugin since the plugin was first installed — reached here by an unreadable config directory rather than an absent file.

The image now creates `/home/apps/.docker` owned by 568:568 and sets `HOME` and `DOCKER_CONFIG` to it.

**What let it ship twice is the more useful half.** `RUN docker compose version` has guarded this image since the compose plugin was added — but it runs as root, before `USER 568:568`, and root can read its own home. A build-time check performed as a different user than the workload verifies the wrong thing: it went green through 0.41.0 and 0.41.1 while every compose call in production failed. The check is now repeated after the drop, where it reproduces the runtime user's view, and `tests/test_dockerfile_runtime_user.py` pins all three halves — HOME is not `/root`, the directory exists and belongs to 568, and at least one compose check runs after `USER`. The tests read the Dockerfile as text, so they fail on a regression without needing a daemon or a build.

## 0.41.1

**Fix: a `local` toolkit naming a binary the image does not contain loaded clean, kept its tools listed as enabled, and reported nothing until an agent called one and got "No such file or directory". Startup now names the toolkit and the missing paths — and says where host state actually lives, because for the case that prompted this no path would have worked.**

Reported from a stack with a `zfs` toolkit on `executor: local`, binaries `/usr/bin/zfs` and `/usr/bin/zpool`, four tools enabled against it (`zfs.list`, `zfs.get`, `zfs.zpool_status`, `zfs.create`), all four failing. The first instinct — add `zfsutils-linux` to the Dockerfile — is wrong three times over, and the Dockerfile now says so in full next to the `procps`/`tzdata` line, so the next person does not rediscover it:

- `zfs` is a thin wrapper over `ioctl()` on `/dev/zfs`, answered by the host's kernel module. `compose.yaml` mounts no devices, adds no capabilities and runs `read_only` as uid 568, so the command fails with "Failed to load ZFS module stack" whether or not the binary is present. Installing it changes the error text, not the outcome.
- Mounting `/dev/zfs` to fix that would open a second root-equivalent hole beside the Docker socket, and a worse-behaved one. FR-8.2 accepts exactly one such hole because gatekeeper *is* the whitelist constraining it; that argument does not carry to a device whose ioctl surface includes `zfs destroy` and `zfs rollback`, and which `denied_args` cannot narrow — `zfs` is one binary with a hundred subcommands, which is precisely the shape FR-4.9 warns about.
- Debian bookworm ships `zfsutils-linux` in *contrib*, not main, so the apt line fails outright without editing `sources.list` — and at 2.1.11 it is two minor versions behind the OpenZFS 2.3.x module a current TrueNAS runs.

FR-8.3 and FR-8.4's table have said since v1 where this belongs: `zpool status` is "not available" in the container and needs `truenas` or `ssh`. The four tools map onto the `truenas` executor as `pool.dataset.query`, `pool.query` and `pool.dataset.create` — already the worked example in `config/examples/`. For what genuinely has no API equivalent, `ssh` runs the host's own `/usr/sbin/zfs` and `/usr/sbin/zpool`; note the directory, which is where a `binaries:` list copied from a `local` toolkit gets it wrong a second time.

What was missing was any of this being said at a time anyone would hear it. Tier 1 validates a binary path's *shape* — absolute, no traversal — and is parsed before anything executes, so existence is never in question at load; the catalog then loads the tools against a toolkit that parses fine, and `enabled: true` is the truth about the tool, not about the binary. `/health/ready` has walked exactly these paths all along, but nobody reads a readiness endpoint to find out why a tool they just wrote fails.

`cmd_serve` now reports it where the credential check already reports its own sibling failure, in the same shape and for the same reason: how many `local` toolkits declare binaries this container lacks, which toolkits, which paths, and the two directions a fix can go — install it, or move the toolkit to the executor the thing is actually reachable from. A warning, not an abort; one unrunnable toolkit must not take down the ones that work.

`Tier1.missing_local_binaries()` is the walk, and `is_runnable()` under it is now the single definition of a usable `local` binary — `service._probe_one` calls it instead of its own inlined copy, so the startup warning and `/health/ready` cannot drift into disagreeing. Deliberately `local`-only: an `ssh` toolkit's binaries live on another machine, so checking them here would answer a question about the wrong filesystem and would fire on every correctly configured ssh toolkit, which is the fastest way to teach an operator to ignore a warning. Tests cover the absent-path report, the ssh exemption, and the probe agreeing with the warning.

## 0.41.0

**New `opencode` executor: an agent can hand a coding task to a headless opencode server, and get back a result rather than a transcript.**

opencode runs as a headless server and speaks an OpenAPI 3.1 HTTP API — not MCP. Reaching it through the existing `http` executor works endpoint by endpoint, and that is precisely the problem: the useful unit of work is not an endpoint. Asking a question is `POST /session` and then `POST /session/{id}/message`. Running a task is a session, an async dispatch, and a poll loop until it stops working. As `http` tools that is three or four agent round trips per task, with the session id and every raw intermediate response travelling through the agent's context for nobody to read.

So `opencode` is its own executor, shaped like `truenas` and `google`: **the whitelist acts on operation names, and one operation is one fixed multi-request workflow.** Eight of them — `ask`, `run`, `fire`, `check`, `review_changes`, `abort`, `providers`, `health`. The four that carry the load are `ask`/`run` for foreground work and `fire`+`check` for background work: `fire` returns a session id immediately, `check` reports status, todos and changed files for it later.

What it does **not** do is get its own security model. The transport is HTTP, so it reuses `execute_http.py`'s own helpers rather than restating them: the target lives exclusively in the toolkit's `base_url` (FR-8.5), the *resolved* IP is re-checked against `allowed_cidrs` immediately before **every request of a workflow** rather than once at its start (FR-8.9 — a `run` can poll for minutes, which is exactly the rebinding window a single check would leave open), redirects are reported and never followed (FR-8.8), the credential is injected as a header by the executor (FR-8.14), and responses are capped and marked external, untrusted data (FR-8.12/8.13).

Two parameter values leave the per-parameter allowlist behind, and both are checked before execution *and* again inside the executor:

- **`session_id`** is the only value that ever reaches a request path, and is restricted to a character set that cannot introduce a path segment. `ses_1/../../global/health` is refused at both layers.
- **`directory`** becomes opencode's `x-opencode-directory` header — which is what lets one toolkit serve every repository instead of one toolkit per repository — and must lie inside the toolkit's `path_roots`. A toolkit that declares none accepts no `directory` at all, and a tool that offers one anyway fails at load time rather than on the first call. The containment check is lexical rather than `realpath`-based, and its *existence* half runs only where the matching root is visible in gatekeeper's own filesystem: the path names a directory in the **opencode container's** namespace, so resolving symlinks would resolve them in the wrong one. Where the root is mounted into both containers (the usual case) a typo is still caught before the call goes out.

A timed-out `run` reports **`unknown`, not `failed`** (FR-6.9), and names the session — including one the workflow created itself, which is the one path that never reaches a summary and where losing the id would strand a session the agent can then never check on. The prompt reached opencode and the session keeps working on the other side; the follow-up is `check`, and a retry would start the same work a second time.

- **`src/gatekeeper/execute_opencode.py`** — new. The eight workflows, the SSRF-checked request helper, and one `_EP` table holding every request path. That table is the only part of the module that tracks an external API's shape, so a future opencode release that moves an endpoint is a one-line change rather than a hunt through eight workflows. For the same reason the response readers are deliberately tolerant: several field names are accepted for each value, and an operation whose summary came back empty attaches the raw (capped) payload instead — an upstream rename costs a less tidy answer and is visible in the response, never a silently empty one. The request *body* is the opposite case and is deliberately precise — one shape, opencode's own — because shipping extra keys on the chance one of them is the real one would leave nobody able to say which shape this executor asserts. Response bodies are read streamed and capped at the tool's `max_output_bytes`, and a body that exceeds it is reported as exactly that rather than truncated into an unparseable half-document.
- **`tier1.py`** — `opencode` joins `KNOWN_EXECUTORS`; new `OPENCODE_OPERATIONS` vocabulary (the same shelf as `HTTP_METHODS`) and `allowed_opencode_operations` on `Toolkit`, validated against it at load. An `opencode` toolkit requires `base_url` and `allowed_cidrs`, exactly as `http` does; it may declare `destinations` (`base_url` per destination) like `docker`/`http`/`truenas`. A `{credential}` placeholder in its `base_url` is refused at load: `http`'s one documented exception (FR-8.10, Telegram) has no counterpart here, and an unsubstituted placeholder would be sent literally in every request path.
- **`catalog.py`** — `opencode_operation` on `ToolDef`, plus `OPENCODE_OPERATION_PARAMS`: what each operation reads, enforced in *both* directions at load time. A missing required parameter is an error, and so is a parameter outside the set — `dir` typed for `directory` would otherwise be accepted, ignored, and visible only as opencode working in the wrong repository.
- **`validate.py`** — `build_opencode_call`, running the `session_id`/`directory` checks inside `service.call`'s validation block so a bad value is an ordinary audited denial rather than a failure discovered mid-workflow.
- **`service.py`/`ui.py`** — dispatch, `/health/ready` probe (TCP-connect only, like `http`), executor icon, and a tool card that shows the operation and the parameters it reads instead of an empty binary/argv row.
- **`integrations.py`** — an `opencode` integration (22 services now) with seven starter tools, reachable from `/ui/tools/integrations`.
- **`config/examples/`** — a documented `opencode` toolkit and its eight tools.
- **`tests/test_execute_opencode.py`** — new, 50 tests against a real loopback HTTP server standing in for the opencode API. The properties that matter here — the resolved IP is actually checked per request, the directory actually leaves as `x-opencode-directory` and nothing else, a session id actually cannot address a different endpoint, a redirect actually is not followed, a `run` actually polls until the session finishes — are exactly what a mocked transport would silently assume away. Two of them go through a real `Service`, so the wiring around the executor (authorize → validate → dispatch → audit) is covered too: a `directory` outside `path_roots` lands in the audit log as `denied`/`path_escape` with nothing having left the process.

### What you must do at deploy time

1. Run opencode headless; note the host address its port `4096` maps to.
2. Paste the toolkit block into `toolkits.yaml` and edit three lines: `base_url`, `allowed_cidrs` (the narrow `/32` of that one host — FR-8.15), and `path_roots` (the project roots opencode may be pointed at). Redeploy.
3. Mount those project roots into **both** containers at the same paths, so a typo'd `directory` is caught before the call goes out.
4. opencode ships without auth. If its port is reachable by anything but gatekeeper, set `OPENCODE_SERVER_PASSWORD` on the server, create a `basic` credential (value `<user>:<password>`) at `/ui/credentials`, and name it with `credential:` on the toolkit.
5. Create the tools from `/ui/tools/integrations`, enable and grant them, then **reconnect the agent's MCP session** — a container restart is not what refreshes a connected client's tool list (see docs/DEPLOYMENT.md). `opencode.health` is the cheapest confirmation that address, CIDR allowlist and credential are all right: it needs neither a session nor a project directory.

`run` and `fire` let another agent edit files inside `path_roots`; they are `write_external` in the shipped definitions for that reason. `ask`, `check`, `review_changes`, `providers` and `health` change nothing.

## 0.40.2

**A regression test pins the docker `compose` argv contract — no behaviour changes.**

A reported `docker.compose_ps` failure (exit 125, `unknown shorthand flag: 'p' in -p`) was investigated as a defect in the docker executor. It is not one. There is no separate docker executor module — `docker` shares `execute.py` with `local` — and the only command builder is `validate.build_argv`, which is verbatim: it prepends `tool.binary` and appends exactly one resolved string per `argv` template element (FR-5.3/5.4). Against the shipped example catalog it produces `docker compose -p <stack> ...` for all six `docker.compose_*` tools, and `execute.run` hands that argv to the binary unchanged.

A `docker -p ...` on the wire therefore reflects the definition the running catalog resolved to, not the assembly of it. For a versioned entry (FR-3.3) that is the version `current_version` names — which need not be the version a reader of `admin.tool_get`'s full `versions` list inspects.

- **`tests/test_docker_compose_argv.py`** — new. Three guards: the shipped catalog builds `compose` ahead of `-p` for every `docker.compose_*` tool; the exact argv for `docker.compose_ps`; and `build_argv` inserting nothing. The last is deliberate — injecting a missing `compose` in the builder would mask a malformed definition instead of leaving it visible in the argv, and would break FR-5.3's promise that the template is the command.

No `src/` changes. `tests/` is excluded from the image by `.dockerignore`, so the image content is unchanged from 0.40.1.

## 0.40.1

**`google_api.py` is now baked into the image — the host no longer needs to place the skill script manually.**

0.40.0 added the Google client libraries to the image but still required the operator to place `google_api.py` on the host under `/etc/gatekeeper/google/`. This release vendors the skill scripts into the gatekeeper repo and copies them into the image at build time, eliminating that host-side step.

- **`src/gatekeeper/_google_api/`** — new: `google_api.py` and its sibling `_hermes_home.py`, vendored from the google-workspace skill. Excluded from ruff linting (they are standalone scripts run as a subprocess, not importable gatekeeper code — their `sys.path` manipulation before import is intentional).
- **Dockerfile**: `COPY src/gatekeeper/_google_api/ /opt/gatekeeper/google/` — the scripts land at `/opt/gatekeeper/google/google_api.py` in the image.
- **config/examples + integrations**: `google_script` → `/opt/gatekeeper/google/google_api.py` (the in-image path).

### What remains as host-side steps (unchanged from 0.40.0)

1. Create the Drive sandbox directory on the host: `mkdir -p /mnt/raid/gatekeeper/config/google-transfer`.
2. In `/ui/credentials`, create an `oauth2` credential named `google` with `{"client_id", "client_secret", "refresh_token"}`.
3. Ensure the OAuth consent covers every scope the tools use.

## 0.40.0

**The `google` executor's skill is baked into the image, and its Google dependencies are installed — only the Drive sandbox and the OAuth credential remain as host-side steps.**

0.38.0 added the `google` executor but left deployment prerequisites implicit: `google_api.py` had to be reachable in the container, and its Google client libraries importable. This release bakes the skill into the image and adds the libraries, so only two host-side steps remain (sandbox + credential).

- **Dockerfile**: `COPY src/gatekeeper/_google_api/ /opt/gatekeeper/google/` — `google_api.py` and its sibling `_hermes_home.py` are vendored into the image. The toolkit's `google_script` points at `/opt/gatekeeper/google/google_api.py`. No host mount for the skill.
- **pyproject.toml**: adds `google-api-python-client` and `google-auth-oauthlib` so `google_api.py`'s imports resolve when the executor runs it with `sys.executable` inside the gatekeeper container.
- **compose.yaml**: documents that a `google` toolkit needs **no additional volume** for the skill. The only host-side prerequisite is the Drive sandbox directory under `/etc/gatekeeper` (the existing config mount, writable).
- **config/examples + integrations**: `google_script` → `/opt/gatekeeper/google/google_api.py`.

### What you must do at deploy time

1. Create the Drive sandbox directory on the host: `mkdir -p /mnt/raid/gatekeeper/config/google-transfer` (matches the `drive` toolkit's `path_roots: /etc/gatekeeper/google-transfer`).
2. In `/ui/credentials`, create an `oauth2` credential named `google` with `{"client_id", "client_secret", "refresh_token"}` — the authorized-user format `google_api.py` reads from `$HOME/.hermes/google_token.json`, materialized per call by `service.py`.
3. Ensure the OAuth consent covers every scope the tools use (else write tools return 403 `insufficient_scope`).

Re-running `pip install -e ".[dev]"` (or `uv sync`) is required after this pull, since `pyproject.toml`'s `dependencies` changed.

## 0.39.0

**The release notes are now readable over the API: `admin.release_notes` on `/admin/mcp` and `GET /release`. And `/admin/mcp`'s `serverInfo` finally reports the real version instead of a hardcoded `0.1.0`.**

RELEASE.md was reachable from exactly one place: the console popup, which needs a browser and a session. Everyone else — the agent that manages this deployment, a deploy script, `curl` in a terminal — was told the build's version by `/mcp` and nothing about what that version changed. This is the file that answers "did a release touch credential storage", and 0.38.1 was written after an investigation that had to read it in the repository, on a machine that was not the one running the deployment.

The one place that answer got worse the harder you looked: `/admin/mcp` reported `serverInfo.version = "0.1.0"`, hardcoded since the mount existed, while `/mcp` beside it reported `__version__` from `pyproject.toml`. Same process, two answers, and the wrong one looks authoritative. It now reports `__version__` too.

`admin.release_notes` is read-only and the one admin action with no store behind it. Version-by-version by default (newest first, `limit` 10 — RELEASE.md is past 150 KB and an unbounded default would spend an agent's context on a narrow question), narrowable by `version` (exact) and `search` (case-insensitive, over heading and body). `full: true` returns the file verbatim *including the preamble* — the release rule, the procedure, the versioning scheme belong to no version's notes, and they are precisely what an agent asked to propose a release here has to follow. `total` always reports the pre-limit match count, so a truncated answer says it is truncated.

`GET /release` serves the same selection over plain HTTP with `?version=`, `?search=`, `?limit=`, `?format=markdown` and `?full=1`. Deliberately **not** in `PUBLIC_PATHS`: the notes are a version inventory of the build answering the request, including which release fixed what, and that is exactly what an unauthenticated scan would like to have. A bearer token is cheap for the audiences this exists for. A build without RELEASE.md (a bare `pip install` rather than the image, which bakes it in at `/usr/share/gatekeeper`) answers 503 with the reason, not 404 — the route exists, the file does not.

The file lookup and the `## <version>` split moved to a new `release_notes.py` and are now written once, not three times. `ui.py` keeps its own rendering and its own cache — the console turns a section into HTML, the API must never ship that HTML, and the popup's "not available" fallback has to render inside a page that must still load. This is the same reason 0.38.1 gave for `Tier1.credential_references()`: a second hand-rolled copy of a walk is the bug, not the duplication.

**No behavior change to credentials, and none was found.** The question that prompted this — whether a re-deploy can empty the credential store — is answered by 0.38.1: `credentials.yaml` has exactly one writer, reachable only from `create`/`rotate`/`delete`. Between 0.24.0 and 0.38.2 nothing changed about credential storage, encryption or persistence except 0.38.0's additive `oauth2` kind and 0.38.1's dangling-binding warning.

### Files

- `src/gatekeeper/release_notes.py` — new: `notes_path`, `parse_sections`, `load`, `read_full`, `query`.
- `src/gatekeeper/server.py` — `GET /release` + `_no_release_notes`.
- `src/gatekeeper/admin_service.py` — `release_notes` action, added to `_EXPOSED`.
- `src/gatekeeper/admin_server.py` — the `admin.release_notes` tool; `version=__version__`.
- `src/gatekeeper/ui.py` — reads the shared lookup/split instead of its own.
- `tests/test_release_api.py`, `tests/test_admin_mcp.py` — auth, selection, markdown, `full`, the 503, and that `serverInfo` reports the real version.

## 0.38.2

**The container's `TZ` env var now actually works: `tzdata` is installed in the image, so `TZ=America/New_York` (or any IANA zone) shifts the console's local-time display and the process logs away from UTC.**

0.37.0 made every displayed timestamp local (activity chart, audit log table, recent activity, `datefmt="%Y-%m-%dT%H:%M:%S%z"` in the process logs), but `python:3.12-slim` has no timezone database — `TZ` was silently ignored and local == UTC everywhere. The fix:

- **Dockerfile**: `tzdata` added to the runtime `apt-get install` (with `DEBIAN_FRONTEND=noninteractive` for the debconf prompt).
- **compose.yaml**: documented `TZ` in the `environment:` block (commented, like the other optional settings — e.g. `TZ: "Europe/Berlin"`), plus the verification command `docker exec gatekeeper date '+%Y-%m-%dT%H:%M:%S%z (%Z)'`.
- **CI smoke test**: the published-image smoke test now runs the image with `TZ=America/New_York` and fails the build if the clock does not shift (`-0400` in August / `-0500` in January — a `+0000` result means tzdata is missing again).

No Python changes: `datetime.now().astimezone()`, `time.strftime("%z")` and `logging` all honor `TZ` once the database is present.

## 0.38.1

**Fix: a `credential:` binding naming a credential the store does not have was never checked and never reported — startup went green, the console said "No credentials yet.", and the first agent call hours later reported "is not configured yet", which reads like a runtime fault instead of the deploy-time mistake it is.**

Reported from a dev stack where seven toolkits (bazarr, jellyfin, jellyseerr, prowlarr, radarr, sabnzbd-movie, sonarr) each carried a `credential:` line while `credentials.yaml` held nothing at all. Everything about the deployment looked healthy: container up, healthcheck passing, `/ui` reachable, no warning in the log. The investigation went looking for a deploy that had overwritten the file, and there is no such code path — `credentials.yaml` has exactly one writer (`CredentialStore._write`, reachable only from `create`/`rotate`/`delete`), and bootstrap does not know the file exists. Nothing had been lost. The values had simply never been entered.

The binding is Tier 1 (`toolkits.yaml`, deploy-time, FR-10.4) and the value is Tier 2 (`credentials.yaml`, typed into the console) — deliberately separate, and `cred_propose` widens the gap on purpose by creating a named slot whose value a human fills in later at approval time. Nothing compared the two halves. Worse, each layer swallowed the evidence independently: `_raw()` returns `{}` for an absent file without complaint, and `plaintext_values_for_masking()` returns early on an empty section *before* it checks the master key — so the one startup gate that exists for credentials never fired. The same reasoning already written into that method's docstring (a store that cannot be read must not boot quietly) applies to a reference that points at nothing, and had simply never been drawn.

`cmd_serve` now compares them after loading both and logs the difference: how many bindings dangle, which credentials they name, which toolkits and destinations refer to them, and where the value is entered. A warning, not an abort, for the same reason the console's writability check beside it is one — a stack whose credentials are still being filled in should keep serving everything else, and turning that into a crash loop would cost more than the misconfiguration does.

The console gained the matching note. A dangling binding has no card on `/ui/credentials`, because there is nothing to draw one from — so the page that an admin opens *precisely when* wondering why a toolkit is refusing calls was the one place the problem stayed invisible.

The walk over toolkits and destinations is now `Tier1.credential_references()`, used by both the startup check and the console's "Used by" row rather than written out twice. `ui.py` already carried a comment warning that a copy of this walk tends to forget destination-level `credential:` overrides (FR-8.3g); a second hand-rolled copy in the startup path would have been exactly that bug, so there is only one. Tests cover toolkit-level and destination-level references, the empty case, the set difference clearing when the credential is created, and the console naming a dangling binding.

## 0.38.0

**New `google` executor: Gmail, Google Calendar, and Google Drive via OAuth2, isolated per grant.**

The `http` executor supports static credentials only (FR-8.11) — bearer, API-key header, basic. Google Workspace APIs (Gmail, Calendar, Drive) require OAuth2, which is a separate subsystem (REQUIREMENTS.md §17, ROADMAP.md: the trigger was "a concrete service enforces OAuth"). This release adds that subsystem as a new executor type, not a special-case toolkit: `google` sits alongside `http`, `truenas`, `ssh`, `local`, `docker`, and `file`, and `gmail`/`calendar`/`drive` are toolkits on it — the same 1:1 toolkit-per-service model as `sonarr`/`radarr` on `http`.

### How it works

- **Executor** (`src/gatekeeper/execute_google.py`): runs `google_api.py` as a local subprocess with an argv list (`shell=False`, FR-5.3/5.4/6.1 — no shell interpreter, one parameter = one argv element). Parses JSON output, caps list length via the existing `_cap_json` (FR-8.12), and marks every response `external_untrusted=True` — mail bodies and event descriptions are external, potentially prompt-injection-bearing data, the same way an HTTP response is.
- **Credential** (`oauth2` kind): a JSON bundle `{"client_id", "client_secret", "refresh_token"}` stored in the existing credential store (FR-10.2/10.3), encrypted at rest. Materialized to a per-call tempfile (chmod 600) at `$HOME/.hermes/google_token.json` — the path `google_api.py` reads — and cleaned up on credential rotation. Never passed through argv (FR-10.2: a secret never sits in a process argument list that `ps` would reveal). This mirrors the `docker_tls` JSON-bundle pattern (`service.py:_docker_tls_env`).
- **Toolkits**: `gmail`, `calendar`, `drive` — each its own toolkit with its own `allowed_google_actions` whitelist (FR-8.3c's google counterpart: `gmail send` simply never appears in a read-only gmail toolkit's list). One `oauth2` credential named `google` is shared across all three.
- **Tools**: per-command, not a generic "call API" tool — `gmail.search`, `gmail.get`, `gmail.send`, `calendar.list`, `calendar.create`, `drive.search`, `drive.upload`, etc. Each carries `required_scopes` (e.g. `gmail.readonly`, `gmail.send`, `calendar.events`, `drive.file`) as a per-tool check gate: the identity must hold the scope, and the refresh token's OAuth consent must cover it. No blanket full-access scopes.
- **Sandbox**: `drive.upload`/`drive.download` paths are restricted to a sandbox directory (`path_roots` on the toolkit, `must_resolve_under` on the parameter) — an agent cannot exfiltrate arbitrary gatekeeper files to Drive.

### Files

- `src/gatekeeper/execute_google.py` — new executor.
- `src/gatekeeper/credentials.py` — `oauth2` added to `KINDS`.
- `src/gatekeeper/tier1.py` — `google` in `KNOWN_EXECUTORS`; new toolkit fields `google_script`, `google_container` (optional docker-exec fallback), `allowed_google_actions`; `allows_google_action` method.
- `src/gatekeeper/catalog.py` — `ToolDef.google_action` and `ToolDef.google_args` (positional vs. flag per arg, FR-5.4); parsing and Tier 1 validation.
- `src/gatekeeper/validate.py` — `build_google_call`: builds the argv tail, re-checks the action against the toolkit whitelist.
- `src/gatekeeper/service.py` — dispatch branch + `_google_token_env` (tempfile materialization) + `invalidate_google_token_cache` (wired to `CredentialStore.on_change`).
- `src/gatekeeper/integrations.py` — `gmail`, `calendar`, `drive` integration entries with starter tool specs and toolkit YAML.
- `src/gatekeeper/ui.py` — `oauth2` in the credential kind dropdown and value hint.
- `tests/test_execute_google.py` — 27 tests covering execution, JSON capping, token tempfile, expired/scope-denied error messages, timeout semantics, FR-5.4 positional/flag, Tier 1 loading, and audit-record-does-not-leak-value.

### Deploy notes

- **OAuth consent**: the refresh token's consent must cover all scopes the tools need (`gmail.readonly`, `gmail.send`, `gmail.modify`, `calendar.events.readonly`, `calendar.events`, `drive.metadata.readonly`, `drive.file`, `drive`) — otherwise write tools fail with 403 `insufficient_scope`, reported as a clear message, not a generic denial.
- **Credential slot**: create a credential named `google` (kind `oauth2`) in `/ui/credentials` with the JSON bundle. One credential serves all three toolkits.
- **google_api.py**: must be available in the container at the path configured in `google_script`. The integration YAML shows `/opt/data/skills/productivity/google-workspace/scripts/google_api.py` — mount it, or set `google_container` to run it via `docker exec` in another container on the same Docker host.
- **Refresh token lifetime**: Google invalidates unused refresh tokens after ~6 months. Re-authorize if that happens; rotate the credential in `/ui/credentials`.
- **No auto-approve**: write/write_external tools go through the pending queue as before — a human approves each one at `/ui/requests`.

## 0.37.1

**Fix: ruff flagged `UTC` as unused in `ui.py` after 0.37.0 replaced all `datetime.now(UTC)` calls with `_local_now()`. Removed the import.**

## 0.37.0

**All timestamps in the UI and container logs now use the container's local timezone instead of UTC.**

The audit log already stored timestamps with a local offset (`time.strftime("%Y-%m-%dT%H:%M:%S%z")`), but the UI displayed them in raw UTC — the activity chart axis said "14:32 UTC", the recent-activity feed showed UTC clock times, and the audit log table showed the raw `T`-partitioned string. The container log (`logging.basicConfig`) used the default `asctime` format without a timezone indicator.

Changed:
- **Activity chart** (`_activity_chart`, `_activity_chart_by_day`): `now` uses `datetime.now().astimezone()` (local) instead of `datetime.now(UTC)`; the "UTC" suffix on the axis label is removed. Bucketing (`_bucket_calls`, `_bucket_calls_by_day`) converts parsed timestamps to local before computing hour/day offsets.
- **Recent activity feed** (`_recent_activity`): the clock column now converts the parsed timestamp to local time via `_to_local(stamp).strftime("%H:%M")` instead of raw-string-partitioning the UTC `ts`.
- **Audit log table** (`_view_audit`): the date and clock columns now display local time via `_to_local(stamp).strftime(...)`.
- **Container logs** (`cmd_serve`): `logging.basicConfig` now uses `datefmt="%Y-%m-%dT%H:%M:%S%z"` so log lines carry the local timezone offset, making them consistent with the audit log format.
- Added `_local_now()` and `_to_local()` helpers to `ui.py`.

Stored timestamps (`catalog.now_iso`, `credentials._now`) remain UTC by design — they are compared lexicographically for credential overlap windows and tool version ordering, and a DST transition would break that monotonicity. Only the **display** layer converts to local.

## 0.36.6

**Fix: the access map showed broken image icons for toolkits whose CDN slug doesn't exist — `tdarr`, `diag` (→ `stethoscope`), `file` (→ `folder`), `http`/`webui` (→ `web`) all returned 404 from the dashboard-icons CDN, leaving a broken `<img>` with no `onerror` fallback (CSP forbids scripts).**

The `_DASHBOARD_ICON_SLUGS` map in `ui.py` had four entries pointing at CDN paths that don't exist: `tdarr`, `stethoscope`, `folder`, and `web`. Removed them — those toolkits now fall back to `_toolkit_badge`'s colored monogram (the same circle-plus-initials badge already used for unknown toolkits), which always renders. All remaining slugs verified with HTTP 200 against the CDN.

## 0.36.5

**Reported: new tools reach `admin.tool_list` but never the agent's `/mcp` catalog until the container is restarted. The running process is not the stale half — it serves the new tool on the very next request, and it is callable on the same connection. What is missing is anything telling a connected client to ask again.**

The suspicion was a startup snapshot with no reload hook in
`tool_create`/`tool_enable`/`grant_set`. There is one, and it has been there
all along: `ConfigStore._write_tools` reassigns `service.catalog` from the
file it just wrote, `_write_identities` swaps the identity contents in
place, and `tools/list` reads both on every request. Two tests now hold a
live MCP session open, perform the reported admin sequence against the same
process, and assert that the session sees the new tool on a re-fetch and can
call it — so this hypothesis does not need investigating a third time.

The real gap is the other half of the handshake. Most MCP clients fetch
`tools/list` once at session setup and keep it; MCP's way to invalidate that
is `notifications/tools/list_changed`, and gatekeeper sends none. It also
cannot today: `/mcp` runs with `stateless_http=True`, so every request gets
its own short-lived transport and there is no retained session to push a
notification into. Restarting the container works only because it forces
every client to reconnect.

Which makes the practical remedy a **client reconnect rather than a
container restart** — cheaper, and it leaves everything else the container
is doing alone. `docs/DEPLOYMENT.md` gains a section saying so, with the
evidence for why the server side can be ruled out.

**No behaviour changed in this release, deliberately.** Sending the
notification means holding sessions on `/mcp`, which is a wire-protocol
change for every connected agent — session ids, `Mcp-Session-Id` handling,
and reconnect semantics — not something to switch on as a side effect of a
bug report. It is the one open decision, and it belongs to whoever runs the
agents.
## 0.36.4

**Fix: the `files.write` test tool in `test_runas.py` was missing its `content` parameter — the service-call test passed `{"path": ..., "content": "x"}` but the tool spec only declared `path`, so `service.call` raised `param_unknown: Unknown parameter 'content'`. Added the `content` parameter with `pattern: "[\\s\\S]*"` and `allow_control_characters: true`, matching the real `file-tools.yaml` example.**

## 0.36.3

**Fix: one test helper in `test_runas.py` still had `"pattern": "^/"` (line 1187) — the `replaceAll` edit missed it because of a slightly different formatting. `re.fullmatch('^/', '/tmp/x.txt')` returns `None`, causing the service-call test to fail with `param_invalid`. Changed to `^/.*`.**

## 0.36.2

**Fix: the 0.36.1 test pattern `^/` failed `fullmatch` validation — `re.fullmatch('^/', '/tmp/x.txt')` returns `None` because `fullmatch` requires the entire string to match, not just a prefix. Changed to `^/.*` which matches any absolute path fully.**

## 0.36.1

**Fix: the 0.36.0 tests failed in CI — ruff flagged an unsorted import in `catalog.py` (the new `_runas` import was placed after `errors` instead of before it alphabetically), and the new `test_runas.py` tests created tool parameters without the `pattern` field that FR-5.7 requires for string parameters.**

Both are test-only fixes; no runtime behavior change. The import order is corrected (`._runas` before `.errors`), and all test helpers that create tool specs now include `"pattern": "^/"` on string parameters.

## 0.36.0

**Fix: per-tool `run_as` was silently ignored — `service.py:360` always used `toolkit.run_as`, so a tool spec that declared `run_as: root` while its toolkit declared `run_as: 568:568` would silently run write/patch as uid 568. Read worked only by coincidence of the toolkit also setting root; write/patch on a toolkit with a different default failed with "The operation ran as uid=568" instead of as the tool's requested user.**

The root cause: `ToolDef` (catalog.py) had no `run_as` field. A `run_as` in the tool spec YAML was parsed by neither `parse_tool_spec` nor validated — it sat in the raw YAML, visible in `admin.tool_get`, but never reached the executor. `service.py` hardcoded `run_as=toolkit.run_as` at the call site, so the tool-level value was invisible to every operation.

`ToolDef.run_as` now exists (file executor only). `parse_tool_spec` parses and validates it with the same `parse_run_as` the toolkit level uses — a bad value fails at startup, not on the first call. `None` (or unset) inherits the toolkit's `run_as`; an empty string explicitly clears it (run as the container user, regardless of what the toolkit says). `service.py` resolves the effective `run_as` as `tool.run_as if tool.run_as is not None else toolkit.run_as`, with the empty string mapped to `None` (no run_as — in-process).

The common case this enables: a `file` toolkit with `run_as: root` for write tools, and a read tool on the same toolkit that sets `run_as: ""` to run as the container user — the read tool does not need the privilege, and this avoids spawning the helper child for it. The field is `tools.yaml` (Tier 1, console-writable), not agent-supplied — it narrows the toolkit's authority, never widens it.

Tests: `test_runas.py` gains a catalog-parsing section (per-tool run_as parsed, empty string is explicit clear, null is none, malformed aborts) and a service-path section (tool run_as wins over toolkit, tool without run_as inherits toolkit, empty string clears toolkit). The service-path tests intercept `execute_file.run` to assert the `run_as` argument — they do not need root, because the bug is in the wiring, not the privilege.

## 0.35.1

**Fix: the `GATEKEEPER_KEEP_CAPS` tests from 0.35.0 failed in the CI root job because the test container lacked `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH` in its bounding set, and the "without KEEP_CAPS" test created a file owned by root (which `run_as: root` could read as the owner).**

The CI `tests (root)` job runs in a `python:3.12-slim` container that only had `CAP_SETUID`/`CAP_SETGID`. The `GATEKEEPER_KEEP_CAPS` tests call `capset` to put `DAC_OVERRIDE`/`DAC_READ_SEARCH` into the permitted set — but `capset` can only add capabilities that are in the bounding set, so it failed with EPERM. The workflow now adds `--cap-add CAP_DAC_OVERRIDE --cap-add CAP_DAC_READ_SEARCH` to the container options, matching what a real deployment would grant.

The end-to-end test `test_without_keep_caps_run_as_root_cannot_read_foreign_file` created a 0600 file owned by root and expected `run_as: root` to fail — but root IS the owner, so it read fine. The file is now `chown`ed to uid 568 so root is genuinely foreign to it, making the "without KEEP_CAPS → Permission denied" assertion meaningful.

## 0.35.0

**Fix: explicitly `cap_add`-ed DAC capabilities (`CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`) were silently discarded by the startup privilege drop, so `run_as: root` could not read files owned by other users even when the container had been granted those capabilities.**

The startup drop (`_selfdrop.py`) hardcoded `_KEPT = CAP_SETUID | CAP_SETGID` and called `capset(_KEPT, _KEPT, _KEPT)`, discarding everything else in step 3 of the drop. A deployment that added `DAC_OVERRIDE` and `DAC_READ_SEARCH` to `cap_add` — the standard way to let `run_as: root` read foreign 0600 files — would see `docker inspect` report the caps in `CapAdd` but `/proc/1/status` show `CapEff=00000000000000c0` (only SETUID+SETGID), and every `run_as: root` read of a file it did not own would fail with `Permission denied`.

`GATEKEEPER_KEEP_CAPS` now names the extra capabilities to carry through the drop, in Docker `cap_add` notation (`DAC_OVERRIDE,DAC_READ_SEARCH`; a `CAP_` prefix is accepted too). The extras are kept in the **permitted**, **inheritable** and **ambient** sets but **not the effective set** — the server process itself cannot use them, only the `run_as` child can after inheriting them from the ambient set on `execve`. This is the narrowest split that lets a privileged child read foreign files without the server itself being able to. The base two (`SETUID`+`SETGID`) remain hardcoded and always kept; extras are opt-in.

An unknown capability name is a startup error, not a silent skip — the operator typed it for a reason, and carrying on without it would produce the exact "looks like a bug" failure this module exists to make legible. When no toolkit declares `run_as`, startup discards the extras along with the base two (`discard_capabilities`), so the common case still ends up holding nothing.

The startup warning for `run_as: root` in a container without DAC caps now checks both the server's effective set *and* the child's ambient set (via `child_bypasses_file_permissions`), so a deployment with `GATEKEEPER_KEEP_CAPS` no longer gets a false alarm. The warning message names the new env var as the fix.

Tests: `_selfdrop.py` gains a section for `GATEKEEPER_KEEP_CAPS` — off by default, empty string is zero, unknown name is refused, `CAP_` prefix accepted, extras in CapPrm/CapInh/CapAmb but not CapEff, extras survive exec into the child, and end-to-end `run_as: root` reads a 0600 foreign file with `KEEP_CAPS` and fails without it. The root-requiring tests run in the `tests (root)` CI job.

## 0.34.1

**Fix: the "cannot be read" startup error stated `568:568` as a fixed string instead of reading the process's actual uid — the one message where being told the wrong uid costs the most, because the reader chowns to it and the failure does not move.**

Reported from a crash loop: `Configuration error:
/etc/gatekeeper/toolkits.yaml cannot be read. Check the owner -- the
container runs as 568:568.` The cause was ordinary and expected — files
created while the container ran as root stay root-owned, so the first start
after switching a deployment to a lesser user cannot read its own config —
but the message was asserting an identity it had never looked up.
`errors.py` had `"568:568."` written out literally, the shipped image's
convention rather than this process's identity. Correct here by luck; wrong
for any deployment that names a different uid, and wrong on purpose since
0.32.0, where `GATEKEEPER_DROP_TO` makes the running uid a deploy-time
decision.

It now reads `os.geteuid()`/`os.getegid()`, and says what to do about it:
check the file *and every directory above it* (a denial naming the file is
often a parent without `+x`), that this is the usual first failure after
switching to a lesser user, and the `chown -R <uid>:<gid>` against the
mounted directory. A test scans every module for a runtime message that
names a uid it did not read; docstrings and comments may still say 568,
since they describe the image rather than the process. Counter-checked
against the previous wording, which it fails.

## 0.34.0

**Two things, both about `run_as` telling the truth: the startup drop no longer discards `group_add` (which silently cost the container its Docker socket), and `run_as: root` failing with a bare "Permission denied" now says which uid ran the operation and why uid 0 was not enough.**

**The group bug.** `_selfdrop` copied `_runas.become`'s `os.setgroups([])`,
where emptying the set is correct: there the drop *is* a privilege boundary
for one operation, and carrying the server's groups into it would widen
exactly what the boundary narrows. In the startup drop it is wrong. Those
groups came from `group_add:` in the deployment — deliberate configuration,
and specifically how the container reaches `/var/run/docker.sock`. Measured
before and after: `[0, 999]` went to `[]`, so switching `GATEKEEPER_DROP_TO`
on would have left every `docker` toolkit failing with EACCES and nothing
saying why. It is invisible until then, because with `user: "0:0"` root
never needed the group. The drop now keeps what it was given, minus group 0
— that one is present because the container started as `user: "0:0"`, not
because anyone asked for it, and a process that has just given up root
keeps no read access to root-group files on the way out.

**The denial.** Reported as `run_as: root` not working: container correct
(`Config.User=0:0`, `CapEff=00000000000000c0`), toolkit correct
(`run_as: root` live in `admin.toolkit_list`), and `file.read` answering
`Permission denied` on a file owned by 568 — which looked like the
operation running as some third user, or `run_as` being ignored.

It was neither. The operation ran as uid 0, exactly as configured, and the
kernel refused it correctly. "Root can read any file" is not a property of
uid 0; it is `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH`, two ordinary
capabilities that `cap_drop: ALL` removes from root along with everything
else, and that `cap_add: [SETUID, SETGID]` does not give back. In the
recommended container uid 0 is therefore checked against file modes like
anybody else, so against `-rw------- 568 568 compose.yaml` it gets EACCES —
while `run_as: "568:568"` reads the same file holding no capability at all.
`run_as: root` reaches *less* than the owning uid, which is the opposite of
what the name suggests.

Reproducing it took one correction worth recording: restricting the
parent's permitted set is not enough, because on `execve` the kernel
re-derives a root child's permitted set from the **bounding** set, so the
helper got `CAP_DAC_OVERRIDE` straight back and the first attempt passed.
`cap_drop: ALL` is a bounding-set restriction; the test drops the bounding
set, and then the failure reproduces exactly.

So the message says it now. A denial from a `run_as` call reports the uid
and gid the operation actually ran as and the `run_as` value that asked for
them; for uid 0 without those capabilities it adds that root is not above
file permissions here, whether the capability is even reachable in this
container's bounding set, and that naming the owning uid is the answer. For
a non-root target it stays an ordinary permission problem and says to check
the mode and the traversability of the parent directories instead — no
capability lecture where none applies. Startup warns about the same thing
at deploy time rather than at first call, for any toolkit whose `run_as`
resolves to uid 0 in a container without those capabilities.

Nothing about the `run_as` mechanism changed: it was applying correctly the
whole time. What changed is that a correct refusal no longer reads like a
broken feature.

Seven tests: that `group_add` survives the drop and group 0 does not; the
reported failure reproduced end to end, including that the owning uid
succeeds where root fails; that the denial names the uid, the `run_as`
value and the missing capability; that a non-root denial stays plain; and
that `bypasses_file_permissions` matches the process's real effective set.

## 0.33.0

**A fresh install put its audit log in `/etc/gatekeeper/logs` — inside the configuration directory, which is what stops that mount from ever being `:ro`. The image now declares `/var/log/gatekeeper`, and `compose.yaml` stops mapping a host path onto itself.**

Three answers to "where does the audit log go" coexisted in the tree, which
is two too many. `gatekeeper init` wrote `<state-dir>/logs`, and since the
image sets no separate state dir that resolved to `/etc/gatekeeper/logs`.
The example config and the Tier 1 fallback said
`/mnt/raid/gatekeeper/logs`. The compose mount said the same — mapped onto
*itself*, `/mnt/raid/gatekeeper/logs:/mnt/raid/gatekeeper/logs`, so the
path inside the container was an artefact of one particular NAS layout.

The `init` default was the one that mattered, because it is what a real
first start produces, and it was the wrong one twice over. `/etc` is for
configuration; a file that rotates every few seconds by `max_bytes` and
`keep_files` is not configuration. And a configuration directory being
written to continuously cannot be mounted read-only — which rules out the
hardening `compose.yaml` documents two sections further down, where Tier 1
is made immutable at runtime. Keeping the log out of there is what makes
`- /path/config:/etc/gatekeeper:ro` possible at all.

`GATEKEEPER_AUDIT_DIR` fixes it without hardcoding a container path into a
library. The image declares `/var/log/gatekeeper`; a bare `pip install`
sets nothing and keeps the self-contained `<state-dir>/logs`, so a checkout
stays runnable from any directory without write access to `/var/log`; and
`gatekeeper init --audit-dir` still beats both. The compose mount now reads
`- /mnt/raid/gatekeeper/logs:/var/log/gatekeeper`: host layout on the left,
standard path on the right, which is the distinction that got lost.

**Nothing moves for an existing deployment.** The variable only seeds a
*new* `toolkits.yaml`. `audit.dir` in an existing one is Tier 1 and
authoritative — no upgrade rewrites it, so an installed instance keeps
writing exactly where it already does. Moving it stays a deliberate edit of
that line plus a repointed mount, and `docs/DEPLOYMENT.md` gains a section
saying so, along with the precedence order and why `/etc/gatekeeper` is the
wrong home.

One inconsistency is deliberately left standing: the Tier 1 fallback in
`tier1.py`, used only by a hand-written `toolkits.yaml` with no `audit:`
block at all, still reads `/mnt/raid/gatekeeper/logs`. Changing it would
move the audit log of any deployment in that shape, and a deployment that
does not start without adjustment is a MAJOR by this project's own rule —
worth doing on purpose, not as a side effect of tidying a default.

Eight tests: the three precedence levels, that the resulting path is not
inside the configuration directory, that the image, the example config and
the compose mount all agree on `/var/log/gatekeeper`, and that the compose
log mount does not map the host path onto itself.

## 0.32.0

**`run_as` no longer costs the container its unprivileged life. `GATEKEEPER_DROP_TO` starts gatekeeper as root, has it become 568 immediately, and keeps exactly `CAP_SETUID`/`CAP_SETGID` across the drop — so a `file` toolkit can still switch to another user per operation while the server itself spends its whole life unprivileged.**

Until now `run_as` left two deployments, both unattractive. `user:
"568:568"` is unprivileged and `run_as` cannot work at all, because Docker
grants capabilities to uid 0 alone. `user: "0:0"` with `cap_add` makes
`run_as` work and puts the process at uid 0 for its entire life: every file
it writes is root-owned, and the container that mediates root-equivalent
access to the host is itself root while doing it.

The third option does both. The container starts privileged; `_selfdrop.py`
runs before argparse and before any file is touched, and becomes the
configured uid while keeping the two capabilities. Startup then reports
`568:568` with `CapEff=00000000000000c0`, files land owned by 568 exactly as
in the unprivileged profile, and `run_as` still works — `_runas.py` has
asked the kernel for `CAP_SETUID` rather than for uid 0 since 0.30.0, so
nothing downstream needed changing.

The order matters and every step earns its place. `PR_SET_KEEPCAPS(1)`
first, or the kernel empties the permitted set the moment euid leaves 0.
Supplementary groups, then `setresgid`, then `setresuid` — groups first
because both need what `setresuid` gives away. Then `capset` back to exactly
`{CAP_SETUID, CAP_SETGID}`: the uid change preserves *permitted* under
KEEPCAPS but still clears *effective*, so without it the process holds the
capabilities and cannot use them. Then `PR_CAP_AMBIENT_RAISE` for both —
the step an implementation gets wrong silently. The `run_as` helper is a
separate process reached by `fork`+`exec`, and on `execve` of an ordinary
file the kernel derives the new permitted set from the file's own
capabilities, which are none. The ambient set is the only one that survives
an `execve`, and therefore the only way the helper ever sees the capability
its existence depends on.

`no-new-privileges: true` stays on and does not conflict: it governs what
`execve` may grant *from a file*, and the ambient set is not that. Asserted
rather than argued — a test sets `no_new_privs`, performs the drop, `exec`s
`/bin/cat` and reads the capabilities back out of the child's
`/proc/self/status`.

Three things keep the change from reaching anyone who did not ask for it:

- **Off unless configured.** Without `GATEKEEPER_DROP_TO` the module does
  nothing, which is also what stops `gatekeeper serve` on a bare host from
  trying to become a uid that does not exist there. Deliberately not baked
  into the image either: a container started as `user: "0:0"` with no
  `cap_add` would then refuse to boot, and that is somebody's working
  deployment today.
- **The capabilities are handed back when unused.** The drop has to precede
  reading the configuration, so the two are kept on the chance a toolkit
  wants them; if none declares `run_as`, startup discards them and logs it.
  The common case ends up holding nothing.
- **A failed drop aborts startup** with exit 2. A server told to give up
  root that could not must not go on to serve requests while its log says
  568.

Stated plainly, because the profile is easy to over-read: a process holding
`CAP_SETUID` can call `setuid(0)` at will, so this is **not** a boundary
against a compromised gatekeeper. Against an attacker with code execution
inside the process it is worth about what `user: "0:0"` is worth. What it
buys is narrower and real: file ownership, a smaller blast radius for the
ordinary bugs that are not code execution, and a capability set of two
entries rather than root's full complement. `docs/DEPLOYMENT.md` says so at
the point of choosing.

This reverses an invariant 0.31.0 had just finished pinning. That release
added `test_no_internal_drop.py` to settle, after three reports, that
gatekeeper never changes its own uid — and this one gives that up on
purpose. The test file is rewritten rather than deleted: it now pins the
narrower guarantee (only two modules may change identity, the startup one
only behind its setting, `drop_privileges` called from `main()` alone) and
keeps the diagnostic that made it worth having. With `GATEKEEPER_DROP_TO`
unset, a process at 568 was still started at 568, and hunting for an
internal drop is still a dead end.

Ten tests in `test_selfdrop.py`, all of the real ones needing root and so
running in the `tests (root)` job: that the drop keeps exactly the two
capabilities in all four sets, that they survive an `execve` under
`no_new_privs`, that `run_as: root` really writes a root-owned file from a
568 server, that a toolkit *without* `run_as` still writes as 568, that root
without `cap_add` is refused with the reason, that dropping to uid 0 is
refused outright, and that a failed drop exits 2 instead of serving.

## 0.31.0

**Reported again: `user: "0:0"` and `cap_add` both set, container recreated, and the process is still `uid=568` with an empty `CapEff` — so something inside gatekeeper must be dropping privileges. Nothing is. This release makes that checkable instead of arguable, and removes the `compose.yaml` trap that most likely caused it.**

There is no internal privilege drop, and now a test says so rather than a
changelog entry. `test_no_internal_drop.py` parses every module under
`src/gatekeeper` and fails if any of them calls `setuid`, `seteuid`,
`setreuid`, `setresuid`, the four `gid` equivalents, `setgroups` or
`initgroups` — with one allowance, `_runas.py`, whose calls run in the
short-lived helper *child* after the server has already forked and exec'd
it. Parsed rather than grepped, so the many docstrings that discuss
`setresuid` do not count as calling it. Further tests pin the other places
a drop could hide: that `become` is called from the helper's own entry
point and nowhere else, that the Dockerfile's only `USER` line is
`USER 568:568`, and that `ENTRYPOINT` goes straight to the console script
with no `gosu`/`su-exec`/`setpriv` wrapper in the image.

Which leaves the question the report should actually have been pointed at.
gatekeeper is started as some uid and stays it, so a process at 568 was
*started* at 568, and what starts it there is the image default —
`USER 568:568`. A compose `user:` overrides that unconditionally. If the
process is 568, the `user:` never reached the container, and no amount of
reading Python will explain why.

**The likeliest reason is a trap 0.30.0 shipped in `compose.yaml` itself.**
The commented block for enabling `run_as` contained its own
`# user: "0:0"` line, three lines under a comment warning not to add a
second `user:` key. Uncommenting the block did exactly that. A YAML mapping
with a repeated key does not merge — compose keeps one, and if it keeps the
`"568:568"` at the top of the service the result is precisely the reported
state: `cap_add` accepted, container still 568, `CapEff` empty, every
`run_as` call failing with a message about capabilities. The block no longer
contains a `user:` key to uncomment; it says to edit the existing line and
explains why there is nothing to uncomment. A test asserts the service
declares exactly one `user:` key and that no commented-out one is waiting.

The startup error now names all of this. Where the process is not root it
says gatekeeper never changes its own uid, that the image default is
`USER 568:568`, and lists what to check in order of likelihood: two `user:`
keys, a container restarted rather than recreated, or a compose file at a
different path than the one edited — with the `docker inspect -f
'{{.Config.User}}'` that settles all three. The previous wording named the
right cause ("Docker grants capabilities to uid 0 only") but left the reader
to work out that the container was not root *despite the file*, which is the
step where the search turns inward and stalls.

New, and off unless asked for: `GATEKEEPER_REQUIRE_RUN_AS=1` refuses to
start when a toolkit declares `run_as` and the process cannot assume another
user, exiting `2` with the reason. Without it — the default, unchanged — such
a container starts, logs an `ERROR`, passes its healthcheck, looks entirely
healthy, and fails every `run_as` call until somebody reads the log. It stays
opt-in because a toolkit may carry `run_as` for a call nobody makes, and
aborting on that would turn a merely over-declared deployment into one that
will not boot.

`docs/DEPLOYMENT.md` gains both: a section for "the container still comes up
as 568" with the three causes and the command that distinguishes them, and
one for the new switch. Ten tests cover the release, including a counter-test
that the compose assertion really does fail against the block as 0.30.0
shipped it.

## 0.30.2

**Fix: the `tests (root)` job named one test file, so the privilege tests added in 0.30.1 never ran in CI.**

0.30.0 added that job precisely because `needs_root` tests skip themselves
on an ordinary runner, which meant the assertions carrying the privilege
boundary were exercised nowhere. It ran `pytest tests/test_runas.py`. Then
0.30.1 put its own `needs_root` tests -- that a `local` binary really does
inherit ambient capabilities without the wrapper, that it holds none with
it, that a failed drop stops the binary running -- in a second file, and
the job kept naming only the first. The gap it was built to close reopened
one release later, silently and in exactly the way the job existed to
prevent.

A list of files here is maintenance that gets forgotten, so there is no
list: the job runs the whole suite as root. Any `needs_root` test, in any
file, present or future, runs without anyone remembering to wire it up.
The cost is a second full run of the suite, parallel to the ordinary one
and so free in wall-clock time.

## 0.30.1

**Fix: a `local` toolkit's binaries inherited gatekeeper's ambient capabilities. `docker`, `df`, `free` and `cat` ran holding `CAP_SETUID` — one call from being root — with no use for it.**

Only reachable in the deployment 0.30.0 opened up: gatekeeper started
unprivileged but keeping `CAP_SETUID`/`CAP_SETGID` across its own drop, a
`setpriv`/`gosu` wrapper. Capabilities kept that way necessarily live in
the *ambient* set, and the ambient set is inherited by every `execve`,
not only the one that needs it. Where the container starts as root and
gains the two through `cap_add`, they sit in uid 0's permitted set, no
child inherits them, and none of this applies.

0.30.0 reported this as a `WARNING` and left it standing, on the grounds
that the obvious mechanism was unavailable: clearing the ambient set
process-wide would disarm the `run_as` helper too, toggling it around
each spawn is a race across concurrent calls (the same objection that
rules out `seteuid` in the file executor), and a `preexec_fn` runs
between `fork` and `exec` in a process with an asyncio loop and threads
-- the exact window `_runas.py` uses `fork`+`exec` to stay out of. All
three still hold. What none of them ruled out is doing the work in a
process that is already past that window.

So `local` binaries are now exec'd through `_unpriv.py`, the mirror image
of `_runas.py`: where that module exists so one `file` operation can run
with *more* authority than gatekeeper, this one exists so a binary runs
with *less*. It empties its own capability sets, verifies they are empty,
and then `execve`s the real binary over itself. If the drop does not
take, it refuses to run the binary at all -- a `docker` that silently
kept `CAP_SETUID` is indistinguishable from a correct call from the
outside, which is the whole reason this is worth a process.

Three properties keep it from being felt anywhere else:

- **It is absent where there is nothing to strip.** The wrapper is
  inserted only when the process actually holds ambient capabilities.
  Every other deployment spawns binaries directly, with no extra exec and
  no behaviour change.
- **The pid does not move.** `execv` replaces the wrapper rather than
  forking, so the pid `execute.run` holds is the binary's. The timeout,
  the process-group kill on timeout and the output streaming are
  untouched.
- **Failures read the same.** A missing or non-executable binary raises
  the same `EXECUTOR_UNAVAILABLE` denial with the same wording, naming
  the binary rather than the interpreter asked to run it -- so whether a
  deployment inherits capabilities stays invisible to every caller.

Thirteen tests, in both directions: that a binary really does inherit the
capabilities without the wrapper (so the test below cannot pass against a
wrapper that does nothing), that `cat` reports all four of its capability
sets empty with it, that the drop failing stops the binary running, that
the pid survives, and that both denials are identical wrapped and
unwrapped.

## 0.30.0

**`run_as` now decides on the capability it actually needs instead of on uid 0 — a container told to add `cap_add: [SETUID, SETGID]` while still running as 568 was refused with a message asking for precisely what had just been added.**

Reported as: `run_as` on a `file` toolkit kept failing with *"gatekeeper
runs as uid=568 gid=568 and holds no privilege to change user"* after the
container had been recreated with `cap_add: [SETUID, SETGID]`, with
startup confirming the new configuration. The suspicion was a privilege
drop somewhere in startup that lost the capabilities for want of
`PR_SET_KEEPCAPS` before the `setuid`.

There is no such drop. gatekeeper never changes its own uid: outside the
short-lived `run_as` helper child, no `setuid`/`setresuid`/`initgroups`
call exists anywhere in the tree, and there is no entrypoint wrapper.
`PR_SET_KEEPCAPS` would have had nothing to keep capabilities across.

The real cause is one line in `become()`, which asked `geteuid() != 0`
and, on failure, advised adding `CAP_SETUID` and `CAP_SETGID`. That is
wrong in both directions. **Docker puts `cap_add` entries in the
permitted set of uid 0 only**, so a container that gains the capabilities
while its `user:` line still reads `568:568` comes up with an empty
`CapEff` — granted and simultaneously unusable — and the call fails with
the same message that asked for what was already there, redeploy after
redeploy, while the half that would have fixed it (`user: "0:0"`) is the
one thing the message never mentioned. In the other direction, a root
process whose capabilities were dropped passed the uid test and failed
three lines later at `setresuid` with a bare `EPERM`.

`become()` now reads `CapEff` from `/proc/self/status` and gates on
`CAP_SETUID`/`CAP_SETGID`, falling back to uid 0 only where the set
cannot be read at all. The failure message names which of the two halves
is missing and prints the capability set, and startup reports the same
thing as a checked fact rather than a restatement of `toolkits.yaml`: one
`INFO` line when `run_as` is usable, one `ERROR` naming the cause when it
is not. `compose.yaml`, `README.md` and `docs/DEPLOYMENT.md` say
throughout that both halves are required and that neither works alone.

Gating on the capability rather than on uid 0 also admits a deployment
that was previously refused outright: a process that is *not* root but
holds the two capabilities ambiently, as a `setpriv`/`gosu` wrapper
leaves it. That path needs one thing the root path gets for free —
leaving uid 0 makes the kernel empty the capability sets, but a change
between two non-root uids does not, so a child that kept `CAP_SETUID`
would be one `setuid(0)` from root. `become()` therefore clears the sets
explicitly with `capset` and verifies the result before running the
operation.

Two further gaps in that child, found while hardening the above:

- **The bounding set stays full.** `capset` does not reach `CapBnd`, and
  lowering it needs `CAP_SETPCAP`, which no deployment here grants and
  which would be an odd capability to grant in order to *drop*
  capabilities. While it is full, a setuid-root binary or a file carrying
  capabilities remains a route back up for anything the child execs. The
  child now sets `no_new_privs` as its first act, which closes that class
  outright, needs no privilege, cannot be undone, and costs nothing — the
  file operation runs in-process and never execs. It does not impede the
  drop: `no_new_privs` restricts what `execve` may grant and nothing
  about `setresuid`.
- **The verification only asked about `CapEff`.** A capability in the
  permitted set is one `capset` from being usable again and one in the
  ambient set survives the next `execve`, so that check called a process
  clean that was not. All four sets are read and any non-empty one is
  named.

Ambient capabilities are inherited by every process gatekeeper spawns,
not only the helper that needs them — a `local` toolkit's binaries would
hold `CAP_SETUID`/`CAP_SETGID` they have no use for. That cannot be
narrowed from the inside (clearing the ambient set would disarm the
helper too, and clearing it per-spawn would need a `preexec_fn`, which
reintroduces the fork-in-a-threaded-process hazard the helper avoids by
using `fork`+`exec`), so startup logs a `WARNING` naming the set, and
`docs/DEPLOYMENT.md` recommends the root + `cap_add` deployment wherever
`local` toolkits are also in play.

Finally, the privilege tests no longer skip themselves in CI. Everything
that asserts the boundary — that the drop really gives up authority, that
root is not regainable, that no capability survives — runs only as root
and was therefore skipped on every hosted runner. A `tests (root)`
container job now runs `tests/test_runas.py` as root, verifies first that
it is genuinely privileged (so a runner without the capabilities cannot
skip its way to green), and gates the image build alongside the ordinary
suite. Ten new tests cover the change, including both misdiagnoses and
the ambient-capability path end to end.

## 0.29.1

**Fix: `admin.toolkit_list` never reported `run_as` -- an approved toolkit_update proposal looked like it never took effect, with no restart able to fix that.**

Reported as: `run_as: root` on a `file` toolkit was genuinely approved and
deployed (the audit log showed the correct `before: null -> after:
"root"`), but `admin.toolkit_list` kept reporting nothing for it,
restart included. Traced it against 0.29.0's own change: `run_as` joined
`toolkits.yaml`, the loader (`load_tier1`), the toolkit-update proposal
path, and the `/ui` reference card -- but `admin_service.py`'s
`toolkit_list` dict comprehension was never taught the field, so it
simply never appeared in the response. Both halves that actually matter
were already correct and verified by a fresh reproduction: `toolkits.yaml`
carried the write (persistence is one write path, shared unconditionally
by create/update/delete), and `Service.reload_config` reassigns
`self.tier1` synchronously in the same process, so the value was live the
entire time. `toolkit_list` just never looked. Restarting the container
could not have fixed it, because the dict was missing the key regardless
of what `tier1.toolkit(name).run_as` held.

This is the same shape of bug `target`/`credential` needed fixing for
once already, per `toolkit_list`'s own docstring -- a field that exists
on `Toolkit` but is missing from this one reporting dict reads as "not
configured" to whoever asked, when it was really just unreported.

Fix is one line: `"run_as": tk.run_as` in the dict, reported plainly
(`None` on every toolkit that never set it, not merely absent). Three
tests guard it: presence when unset, the actual value when a toolkit
declares it at load time, and the exact reported scenario end to end --
propose a `run_as` update, deploy it, and read it back from
`toolkit_list` on the same running process with no restart in between.

## 0.29.0

**`run_as` is now changeable through a human-reviewed toolkit proposal, not only by a redeploy.**

0.28.0 shipped `run_as` (which OS user a `file` toolkit's operations run
as) as the one Tier 1 field refused in every proposal, on the grounds that
it decides *with whose authority* an operation runs rather than what is
allowed. That ban does not survive contact with `admin.toolkit_propose`,
which already carries a toolkit's **full** body, `path_roots` included: an
agent could propose a broad `file` toolkit and then update it. The ban cost
friction and bought no boundary, so it is gone rather than left standing as
something that reads like a guarantee and is not one.

`run_as` joins `executor`/`binaries`/`denied_args` in
`UPDATE_WRITABLE_FIELDS`:

```
admin.toolkit_update(name="agentcfg", updates={"run_as": "3001:3001"})
```

Still always-pending, still never live until a human approves it at
`/ui/requests`. `null` clears it, handing the toolkit back to the container
user — the inverse had to be proposable too, or undoing a `run_as` would
need the redeploy this path exists to avoid.

**What did not move, and is where the boundary actually lives:**

- **The container's privilege.** `run_as` only does anything where the
  container was started with `CAP_SETUID`/`CAP_SETGID`. No proposal can
  reach that decision. On a deployment that never granted it, a deployed
  `run_as` makes the calls *fail*, not escalate.
- **`path_roots` and `protected_resources`** stay redeploy-only. So a
  proposal may change *who* an operation runs as, never *where* it may
  reach. A test asserts `UPDATE_WRITABLE_FIELDS` is exactly those four
  names, so widening it stays a deliberate edit with a test to change
  rather than a one-word diff.

Be clear-eyed about what this does open: on a deployment that has already
granted the capabilities for one toolkit, an approved proposal can point an
*existing* `file` toolkit — including one whose `path_roots` are already
broad — at a more privileged user. The review card now says so explicitly
rather than leaving `run_as` to read as one more line of YAML: when a
proposal carries the field, the Approve & Deploy dialog names the user and
states that every file operation on that toolkit would run as it.

The tool schema gained `run_as` too — opening only the server-side set
would have left the MCP schema silently rejecting it one level up, so
there are tests at both layers.

## 0.28.0

**A `file` toolkit can now say which OS user its file operations run as (`run_as`) -- per toolkit, never globally, and never silently.**

The `file` executor works in-process, which is exactly what makes it safe
(no shell, no argv, one fixed operation per tool) and also its one limit:
every read and write happens as whatever user gatekeeper itself runs as,
`568` in the shipped image. A directory that belongs to somebody else with
mode `0700` is therefore unreachable no matter how `path_roots` is written
-- not because Tier 1 forbids it, but because the kernel does. The obvious
workaround, widening the container's own rights, is FR-4.9's union-of-needs
mistake applied to file ownership: every toolkit gains what one toolkit
needed.

A `file` toolkit may now declare `run_as` in `toolkits.yaml`, either an
account inside the image or the numeric `uid:gid` pair for a host uid that
has none:

```yaml
  agentcfg:
    executor: file
    path_roots: [/mnt/raid/agent]
    run_as: "3001:3001"
```

What the field is and is not:

- **Per toolkit, and only `file`.** `run_as` on a `docker`/`local`/`http`/
  `truenas`/`ssh` toolkit aborts startup rather than being ignored --
  config that reads as "these run as somebody else" and does not is worse
  than config that refuses to start. A `file` toolkit without the field
  takes the same in-process path as before, byte for byte; a test asserts
  that path still spawns nothing.
- **Redeploy-only.** No parameter, no tool field, no `/admin/mcp` call
  picks a user -- the rule FR-8.3i already states for destinations. It is
  refused even in a human-reviewed toolkit proposal, because it decides
  *with whose authority* an operation runs rather than what is allowed,
  and the redeploy is where the same person also decides whether the
  container may hold the privilege to honour it.
- **No silent fallback.** A process that cannot become the requested user
  fails the call and says so. Running it as the container user instead
  would make `run_as` a suggestion, and would dress a `Permission denied`
  up as though the override had been in effect.

An in-process executor cannot assume another user: `seteuid` is
process-wide, leaks into every concurrent call, and is reversible by
construction -- the opposite of a privilege boundary. So a `run_as`
operation runs in a short-lived child (`_runas.py`) that drops privileges
irreversibly first -- real, effective *and* saved ids together,
supplementary groups replaced -- verifies the drop took effect including
that root is no longer regainable, and only then touches the filesystem.
It re-checks the path against `path_roots`/`protected_resources` on the
privileged side too, and takes its request over stdin rather than argv: a
`file.write` carries the whole file content, which has no business in
`/proc/<pid>/cmdline`. A setuid-root helper binary in the image was the
alternative and is worse -- permanently privileged, reachable by anything
in the container.

Because the child is a real process it can also hang, so the `file`
executor now honours `timeout_seconds` on this path, with FR-6.9's
distinction intact: a killed non-idempotent write reports `unknown`, not
`failed`.

**Deploying this costs the container its unprivileged start, so scope it
deliberately.** `run_as` needs `user: "0:0"` plus `cap_add: [SETUID,
SETGID]` (everything else stays dropped; `no-new-privileges` stays on).
Prefer the owning uid over `root`: it is bounded by that user's own
permissions, whereas root additionally needs `CAP_DAC_OVERRIDE`, which
reads every file on every mount. `docs/DEPLOYMENT.md` has the full
recipe, `compose.yaml` the commented block, and startup logs a warning
line naming the user for every toolkit that declares one. A deployment
that adds none of this is completely unaffected.

Also in this release, from commits that had not been published yet:
`admin.toolkit_delete` (propose removing a Tier 1 toolkit over
`/admin/mcp`, same always-pending human-deploys path as
`toolkit_propose`/`toolkit_update`), and `/ui/requests` grant_set review
cards now show only the tools a proposal actually adds or removes instead
of re-listing the identity's whole resulting set.

## 0.27.3

**Fix: the access map's hover popup, properly this time -- clipped popups *and* the blank space below the table both gone.**

The last three releases each traded one symptom for another here, because
the constraint was never actually established. It is this: the matrix
needs `overflow-x: auto` to scroll sideways when there are many toolkits,
and CSS does not allow the *other* axis to stay `visible` when one axis
scrolls -- it is forced to a clipping/scrolling value. (`overflow-y:
clip` plus `overflow-clip-margin`, the obvious escape, computes straight
back to `hidden` here; measured in-browser, not assumed.) A cell's popup
therefore **cannot** leave that box, and the only real question is how to
make it fit inside. The two failed attempts:

- leaving the forced `auto`: popups keep their laid-out size at
  `opacity: 0`, so they inflated the scroll area and scrolling down led
  into a void (0.27.0);
- `hidden` + a tall `padding-bottom`: a popup hangs below *its own row's
  cell*, not below the table, so upper rows still clipped -- and 224px of
  permanently blank space read as broken on its own (0.27.1/0.27.2).

Now: the popup's height is bounded (`max-height: 9rem`, with the tool
list taking the leftover room and scrolling, so the identity/toolkit
title and call counts stay pinned), and rows near the bottom of the
table open their popup *upward* instead -- decided in `_access_matrix`,
which is the only place the row count is known. A table of three rows or
fewer has no rows above to open into either, so it alone also reserves
room at the top. Everything else keeps its column headers flush.

Verified in a browser against a 16-toolkit, 4-identity matrix
reproducing the reported layout: all 26 popups on the Overview and all
26 on the full-page map render with **zero** clipping, zero dead
vertical scroll, horizontal scrolling intact, on both the 4-row and the
filtered 2-row table -- with the reserved space down from 224px to 72px.

## 0.27.2

**Fix: the chart's hover tooltip rendered ~3x oversized, still hiding half its text off-screen.**

0.27.1 fixed the tooltip being clipped by moving it into one wide
`<foreignObject>` spanning the whole chart. That fixed the clipping but
not the real bug: content inside a `<foreignObject>` is painted through
the enclosing `<svg>`'s own viewBox-to-viewport scale -- this chart's
`viewBox="0 0 300 112"` rendered at up to ~1000 CSS px wide is roughly a
3x transform, and that transform applies to *everything* in the
foreignObject's subtree, including CSS `rem`/`px` sizes. A `.7rem`
tooltip came out looking like a `2rem` one, badly overlapping the bars
next to it.

Moved the tooltip out of the `<svg>` entirely: it's now a plain HTML
`<div>` positioned as a sibling of the chart, overlaid via `position:
absolute; inset: 0` on a wrapping `.chart-wrap` -- ordinary CSS box
layout, not subject to the SVG's internal coordinate transform at all.
Verified live: tooltip font now renders at the correct 11.2px (`.7rem`)
instead of the ~34px it was rendering at before.

Also: the access map's hover popups were getting clipped by last
release's `overflow-y: hidden` fix far more often than expected -- a
popup extends below *its own row's cell*, not below the table, so it
doesn't take a last-row cell to hit the bottom edge. `.am-tools` is
already capped at max-height 9rem, so a popup's tallest possible size is
bounded and known; reserved that much as `padding-bottom` on the
scroll container so `hidden` has room to never actually need to clip a
real popup. Also gave both scrollable areas (the access map and the new
recent-events card) a thin, themed scrollbar instead of the browser's
unstyled default.

## 0.27.1

**Fixes two real regressions from 0.27.0's own fixes.**

**The chart's new hover tooltip rendered visibly broken** -- clipped mid-
word, overlapping neighboring bars. 0.27.0 gave each hour its own
`<foreignObject>` exactly `slot_w` (~25 of 300 user units) wide to hold
the tooltip; a `<foreignObject>` clips its content to its own box, so
anything wider than that sliver -- which a "14:00 &ndash; 3 ok, 1
denied/failed" tooltip always was -- got cut off rather than overflowing
into view. Replaced with a single `<foreignObject>` spanning the whole
chart, divided into equal hourly zones with a plain flex row (no
per-zone positioning needed, let alone one that would've hit the same
`style=""` CSP wall as the hero bar did last release) -- a tooltip can
now overflow past its own zone into the shared box instead of being
clipped.

**The access map grew a wall of empty scrollable space below the
table.** 0.27.0's `.am-wrap { overflow-x: auto }` fix for the table
spilling out past its card had a side effect: per spec, a non-visible
overflow-x forces overflow-y away from "visible" too, defaulting it to
"auto". Every granted cell's hover popup is `position: absolute` and
still occupies its full laid-out size at `opacity: 0` (hidden, not
removed) -- with both axes now "auto", those normally-invisible popups
inflated the table's scrollable area, and scrolling down led into empty
space with nothing in it. Set `overflow-y: hidden` explicitly instead of
leaving it to that default; the trade-off is a popup hanging off the
very bottom row can get clipped instead of floating fully clear, far
rarer and far less confusing than the empty-space bug it replaces.

**Also:** the Activity/Recent-events split (new in 0.27.0) let the feed
grow to fit all 20 items before the grid measured row height, so an
uncapped feed became the tallest thing on the row and stretched the
chart's card to match -- a wall of empty space below the chart. The
feed's pad now caps at a fixed max-height close to the chart's own
typical rendered height and scrolls past that instead of growing past
it, keeping both cards close in height.

## 0.27.0

**Overview: fixes a CSP bug in the previous release, plus several real layout bugs on the Activity/Access map cards.**

**The hero's outcome bar was silently broken since 0.26.0.** It used
`<div style="width:N%">` for the ok/denied split; this console's CSP
(`style-src 'nonce-...'`, no `unsafe-inline`) does not cover per-element
`style=""` attributes -- only the one nonce'd `<style>` block -- so the
browser silently dropped the width and the bar never showed a
proportional split. Same landmine `_integration_logo`'s docstring already
warned about, hit for real this time. Rebuilt as an inline SVG (`<rect
width="N">`, a plain geometry attribute, not CSS) instead.

**Layout fixes, all pre-existing (not introduced by 0.24.0-0.26.0, just
made more visible by a taller chart and a live deployment with more
toolkits and history than the dev fixtures):**

- `.am-wrap` was `overflow: visible` despite the `::-webkit-scrollbar`
  rules right below it clearly intending a scrollable box -- a wide
  access map (many toolkits) spilled out past the card's edge instead of
  scrolling sideways. Now `overflow-x: auto`.
- `.filter-row` (the search box + button on the access map, overview, and
  tools pages) had no CSS rule at all -- input and button fell back to
  inline-flow baseline alignment, which is what actually made the search
  button look misaligned. Now a proper flex row.
- `.spacer` (pushes toolbar buttons to the right) was scoped to
  `.card-head .spacer` only, so it did nothing inside `.filter-row`'s
  Cards/Matrix toggle on the Tools page. Unscoped -- `flex: 1` is a no-op
  outside a flex box anyway, so this costs nothing where it already
  worked.
- The Activity card's chart+feed split had a broken `.card > .pad`
  selector two levels too deep to ever match, so the whole block had zero
  padding -- chart and feed sat flush against the card's edges, which is
  why the feed's scrollbar looked like it was bleeding past the border.
  Split Activity and Recent events into two separate cards (also just
  more consistent with the rest of the page), each getting real padding
  for free from the existing `.card > .pad` rule, and the feed now
  stretches to fill its card's full height instead of a fixed 200px.
- The access map's tool-list popup had no cap on height or width-safety
  for long destination-qualified tool ids (`docker.compose_up@nas-2`) --
  added `overflow-wrap` and a scrollable max-height so a long grant list
  or a long id can't push the popup off-screen.
- The chart's axis labels were sized for the chart's *old* height and
  read oversized once the chart got taller in 0.26.0 -- reduced from 9px
  to 7px.

**New: a real hover tooltip on the activity chart.** The `<title>` added
in 0.26.0 for hover counts relies on the browser's native (OS-styled,
often slow) tooltip, which most people never notice is there at all.
Replaced with a themed, instant CSS `:hover` tooltip matching the access
map's own popups -- positioned via `<foreignObject>` at plain SVG x/y/
width/height (not `style=""`, same CSP reason as the hero bar fix above).

## 0.26.0

**Overview: a real temperature gradient on the access map, and a taller, gradient-filled activity chart.**

The access map's heat coloring was shades of one hue (green, more or
less saturated) -- differentiating "busy" from "quiet" meant comparing
saturation, which doesn't read at a glance in a wide, dense matrix.
Granted-but-quiet pairs stay green; busy pairs now go amber (reusing
`--warn`); the busiest go a dedicated burnt orange (`--heat-hot`, new
token) rather than `--deny`'s crimson, so "this pair sees a lot of
traffic" never reads as "this pair is dangerous" -- `--deny` stays the
only color that means that.

The activity chart is about 30% taller and its bars now use a
top-lighter/bottom-richer gradient fill (`<linearGradient>`, stop-opacity
only -- still tracks `--ok`/`--deny` exactly in both themes, no separate
gradient palette to maintain) instead of a flat color, so a filled bar
reads as a filled column rather than a sticker. The current hour gets a
small accent-colored dot above its bar and a bolded axis label, so "now"
doesn't require reading all the way to the right-hand edge to find.

## 0.25.1

**Fix: the activity chart's gridlines were nearly invisible.**

`.c-grid` used `var(--line)` -- the same near-background-color token used
for card borders -- which in dark mode sits at #1e2a2e against a #101619
card, too low-contrast to read as a scale reference once bars covered
most of the height they'd otherwise be visible against. Switched to
`var(--muted)` with explicit opacity: the 0% baseline is solid at .6
opacity (a fixed reference even where no bar reaches it), the 50%/100%
lines are dashed at .4 opacity so a bar sitting at peak height doesn't
make the 100% line look like a stray solid stroke poking out beside it.

## 0.25.0

**Overview: a full visual redesign, not just clickable tiles.**

The flat 7-tile stat grid from 0.24.0 is replaced with a hero: a
server-rendered radial gauge (plain SVG `stroke-dasharray` arithmetic, no
JS or chart library — the CSP forbids scripts entirely) showing the
success rate at a glance, next to the call count, an ok/denied outcome
bar, and a legend. The gauge and call count link to `/ui/stats`, same as
the tiles they replace. The remaining posture counts (tools active,
identities, protected resources, tools disabled) move to a smaller
chip row underneath — still clickable, deliberately less visually loud
than the hero above it.

The activity chart's bars are now clipped to one rounded shape per bar
instead of two independently-rounded rects, so the ok/denied color seam
reads as a single pill rather than two lozenges pinched together; added
horizontal gridlines and a native `<title>` tooltip per bar (exact
counts on hover, no JS). The access map got more breathing room, zebra
striping on the identity/role/tools columns, and a subtle inset
highlight on granted cells.

Fixed in the same pass: `_dashboard_icon_url` had a bug where it always
guessed a dashboardicons.com URL from the raw toolkit name as a last
resort, even for toolkits with no icon there — producing a silently
broken `<img>` with no way to recover (the CSP forbids `onerror`
fallbacks along with every other script). It now returns `None` unless
there's a real slug or integration match, and the access map falls back
to a colored-monogram badge (reusing `integrations.py`'s existing
`monogram()`, now shared instead of duplicated) so an unmatched toolkit
gets a deliberate, varied look instead of a broken image or one flat
generic icon repeated for everything.

## 0.24.0

**Overview: stat tiles are now links, and pending requests surface on the front page.**

The stat tiles at the top of `/ui/` (Tools active, Identities, Protected
resources, Tools disabled, Calls, Success rate, Events) were static — the
`.stat-link` CSS class needed to make them clickable had existed in the
stylesheet but nothing ever used it. Each tile now links to the page that
explains its number (Tools, Identities, the Tier 1 reference, Stats,
Audit).

A pending Tier 1 change or toolkit proposal previously showed only as a
small badge on the "Requests" nav item — easy to miss if you weren't
looking at the sidebar. The Overview page now shows a banner with the
count and a direct link to `/ui/requests` when anything is awaiting
review, using the same counting logic the Requests page itself uses.

Also fixed in passing: the "Events" tile's icon name (`"list"`) didn't
match any defined icon and rendered blank; it now uses the same `"clock"`
icon as the Audit page it links to.

## 0.23.3

**Fix: a tool whose shape no longer fit its toolkit's executor could crash every future startup.**

`load_catalog` only caught its `Tier1Violation` exception subclass to
gracefully disable a stale tool definition; `_parse_tool` also raises the
plain `ConfigError` base class for a tool whose *shape* doesn't match its
toolkit's executor (e.g. a `binary`/`argv`-shaped tool with no
`file_operation`, after the toolkit's executor changed from `local` to
`file`). That case was uncaught -- it crashed catalog loading entirely,
which crashed every subsequent `gatekeeper serve` startup (`cmd_serve`
exits 2 on any `ConfigError`), not merely disabled the one tool. Combined
with `restart: unless-stopped`, a single stale tool definition left after a
`toolkit_update`/`toolkit_propose` executor change (or a redeploy that
changes one) could crash-loop the whole service until someone edited
`tools.yaml` on the host directly.

`load_catalog`'s per-entry `try` now catches `ConfigError` broadly (which
includes `Tier1Violation`) -- any tool definition that fails to parse
against the *current* Tier 1 is logged and disabled, exactly what FR-4.7
already promised for the narrower case. `strict=True` (CI) still aborts on
either exception, unchanged. What still raises unconditionally --
`tools.yaml` itself being structurally broken (a non-mapping entry, an
unresolvable `current_version`, a duplicate tool ID) -- is intentionally
unaffected: that is the file being corrupt, not one entry going stale.

## 0.23.2

**Security fix: `admin.toolkit_update` applied instantly from `/admin/mcp`, with no human review.**

v0.23.0 gave `ConfigStore` a narrowly-*field*-scoped (`executor`/`binaries`/
`denied_args` only) but not narrowly-*approval*-scoped write path to
`toolkits.yaml`: `admin.toolkit_update` called it directly and applied the
change immediately via `reload_config`, with no pending-approval step. This
contradicted the two-tier model's key invariant -- restated in `store.py`'s
own module docstring the whole time this was live, one function below the
contradiction -- that Tier 1 is never runtime-writable without a human in
the loop, and that nothing reachable from `/admin/mcp` can write
`toolkits.yaml` on its own (`docs/ARCHITECTURE.md`). In practice, an
admin-role MCP token could flip a toolkit's executor (e.g. `local` ->
`ssh`) live, unreviewed, the moment it called the tool.

Found while investigating an unrelated read-only-mount failure report: the
only thing that had stopped an instant, unreviewed executor change on a
report from the field was the operator's own `:ro` config mount -- an
accident of that deployment, not a control the software enforced.

Fixed: `admin.toolkit_update` now proposes into the same
`toolkit_proposals.yaml` queue `admin.toolkit_propose` already used
(`ToolkitProposalStore` gains a `kind` field, `"create"` or `"update"`),
reviewed and approved only by a human at `/ui/requests` (Toolkit tab),
exactly like a new-toolkit proposal. `ConfigStore.save_toolkit` (the
function that made this possible) is removed entirely -- `store.py`'s
guarantee that it has no function writing `toolkits.yaml` is true again,
not just asserted.

## 0.23.1

**Fix: `file.write`/`file.patch` rejected any multi-line content.**

`validate.py`'s control-character check (FR-6.3) ran on every string
parameter before its pattern was consulted, rejecting `\n`/`\t` unconditionally
— including `file.write`'s `content` and `file.patch`'s `old_string`/
`new_string`. Since `config/examples/file-tools.yaml` deliberately uses a
permissive `[\s\S]*` pattern to allow arbitrary file content, this meant
writing or patching any real (multi-line) file was silently impossible, with
no test exercising the path (existing tests called `execute_file.run`
directly, bypassing `validate.py` entirely).

Fixed with a per-parameter opt-out: `Parameter.allow_control_characters`
(`catalog.py`, set via `allow_control_characters: true` in a tool's YAML).
Off by default everywhere — FR-6.3 still applies to every other parameter
unchanged. Only `file.write`/`file.patch`'s content-bearing parameters opt
out, because their values are written to disk verbatim and never interpreted
as argv/URL/RPC structure, unlike every other parameter FR-6.3 protects.

## 0.23.0

**`admin.toolkit_update` + `file` executor registration fix.**

Two fixes:

1. **`file` executor was never registered in `KNOWN_EXECUTORS`.** The
   v0.22.0 `file` executor would have been rejected by `load_tier1` at
   startup with "executor 'file' is not enabled at this stage". Fixed.

2. **New `admin.toolkit_update` tool** — lets the admin change a
   toolkit's `executor`, `binaries`, and `denied_args` at runtime via
   `/admin/mcp`, without a manual file edit + redeploy. Security-critical
   fields (`path_roots`, `protected_resources`, `limits`) remain
   deploy-time only (FR-4.11) and are rejected. Applies immediately via
   `reload_config`.

6 new tests in `tests/test_toolkit_update.py` covering the rejection
contract and the full executor-switch + reload path.

---

## 0.22.0

**Built-in `file` executor: read/write/patch/list without shell.**

New executor type `file` that performs file operations directly in
Python — no shell, no process spawn, no argv chaining (FR-4 safe).

- `file.read` — read a file (bounded by `max_output_bytes`)
- `file.write` — write content, creates parent directories
- `file.patch` — replace a unique `old_string` with `new_string`
- `file.list` — list directory entries (files/dirs prefixed)

Path validation: `path_roots` enforced via `realpath` (no `..`
escape, no symlink breakout), `protected_resources` reject any
path touching `gatekeeper`/`dockhand`/`ix-dockhand`/`traefik`.

12 new tests in `tests/test_file_executor.py`.

---

## 0.21.0

**HTTP executor: nested JSON body templates.**

The `body` field in a tool spec now supports nested dicts, lists, and
scalar values — not just flat string→string maps. APIs like Tdarr that
expect `{"data":{"collection":"…","mode":"…"}}` can now be expressed.

- Leaf strings are `{param}` templates (same substitution as before).
- Non-string leaves (numbers, bools, null) pass through as static JSON.
- Flat body templates (existing tools) continue to work unchanged.
- 10 new tests in `tests/test_nested_body.py`.

---

## 0.20.9

**Test layers: ruff lint guard + serverInfo.version regression test.**

- `tests/test_lint.py`: runs `ruff check src/` inside pytest so
  import-ordering and style failures surface locally (not only in CI).
- `tests/test_version.py`: regression test that `build_mcp_server`
  uses `__version__`, not a hardcoded `"0.1.0"`.

---

## 0.20.8

**Fix: `serverInfo.version` reports actual version instead of hardcoded `0.1.0`.**

The MCP `initialize` response reported `version: "0.1.0"` regardless of
the installed release. Now uses `gatekeeper.__version__`.

---

## 0.20.7

**Fix: `grant_set` accepts bare tool IDs for multi-destination toolkits.**

`save_identity`/`create_identity` rejected `sabnzbd.request` as
"Unknown tool IDs" because the catalog only contains the
destination-expanded IDs (`sabnzbd.request@sabnzbd-movie`,
`sabnzbd.request@sabnzbd-serie`). Now bare IDs are validated against
the un-expanded form AND expanded to the actual catalog IDs before
saving — so `may_call()` succeeds at call time.

Also: call stats moved to top tile row (7 tiles), Activity card is
chart+feed only (70/30 split). Hover highlights and links on matrix
columns, identity rows, and tool IDs in popups.

---

## 0.20.5

**`admin.tool_get`/`admin.tool_list` now report `grantable_ids` — the actual, possibly destination-qualified id(s) `admin.grant_set` accepts.**

- A multi-destination toolkit's tools live in the catalog only as
  `<id>@<destination>` (FR-8.3h); the bare id an agent sees via
  `admin.tool_get` was never itself grantable, only its raw source
  definition. A grant submitted for the bare id was silently rejected as
  "Unknown tool IDs" on approval, with nothing in the read path pointing at
  why. Both responses now include `grantable_ids`, the exact id(s) to pass
  to `admin.grant_set`.

---

## 0.20.4

**Activity card: chart and feed side-by-side (80/20 split).**

Recent events now sit to the right of the call chart instead of below
it, cutting the Activity card's height significantly. Feed max 200px
with its own scrollbar.

---

## 0.20.3

**Overview layout: Activity above, Access map full-width below.**

The split-column layout (access map left, activity sidebar right) is
gone. Activity is now a full-width card on top with call tiles, chart,
and a scrollable event feed (max 280px). Access map sits below it at
full width — the matrix fits without horizontal scroll on most screens.

---

## 0.20.2

**Access matrix: hover popup replaces inline `<details>` expand.**

Cells no longer resize the row when expanded — hovering a grant cell
shows a floating popup above it with the identity→toolkit title, call
stats, and tool list. Pure CSS `:hover`, no JavaScript.

---

## 0.20.1

**Access matrix: integration logos from dashboardicons.com.**

Toolkit column headers now show the actual service logo (Jellyfin,
Sonarr, Radarr, etc.) loaded from the homarr-labs/dashboard-icons CDN
on jsDelivr — the same source the inline `_BRAND_LOGOS` were drawn
from, but now covering all 9000+ icons without hardcoding each one.

- CSP `img-src` widened to allow `https://cdn.jsdelivr.net`.
- `_dashboard_icon_url()` maps toolkit names to CDN SVG slugs, with
  a manual override table for names that don't match directly
  (hass→home-assistant, paperless→paperless-ngx, zfs→truenas, etc.).
- Logos render as `<img loading="lazy">` above the toolkit name.

---

## 0.20.0

**Access map redesigned: matrix grid replaces the Cytoscape.js graph.**

The Cytoscape.js graph (and before it the vanilla JS SVG graph) had a
spaghetti problem — with real-world identity and toolkit counts, edges
crossed so heavily the map was unreadable. The replacement is a
server-rendered HTML grid:

- **Identities as rows, toolkits as columns.** Each cell shows the
  number of granted tools (green, heat-mapped by call volume) or a
  dash (not granted). No edges, no crossing lines, no pan/zoom.
- **Expandable detail:** click a cell (native `<details>`) to see the
  concrete tool IDs and call stats for that identity×toolkit pair.
- **No JavaScript.** The entire map is server-rendered HTML + CSS.
  Removed: `_ACCESS_MAP_JS` (631 lines), `_vendor_cytoscape.py`,
  `CYTOSCAPE_JS_PATH`, `ACCESS_MAP_JS_PATH`, the JSON data endpoint,
  the JS routes, and the `script-src`/`connect-src` CSP exceptions.
- **Search** via `?q=` filters both identities and toolkits.
- 547 tests pass.

---

## 0.19.0

**Console shell: the sidebar and topbar title now stay fixed to the viewport instead of scrolling with the page; Overview's Access map and Activity cards match height.**

- **The content column, not the whole document, now owns the scrollbar.**
  `.app`/`.col` are pinned to `100vh` with `.col` scrolling internally, so
  the sidebar (`.side`) stretches to exactly the viewport height and never
  grows a scrollbar of its own, however long the page below it gets. The
  `<900px` mobile layout (sidebar collapses to a horizontal top bar) keeps
  its previous whole-page scroll, unaffected.
- **The topbar's subtitle now collapses once the page scrolls.** A small
  scroll listener toggles `.topbar.is-scrolled`, fading out the `<p>`
  subtitle so the sticky title bar takes less vertical space while
  reading; it reappears back at the top.
- **Overview's Access map and Activity cards render at equal height.**
  `.split` now stretches its two columns instead of sizing each to its
  own content, and the embedded map (`map-root-split`) grows to fill the
  remaining height rather than asserting its own `52vh`. `/ui/access-map`'s
  full-page map is unaffected.

## 0.18.1

**`admin.toolkit_list` reports a toolkit's target and credential name. The embedded access map's filter box and lane layout are fixed.**

- **`admin.toolkit_list` was missing the two fields that actually matter
  for diagnosing a toolkit.** It reported `executor`, limits, and
  `destinations` (the optional multi-host fan-out field) but never a
  toolkit's own `base_url`/`docker_host`/`ws_url` or which `credential` it
  references. That gap caused a real misdiagnosis: an agent debugging a
  401 read the missing field as "not configured" and proposed adding
  `destinations:` -- the base URL had been correctly wired the entire
  time, just never reported. Fixed by adding `target` (via the same
  `_target()` resolution the console's Tools page and access map already
  use, so this agrees with what a human sees) and `credential` (the name
  only -- the credential store stays write-only, FR-10.2, this doesn't
  change that).
- **The embedded Overview map card's filter box was cramming a text
  input, submit button, title, and "Open full page" link into one row
  narrower than the dedicated full page ever needs to be -- the
  placeholder text was visibly cut off.** The filter form now gets its
  own row, same structure the dedicated `/ui/access-map` page already
  used.
- **The map's lanes now rotate to match whatever container they're
  actually in**, instead of always laying out as columns. A short, wide
  container (the embedded card sits in half the dashboard's width) is a
  poor fit for tall stacked columns -- a short lane got stretched to
  match the busiest one's height, leaving huge gaps. Lanes are now
  columns when the container is taller than wide, rows (identities on
  top, toolkits below, spread left-to-right) when it's wider than tall --
  decided from the container's own measured shape at render time, not a
  per-route flag, so it also re-evaluates correctly on a browser resize.
  Each lane is now sized to its own item count rather than a shared
  per-lane maximum, which was the actual cause of the sparse look in
  either orientation.

## 0.18.0

**`admin.cred_propose`: an agent can name a new credential slot, but never touch its value.**

REQUIREMENTS.md §17 had an open question since the credential store's first
draft: "Do the first API keys come in via `admin.cred_set` after startup, or
via a one-time mounted file that is then removed?" Neither. There is still
no `admin.cred_set` (a single call that would carry a value over
`/admin/mcp`), and there never will be one that takes a value.

- **What an agent can do:** propose a credential's `name`, `kind`, and (for
  `api_key_header`/`url_query`) its `header`/param name. That's it — the
  tool has no `value` property, and `admin_service.py`'s `cred_propose`
  explicitly refuses one if sent anyway (the MCP SDK does not itself
  enforce `additionalProperties: false` against an unlisted argument, so
  this refusal is the actual enforcement point, not the schema alone).
  Every proposal lands in the same `pending.yaml` queue as a `grant_set` or
  `tool_delete` — visible at `/ui/requests` (Change tab) — but is excluded
  from "Approve all", since approving it needs a value typed in
  individually.
- **What a human does:** review the proposed name/kind/header at
  `/ui/requests` and, if it's right, click through to
  `/ui/pending/credential-fill` — a form that shows those three fields
  read-only (not editable, so a reviewer sees exactly what was proposed
  instead of silently retyping it) plus one password field. Submitting it
  calls `CredentialStore.create()` directly with the locked kind/header and
  the typed value, in the same request that marks the proposal approved.
  The value never exists in `pending.yaml`, at any point in the flow.
- **Deliberately not routed through `apply_pending`/`_APPLIERS`** — those
  assume a proposal's payload alone is enough to fully apply a change, with
  no way to collect additional input at approval time. Filling in the
  secret value *is* the approval here, so it gets its own route, the same
  way `admin.toolkit_propose` already stays off the generic path because
  Tier 1 has different rules than Tier 2.
- **Why the split, not one atomic `cred_set`-style call:** a name/kind/header
  an agent chooses on its own is metadata a human should consciously
  confirm before typing a secret against it — the wrong `kind` (e.g.
  `url_query` instead of `api_key_header`) changes whether the value ends
  up in a header or in a target service's own URL/access logs (FR-8.14).

## 0.17.0

**Overview drops its static reference cards; the Tools page gains a Cards/Matrix toggle.**

Call flow, Executors, and Tier 1 sat on Overview looking the same on every
visit, competing with the map and activity feed for attention -- the things
that actually change. Tier 1 already had a dedicated page
(`/ui/toolkits/reference`), so it was pure duplication there.

- **Call flow, Executors, and Tier 1 cards removed from Overview.** The
  8-layer pipeline diagram, the executor reachability panel (and its
  `/ui/probe-executors` endpoint), and the collapsed Tier 1 boundaries
  block are gone. `service.probe_executors()`/`executor_ready` are
  unaffected -- `/health/ready` and the Prometheus gauge still use them.
- **Tool matrix moves to `/ui/tools`.** Rather than delete it outright, the
  dense per-tool table is now a view on the Tools page: a Cards/Matrix
  toggle (`?view=cards|matrix`) switches between the existing per-toolkit
  cards and the table, the same pattern the access map already uses for
  its graph/table switch.

## 0.16.2

**The audit log now records which credential a call used, and masks
secret-shaped field names in every spelling.**

The credential store itself is unchanged -- it already encrypted at rest,
injected per kind, and never returned a value. What was missing sat on
either side of it: the log could not say *which* key a call had used, and
its field-name masking matched too narrowly to be relied on.

- **`"credentials"` in a call record is no longer always empty.**
  `audit.call()` has accepted a `credential_names` argument since the store
  landed, but `service.py` never passed one -- so the field every call
  record carried was `[]`, whatever the call actually did. It is now filled
  from the resolved toolkit, which means a destination's credential
  override is already applied and the audited name is the one the executor
  really resolves. Denials record it too: a rejected call against a service
  was previously invisible when answering "what touched this key?" after a
  leak. Names only, never values (FR-10.7).
- **Field-name masking matched exact names, and now matches normalized
  substrings.** `_NEVER_LOG` held `api_key` -- so a tool parameter named
  `apikey`, `x-api-key`, `access_token` or `client_secret` went to disk in
  cleartext. Keys are now lowercased with `-`, `_`, `.` and spaces stripped
  before being tested against the token set, which collapses every spelling
  onto one. The `Redactor` was never a backstop for this: it only knows
  values gatekeeper stores itself, not a foreign token an agent passed in
  as an argument. Deliberately generous, with one explicit exemption list
  for keys that *describe* a secret rather than carry one -- masking
  `credentials` or `credential_kind` would have deleted exactly the
  metadata the previous point adds.
- **Jellyseerr starter integration** (21 services now): port 5055,
  `X-Api-Key`, three read-only tools. Its monogram is deliberately not
  Jellystat's -- the two sit next to each other in the gallery, differ by
  three letters, and shared the same "Js" badge.
- **Docs.** A "Credentials: from zero to a working call" runbook in
  `docs/DEPLOYMENT.md` (master key, the Tier 1 `credential:` line, the
  console entry, enabling tools) -- the three-part setup was documented
  only in pieces, which is the usual reason a freshly deployed toolkit
  keeps answering 401. The README's Credentials section gains the
  kind-to-request table, `compose.yaml` documents
  `GATEKEEPER_CREDENTIAL_KEY`, and "What's not here (yet)" no longer
  claims the `ssh` executor is missing -- it shipped in 0.8.0.

## 0.16.1

**The access map's pan/zoom/click/drag now run on Cytoscape.js instead of ~700 lines of hand-rolled code.**

That hand-rolled pointer/touch state machine had already shipped one
silent bug (v0.13.2: `setPointerCapture` on every `pointerdown` broke
every click and zoom button) -- exactly the kind of code, multi-pointer,
device-dependent, unverifiable without a real browser, where the next one
hides. Rather than harden it further, pan/zoom/click/drag/touch now come
from Cytoscape's own well-exercised core.

- **One new dependency, vendored, not fetched.** `cytoscape.min.js`
  3.34.1 (MIT), pinned by version and SHA-256 in the new
  `_vendor_cytoscape.py`, served from this origin only under the same
  session gate and CSP `script-src` scoping as before (Overview and
  `/ui/access-map`, and only those two routes -- `test_vendor_cytoscape.py`
  re-hashes the bundle on every run, and a widened CSP scoping test
  confirms every other route stays exactly as script-free as it was).
  It is the one file in this project nobody has read line by line; the
  module docstring says so plainly and records what was checked instead
  (byte-identical across two independent CDNs at vendoring time).
- **Everything else about the map is unchanged.** The JSON contract
  (`_access_graph_data`), the lane-column layout, the executor/role
  clustering, the detail side panel, live search, and the light/dark
  palette all work exactly as before -- Cytoscape replaces only the
  rendering and interaction layer that kept breaking, fed the same data
  through a `preset` layout instead of hand-built SVG coordinates.
- **A real, independently-reproduced bug found and fixed during this
  migration**: Cytoscape colours nodes via a JS stylesheet, not CSS, so
  the map's per-identity "soft" tint (a colour at low alpha, e.g.
  `rgba(96,165,250,.16)`) needed its alpha pulled apart from its colour --
  gotten wrong on the first pass, it rendered as a solid, saturated fill
  instead of a tint. Fixed by parsing the alpha out of the existing
  `--cat-N-soft` custom properties at run time rather than hardcoding a
  number that could drift from the CSS.
- Cytoscape self-injects one `<style>` element on init
  (`.__________cytoscape_container { position: relative; }`); the CSP
  allows exactly that rule by SHA-256 hash, not `'unsafe-inline'`, and
  only on the two routes that load the library at all.

## 0.16.0

**Approve-all for the Requests page's Change tab.**

One click clears the entire pending Tier 2 queue — tool enables/updates,
deletes, grant sets, role sets. An "Approve all (N)" link appears above
the list when ≥2 proposals are pending and the session has write access.

- The confirm page lists every proposal with resolved detail (same
  `_pending_payload_summary` as the individual cards) and carries the
  ids as hidden fields. The POST applies *only those ids* — a proposal
  filed in the window between render and click stays pending.
- Each item is applied individually via `apply_pending` in oldest-first
  order (queue drains as it filled). A refusal (e.g. a stale proposal)
  does not stop the rest — the response names what was applied and what
  was refused.
- 6 new tests in `tests/test_ui_admin.py`.

---

## 0.15.2

**Stats page — aggregate call statistics in the console.**

A new "Stats" tab in the sidebar (`/ui/stats`) shows aggregate numbers
over the audit log: total calls, success rate, active identities and
toolkits, admin actions, latency (avg/p95 per toolkit), and error rate.
Three window selectors (24h / 7d / 30d) switch between hourly and
day-bucketed activity charts. Best-effort over the audit log tail.

- New aggregation helpers: `_bucket_calls_by_day`, `_admin_action_stats`,
  `_duration_stats`, `_outcome_totals`.
- Overview page shows two highlight tiles (calls + success rate, last 12h)
  and a "View full stats →" link.
- 17 new tests in `tests/test_ui_stats.py`.

---

## 0.15.1

**Fixed: approving one pending proposal no longer marks unrelated pending proposals "stale." Toolkit tab decluttered.**

- **Per-record staleness, not whole-file.** `PendingStore.approve` used to
  compare a proposal's `base_rev` against a hash of the *entire*
  `tools.yaml`/`identities.yaml` file. Since every write rewrites the whole
  document, approving one proposal (e.g. granting tools to one agent
  identity) changed that hash and falsely marked every *other* still-pending
  proposal against the same file "stale" -- even one targeting a completely
  different identity or tool. This is a normal pattern, not an edge case:
  Hermes batch-proposing several `grant_set`/`role_set`/`tool_update`/
  `tool_delete` calls in one session (e.g. onboarding a batch of identities)
  is exactly the trigger. `ConfigStore` gained `tool_revision(id)`/
  `identity_revision(id)`, a fingerprint of just the one record a proposal
  targets; `admin_service.py` now proposes and re-checks against that
  instead of the whole-file hash. The mutators' own whole-file `_check()`
  at the moment of writing is unchanged -- it's still the real atomic-write
  safety net for a genuine same-instant race.
  *Compatibility:* any proposal already queued from before this upgrade
  will show `stale` the first time it's approved (its stored fingerprint
  predates this change) -- just re-propose it; nothing is at risk.
- **The Toolkit tab of `/ui/requests` no longer repeats the live toolkit
  list.** That information already lives on the Tools page, grouped by
  toolkit. The tab now shows only proposals + archive, the same shape as
  the Change tab.

## 0.15.0

**Findings from a full security review: an unauthenticated DoS on the auth path, three HTTP-executor edge cases, reverse-proxy correctness, and tooling/supply-chain hygiene.**

- **`/mcp` no longer costs O(identity count) scrypt calls per request.**
  `IdentityStore.authenticate` ran scrypt against *every* identity's token
  hash on every call, deliberately without short-circuiting, to avoid
  revealing which one matched -- so a handful of concurrent requests with
  garbage bearer tokens could stall the whole event loop for seconds. Each
  identity now also carries a `token_lookup` (plain SHA-256 of its token --
  safe without a pepper, since a `generate_token()` output has 256 bits of
  entropy and brute-forcing it back is exactly as infeasible from a fast
  hash as a slow one): one O(1) dict lookup narrows a request to its
  candidate identity, then a single scrypt verification confirms it. An
  identities.yaml written before this field existed keeps working exactly
  as before, just without the speedup, until its token is next rotated.
- **Three HTTP-executor edge cases closed.** A resolved path containing
  `?`/`#` no longer escapes as an unaudited 500 (`httpx.InvalidURL` is now
  a `Denied`, routed through the same audit/outcome bookkeeping as every
  other rejection); a percent-encoded `%2e%2e%2f` traversal is rejected
  alongside a literal `..`; `allowed_path_prefixes` now matches at a
  segment boundary (`/api/v3/series` no longer also matches
  `/api/v3/seriesXYZ`), mirroring the `commonpath` fix `validate.py`
  already applies on the filesystem side.
- **A `{credential}` placeholder in a toolkit's `base_url` now requires a
  `url_path`-kind credential.** A toolkit misconfigured to reference a
  `bearer`/`api_key_header`/etc. credential there would have silently
  placed that value in the URL path -- landing in the target's own access
  logs, exactly what FR-8.14's header-first policy exists to prevent.
- **`--trusted-proxies` / `GATEKEEPER_TRUSTED_PROXIES`** configures
  uvicorn's own proxy-header handling for a reverse proxy in front of
  gatekeeper. Left unset (the previous, only behavior), a proxy in its own
  container is not `127.0.0.1` to gatekeeper, so `X-Forwarded-For` is
  silently ignored: the console's login throttle locks out every visitor
  at once instead of the one actually failing to sign in, the audit log
  records the proxy's address for every UI action instead of the real
  actor, and the session cookie's `Secure` flag never activates behind TLS
  termination. See docs/DEPLOYMENT.md's new "Behind a reverse proxy"
  section.
- **Credential rotation overlap windows no longer drift across a DST
  transition.** The expiry check compared local-time ISO strings
  lexicographically; both sides now use a fixed UTC offset, matching the
  idiom `catalog.py` already used elsewhere.
- **CI now runs `ruff` (blocking, scoped to `src/`), `mypy` (informational
  -- the first run surfaced ~30 pre-existing findings, mostly the MCP
  SDK's pydantic camelCase aliases, tracked as a follow-up rather than
  fixed blind), and `pip-audit` (blocking).** `constraints.txt` pins
  gatekeeper's direct runtime dependencies to the exact versions this
  release is tested against, in both CI and the Docker build, so two
  builds of the same commit resolve the same dependency tree.

## 0.14.0

**A new `admin.role_set` proposal, and Pending + Toolkits merged into one "Requests" menu with Change/Toolkit tabs, an archive, and pending-count badges.**

- **`admin.role_set`** lets an admin-role agent (Hermes) propose changing an
  identity's role, mirroring `admin.grant_set`'s shape exactly: always goes
  to the pending queue, `identities.yaml`'s revision is checked at approval
  (stale on a concurrent write, same as every other identity mutation).
  Promoting a passwordless identity straight to `viewer`/`admin` is refused
  at propose time -- `save_identity` would refuse it anyway (no password to
  sign in with), and this call has no password field of its own on purpose
  (a token must never double as a console password). A human sets the
  password directly in the identity editor first, then this proposal can
  go through.
- **`/ui/pending` and `/ui/toolkits` are now one page, `/ui/requests`**, with
  a Change tab (tool/grant/role proposals) and a Toolkit tab (Tier 1
  proposals) sharing the same layout: a compact, expandable row per
  proposal instead of an always-open card, so scanning the queue no longer
  means scrolling past every payload detail.
- **Resolved proposals no longer sit in the live list forever.** Approved,
  rejected, and stale items (deployed/rejected for toolkits) move into a
  collapsed "Archive" section per tab, reachable but out of the way.
- **A `stale` proposal now explains itself in place** -- "the configuration
  this referred to changed after it was proposed, ask Hermes to re-propose
  from the current state" -- instead of only ever surfacing as a raw
  exception to whoever clicked Approve.
- **Pending-count badges**: the tab switcher shows each tab's own pending
  count, and the sidebar's "Requests" nav entry shows the combined total,
  so it's visible without opening the page at all.

## 0.13.2

**Fix: clicking a map node, or the +/-/Fit buttons, did nothing. Protected resources removed from the map.**

- **Root cause of the dead clicks**: `wireZoomPan` called
  `root.setPointerCapture()` on every `pointerdown`, including ones that
  landed on a node or a control button. Capturing the pointer retargets
  the browser's subsequent `click` synthesis to the capturing element
  (`root`) instead of whatever was actually under the cursor, so no
  listener on a node or button ever saw the click. Fixed by dropping
  pointer capture entirely -- drag/pinch now track via `window`-level
  `pointermove`/`pointerup` while a gesture is active instead, which gets
  the same panning behavior without hijacking click delivery. A
  `pointerdown` that starts on the `.map-controls` bar no longer begins a
  pan gesture at all, so a button's own click is never at risk from it.
- **Protected resources dropped from the map.** They added nothing an
  identity can reach or a call can hit -- the Overview page's own
  "Protected resources" stat and each toolkit's card already cover them.
  `_access_graph_data` no longer emits `kind: "protected"` nodes or
  `meta.protected_count`; the map's third column is destinations only when
  present, two columns otherwise (labels simplified from "TOOLKITS AND
  BLOCKED"/"DESTINATIONS AND BLOCKED" to just "TOOLKITS"/"DESTINATIONS").

## 0.13.1

**Access map: a toolkit's connection target, and per-tool scopes on the identity panel.**

Two things the map's detail panel never showed, on any version: where a
toolkit actually connects to, and which scope a specific granted tool
needs (as opposed to the identity's scopes as a flat, undifferentiated
list).

- **Toolkit nodes now carry a `target`** (`docker_host`/`base_url`/`ws_url`
  — whichever the toolkit sets), reusing the same `_target()` helper
  already computing this for multi-destination nodes. The detail panel's
  existing generic `Target` row picks it up automatically — no JS change
  needed for this half.
- **An identity's granted-tool pills now show that tool's own
  `required_scopes` inline** (`tool.id · scope:pattern`), not just the
  identity's scopes as a separate list. Toolkit/destination nodes' tool
  pills are unaffected -- scopes only apply to what an identity actually
  holds.

## 0.13.0

**Hermes can now propose a brand-new Tier 1 toolkit through `/admin/mcp`; a human's one click validates, writes `toolkits.yaml`, and reloads it live — no redeploy, no restart.**

Hermes kept hitting the Tier 1 wall correctly (`Unknown toolkit` on `zfs`/
`file`) and had been drafting hand-checked toolkit YAML for a human to
paste into `toolkits.yaml` and redeploy manually. That copy-paste is now a
review-and-click, without weakening the guarantee that makes the admin
token not equivalent to root (REQUIREMENTS.md §6): Tier 1 still never
changes without a human decision.

- **`admin.toolkit_list` / `admin.toolkit_propose`** — two new `admin.*`
  actions. `toolkit_list` reads the live Tier 1 configuration (read-only);
  `toolkit_propose` drafts a brand-new toolkit, but — unlike every other
  action on this surface — has no low-risk variant at all: it always lands
  in a proposal queue, never applies, not even for a toolkit that looks
  entirely read-only.
- **A categorically separate review surface.** Proposals live in their own
  `toolkit_proposals.yaml`/`ToolkitProposalStore`
  (`src/gatekeeper/toolkit_proposals.py`), never `pending.yaml` — a toolkit
  changes what is *possible at all* (Tier 1), not just who can do what
  (Tier 2), so it is deliberately unreachable through the same approval
  path as an ordinary tool/grant change. Reviewed at the new `/ui/toolkits`
  page, with a visibly heavier confirmation than `/ui/pending`'s.
  `toolkit_deploy`/`toolkit_reject` are not part of the `admin.*` tool list
  and have no code path from `/admin/mcp` — the same structural
  self-approval prevention `pending.py` already established, extended here.
- **No restart.** "Approve & Deploy" merges the proposed toolkit into the
  live `toolkits.yaml` content, validates the result with the exact
  `load_tier1()` startup uses (rejecting a name collision or any Tier-1
  violation before touching anything real), atomically writes the file,
  then calls `Service.reload_config` in-process — the same function the
  existing SIGHUP handler already used, now with real test coverage for
  both its success and failure paths (previously untested).

## 0.12.0

**The interactive access map is now the default; the old fixed-size SVG map is gone. Real pan/zoom.**

`0.10.0` shipped a JS-driven access map, but only as a side door
(`/ui/access-map`) — the dashboard still showed the original static SVG by
default, and even the interactive version had no real zoom: its `viewBox`
was sized to exactly fit its own content, so nothing was actually
scale-adjustable.

- **Overview embeds the live map directly** — no more click-through. The
  dashboard's "Access map" card now mounts the same JS renderer as the
  dedicated page; `/ui/access-map` remains as a larger, separate view (more
  room to zoom) linked from the card.
- **`_access_graph`/`_svg_node` deleted.** The server no longer renders the
  map as SVG at all — only JSON (`_access_graph_data`, unchanged) for the
  client to draw. With scripts disabled, a plain notice ("Enable
  JavaScript to view the access map") replaces the old `<noscript>` SVG
  fallback.
- **Real pan/zoom**, entirely hand-written vanilla JS, no library: node/edge
  layout now renders into a `<g class="g-content">` inside a
  transform-driven `<g class="g-viewport">`, decoupled from a fixed-height
  `.map-root` container. Mouse wheel zooms to the cursor, drag pans,
  two-finger touch pinch-zooms, and `+`/`−`/Fit buttons give explicit
  control — all via the SVG's own `getScreenCTM()`, not naive pixel deltas,
  so the math stays correct regardless of how CSS scales the rendered
  `<svg>`. A `userAdjusted` flag means the user's own pan/zoom survives
  re-renders triggered by live search or cluster expand/collapse instead of
  snapping back to fit-to-content every time.
- **CSP stays narrowly scoped** — the `script-src`/`connect-src 'self'`
  exception now applies to both routes that render the map (Overview and
  `/ui/access-map`), and to no others; a widened
  `test_access_map_scopes_script_src_to_itself` asserts this explicitly.

## 0.11.0

**TrueNAS starter integration gains dataset and snapshot tools: list datasets, list snapshots, delete a snapshot.**

Researched against TrueNAS's real JSON-RPC API (api.truenas.com), not
guessed:

- `truenas.list_datasets` — `pool.dataset.query`, no arguments.
- `truenas.list_snapshots` — `zfs.snapshot.query`, no arguments.
- `truenas.delete_snapshot` — `zfs.snapshot.delete`, one positional `id`
  argument (`dataset@name`) validated by pattern; category
  `write_external` since destroying a snapshot is irreversible for the
  data it captured. `required_scopes: ["dataset:{id}"]`, same
  per-dataset scoping convention as the existing `truenas.create_dataset`
  reference example.

`zfs.snapshot.create` is deliberately **not** included: its real signature
takes one nested object argument (`{dataset, name, recursive}`), and this
project's `params_template` mechanism (`validate.py`'s `build_rpc_call`)
only substitutes flat string values into a positional list — it cannot
build a nested object today. Documented as a known gap in
`docs/ROADMAP.md` rather than worked around with an inaccurate call
shape. Dataset/pool creation and deletion remain out of the starter set
too, on purpose — much larger blast radius than a snapshot.

The `truenas` toolkit's `allowed_rpc_methods` whitelist (both the starter
default in `integrations.py` and the fuller worked example in
`config/examples/toolkits.yaml`) is extended to include
`zfs.snapshot.query` and `zfs.snapshot.delete`.

## 0.10.0

**Interactive access map, replacing the fixed server-drawn graph on the overview page. New `/ui/access-map`.**

The overview page's access map (identity → toolkit → destination) was already
computed live from `identities.yaml`/`toolkits.yaml`/the catalog/the audit
log, but rendered as one hand-laid-out SVG whose canvas grew linearly with
node count -- unreadable well before real-world scale, no icons or service
logos, and no way to click through to detail.

- **New `/ui/access-map` page** with a client-side renderer
  (`access-map.js`, vendored, no dependencies, no build step) fetching JSON
  from a new `/ui/access-map/data` endpoint. The overview page's original
  map is unchanged for now -- it gained a link to the new page rather than
  being replaced, so the page every session hits by default carries zero
  risk from this change.
- **Scales past a fixed canvas.** Toolkits group by executor and identities
  by role once past a threshold (8 / 20), collapsing into cluster nodes
  clicked open one lane at a time instead of rendering hundreds of nodes at
  once. Past 80 combined nodes the page defaults to a dense identity ×
  toolkit table (`?view=table`) instead of the graph.
- **Click a node for detail** -- a slide-in panel with call stats
  (ok/denied/failed), granted tools, executor/role, and destinations,
  without leaving the page. Search narrows and dims live as you type,
  no page reload.
- **The one narrowly-scoped exception to the console's script-free CSP.**
  Every other route keeps exactly the `default-src 'none'`, no-`script-src`
  policy as before (asserted by a new test,
  `test_access_map_scopes_script_src_to_itself`); `/ui/access-map` alone
  gets a nonce-scoped `script-src` (plus the `connect-src 'self'` its own
  same-origin `fetch()` needs), generated fresh per response and never
  widened to `'self'` or `'unsafe-inline'`. With scripts disabled, the page
  falls back to the original server-rendered SVG via `<noscript>`.
- The JS never uses `innerHTML` on server-derived data -- every label, tool
  ID, and identity name is set through `textContent`/`createElement`, so
  nothing rendered client-side can execute even if it originated from an
  agent's unvalidated audit-log data.

---

## 0.9.1

**Docs page — full project documentation in the console.**

A new "Docs" tab in the sidebar renders the complete README,
REQUIREMENTS.md, AGENTS.md, and RELEASE.md directly in the UI —
no JavaScript, no external dependency, CSP-safe.

- A minimal Markdown-to-HTML converter (`_md_to_html`) handles
  headings, paragraphs, lists, fenced code blocks, tables,
  blockquotes, inline code, bold/italic, links, and horizontal rules.
  All input is HTML-escaped first; only safe constructs produce
  live HTML — no raw passthrough.
- The doc files are bundled into the Docker image at build time
  (`COPY ... /opt/gatekeeper-docs/`) so the page works without
  runtime file access or network.
- Four tabs switch between documents via `?doc=<slug>`.
- Styled with `.prose` CSS — readable typography, scrollable code
  blocks, responsive tables, consistent with the design system.

## 0.9.0

**Self-service tool catalog management on a new, isolated `/admin/mcp` endpoint (REQUIREMENTS.md FR-2.8-3.7). Tool definitions are now versioned and append-only; deletion is a soft delete.**

- **New `/admin/mcp` endpoint** -- a second `mcp.server.lowlevel.Server`
  instance with a hand-written, fixed `admin.*` tool list
  (`admin_server.py`), sharing no catalog/tool registry with `/mcp`
  (`admin_service.py`). `AuthMiddleware` role-gates each mount:
  `admin`-role tokens are rejected on `/mcp`, every other role is rejected
  on `/admin/mcp`. `server.py`'s `build_app` composes both
  `streamable_http_app()` results (each with its own
  `StreamableHTTPSessionManager`) into one Starlette app with a combined
  lifespan -- Starlette does not propagate the ASGI `lifespan` scope into a
  mounted sub-app on its own, so both session managers are started
  explicitly.
- **Low-risk admin actions apply immediately; the rest goes to a pending
  queue.** Read-only queries, creating a tool (always created disabled),
  disabling a tool, and enabling/updating a `read`-category tool auto-apply.
  Enabling/updating a `write`/`write_external` tool, deleting a tool, and
  setting an identity's tool grants (`admin.grant_set`) are written to a
  new `pending.yaml` (`pending.py`) instead, reviewed at the new `/ui/pending`
  console page. Approving re-checks the proposal's captured revision against
  the live one and marks it `stale` -- never silently re-based -- if the
  config moved since it was proposed.
- **Self-approval is structurally impossible.** `approve`/`reject` are not
  part of `AdminService`'s dispatch table and have no MCP tool entry --
  there is no code path from `/admin/mcp` that reaches a decision on a
  pending item; only `/ui/pending` (human session, CSRF) can.
- **Tool definitions are now append-only and versioned** (FR-3.3): each
  `tools.yaml` entry can carry a nested `versions:` list with a
  `current_version` pointer; `tool_update` (via `/ui` or `admin.tool_update`)
  appends a version and never overwrites one. Today's flat entries still
  load unchanged, as an implicit version 1 -- no migration step.
  `tool_delete` is now a soft delete (`deleted: true`, full history kept)
  instead of removing the entry.
- **New `gatekeeper serve --pending`** CLI flag / `pending.yaml` state file,
  constructed alongside `tools.yaml`/`identities.yaml` whenever `--ui` runs
  with a writable Tier 2.

## 0.8.0

**Renamed "presets" to "integrations". New `ssh` executor. 7 new integrations: pfSense, Jellystat, Netdata, SABnzbd, Paperless-ngx, Docker, and Linux-over-SSH.**

- **"Presets" is now "Integrations" everywhere** -- `presets.py` ->
  `integrations.py`, `Preset`/`PRESETS` -> `Integration`/`INTEGRATIONS`,
  `/ui/tools/presets` -> `/ui/tools/integrations`, `gatekeeper preset
  list/show` -> `gatekeeper integration list/show`. No config format
  change -- `toolkits.yaml`/`tools.yaml` are untouched, only the admin
  route and CLI subcommand names moved.
- **New `ssh` executor** (`execute_ssh.py`) -- reuses the `docker`/`local`
  binary+argv tool shape exactly (REQUIREMENTS.md §17); the only
  difference is the transport, an SSH exec channel to a remote host
  instead of a local subprocess. Host-key verification is mandatory, not
  optional: a new `ssh_known_hosts` Tier 1 field pins the exact key
  (`ssh-keyscan` output), same posture as the DNS-rebinding check on the
  `http` executor. SSH's exec channel is unavoidably shell-interpreted on
  the server side, unlike every other executor here -- mitigated with
  `shlex.quote` on every argv element before it's joined into the command
  string, on top of (not instead of) each parameter's own regex allowlist.
  New credential kind `ssh_private_key`.
- **New `url_query` credential kind** -- FR-8.14's other documented
  exception to "a credential is always a header" (alongside Telegram's
  `url_path`), for a service with no header-auth option at all. Injected
  as a query parameter by `execute_http.py` directly, never through a
  tool's own `query_template`.
- **7 new integrations**, researched against each service's real API:
  - **pfSense** -- the community "pfSense REST API" package (pfrest.org),
    `X-API-Key` header, `/api/v2`.
  - **Jellystat** -- `x-api-token` header (confirmed from its own auth
    middleware source, not just docs).
  - **Netdata** -- unauthenticated by default; `bearer` only if you've
    turned on `bearer_protection`.
  - **SABnzbd** -- `url_query` (`?apikey=`), its classic API's only auth
    option.
  - **Paperless-ngx** -- `Authorization: Token <token>` (stored as the
    credential value verbatim, via the existing `api_key_header` kind).
  - **Docker** -- the `docker` executor's own toolkit shape (not `http`),
    mirroring `config/examples/toolkits.yaml`'s `docker` entry.
  - **Linux** -- the new `ssh` executor, three fixed read-only
    diagnostics (uptime, memory, disk) on one remote host -- deliberately
    not a general "Linux CLI" tool, which has no boundary to validate
    against.
  - Logos sourced the same way as before (homarr-labs/dashboard-icons,
    Apache-2.0); Jellystat's only available mark there turned out to be a
    raster PNG wrapped in an `<image>` tag and was rejected by the same
    rule that excludes external images, falling back to a monogram like
    Tdarr's.

## 0.7.0

**Real service logos on the preset gallery, instead of plain letter monograms.**

- **12 of the 13 presets now show their actual service mark** (Sonarr,
  Radarr, Jellyfin, Bazarr, Prowlarr, Home Assistant, n8n, Uptime Kuma,
  Immich, Telegram, Google, TrueNAS), sourced from
  [homarr-labs/dashboard-icons](https://github.com/homarr-labs/dashboard-icons)
  (Apache License 2.0, attributed in `presets.py`). Tdarr has no usable SVG
  available there and keeps its colored-circle-with-initials fallback.
- **Two rendering bugs found and fixed while adding these:**
  - Several logos initially rendered as solid black circles. Their source
    SVGs set color via `style="fill:#hex"` or a `<style>` block with CSS
    classes -- both are governed by the console's CSP
    (`style-src 'nonce-...'`), which the browser silently drops when
    nothing carries that nonce, leaving the shape with no fill at all.
    Every fetched logo is now stripped of `style=`/`<style>`/`class=` and
    rewritten with plain presentation attributes (`fill="#hex"`) before it
    ever reaches `presets.py` -- the same fix `_preset_logo()`'s own sizing
    already had to learn once before (see 0.4.0's CSS-only-modal work).
  - The logo badges briefly rendered oversized (filling most of the card)
    because their container was sized via an inline
    `style="width:28px;height:28px"` attribute -- also CSP-blocked. Sizing
    is now two named classes, `.preset-logo`/`.preset-logo-lg`.
- Added `test_logo_has_no_csp_blocked_styling` and
  `test_no_duplicate_svg_ids_or_gradient_targets_across_all_presets` to
  `test_presets.py` so both classes of bug fail a test run instead of only
  showing up as a black circle in a screenshot.

## 0.6.0

**New: a `docker`/`http`/`truenas` toolkit can now reach several named
destinations instead of exactly one host.**

Until now every toolkit was bound to a single target -- one Docker socket,
one `base_url`, one `ws_url` -- reaching a second host meant hand-duplicating
an entire toolkit definition (binaries, denied args, path roots, limits) just
to change *where* it connects. Destinations close that gap:

- **`destinations:` in `toolkits.yaml`** (Tier 1, FR-8.3g) -- a named target
  (`docker_host`/`docker_tls`, `base_url`, or `ws_url`) plus an optional
  credential override. Every other boundary stays on the toolkit, identical
  across all its destinations (FR-4.9: those answer "what," not "where").
- **Tools expand at catalog-load time** into one independently-grantable ID
  per destination -- `docker.compose_up` becomes `docker.compose_up@nas1`
  and `docker.compose_up@nas2` -- with no change to the grant model
  (FR-8.3h). The agent can never choose a destination: it's fixed in the
  tool ID itself, the same principle as `http`'s "scheme and host live
  exclusively in the toolkit" (FR-8.3i extends FR-8.7). A toolkit with no
  `destinations` behaves exactly as before this existed (FR-8.3j).
- **TLS-secured remote Docker hosts** -- a new `docker_tls` credential kind
  (a JSON `{cert, key, ca}` bundle) is materialized to a private, 0700 temp
  directory on first use and re-materialized on rotation; the previous
  directory is now actually removed from disk, not just forgotten.
- **Admin console**: destination pills on tool cards (grouped per
  destination within a toolkit), a destination column in the tool matrix,
  and a real third tier in the access map -- identity → toolkit →
  destination, with structural edges for what a toolkit *can* reach and
  grant edges for what an identity actually holds.
- 29 new tests (`tests/test_destinations.py`) covering Tier 1 validation,
  catalog expansion, grant isolation between destinations, the docker TLS
  credential path, per-destination health probing, and the admin-UI write
  path (edit/enable/disable/delete correctly target the one YAML definition
  behind every destination-qualified tool).

## 0.5.0

**Fix: the console showed a stale version after a release. New: a release-notes popup on the version badge.**

- **Version drift, fixed at the root.** `__init__.py` used to carry a
  second, hand-maintained `__version__ = "..."` string alongside
  `pyproject.toml`'s -- and after shipping 0.4.0, it wasn't bumped, so the
  console kept showing `v0.3.12`. `__init__.py` now derives `__version__`
  instead of hardcoding it: it reads `pyproject.toml` directly when one is
  reachable (dev checkouts, editable installs -- always current, no
  reinstall needed), falling back to the installed package's own metadata
  otherwise (the container image, rebuilt fresh every release). There is no
  second copy left anywhere to forget. `tests/test_version.py` asserts
  `gatekeeper.__version__` matches `pyproject.toml` on every run.
- **Release-notes popup.** The version badge (sidebar and login page) is now
  a link that opens a popup with the full `RELEASE.md` history -- newest
  first, headings, bold, and inline code rendered, everything else escaped.
  Pure CSS (`:target`), no JavaScript, consistent with the rest of the
  console. `RELEASE.md` ships inside the container image
  (`/usr/share/gatekeeper/RELEASE.md`, overridable via
  `GATEKEEPER_RELEASE_NOTES`) so this works in production, not only from a
  source checkout.

## 0.4.0

**New: `http` and `truenas` executors, a credential store, and starter presets for
13 common services.**

Until now gatekeeper could only run allowlisted local binaries or docker
commands -- there was no way to reach an HTTP API or TrueNAS at all, so
Sonarr, Radarr, Jellyfin, Bazarr, Tdarr, Prowlarr, Home Assistant, n8n,
Uptime Kuma, Immich, Telegram, Google APIs, and TrueNAS were simply
impossible to add as tools. This closes that gap end to end:

- **`http` executor** (`execute_http.py`) -- SSRF-safe: the resolved IP is
  checked against the toolkit's `allowed_cidrs` immediately before
  connecting, not just the hostname once, closing the DNS-rebinding gap.
  Redirects are reported, never followed. Credentials are injected as
  headers by the executor itself, never through a tool's own query/body
  template. Responses are capped in size and field count and marked as
  external, untrusted data for the agent.
- **`truenas` executor** (`execute_truenas.py`) -- JSON-RPC 2.0 over
  WebSocket, since TrueNAS's REST v2.0 is deprecated. The whitelist acts
  on RPC method names instead of paths: a method not listed structurally
  does not exist, there is no separate "permission" to deny it.
- **Credential store** (`credentials.py`) -- named, encrypted-at-rest
  secrets a toolkit references by name. Write-only: create, rotate,
  delete -- no operation, for no role, ever returns a value back out.
  Master key comes from `GATEKEEPER_CREDENTIAL_KEY`
  (`gatekeeper credential-key` generates one) or
  `GATEKEEPER_CREDENTIAL_KEY_FILE`, kept outside the encrypted dataset.
  New `/ui/credentials` admin pages.
- **Presets** (`presets.py`) -- a toolkit YAML block plus 2-3 starter
  tools and an inline-SVG logo for each of the 13 services above. New
  `/ui/tools/presets` gallery: pick a preset's starter tool and land on
  the *existing* tool editor pre-filled, instead of a blank textarea --
  the save still goes through the exact same Tier 1 validation as
  hand-written YAML, presets never bypass it. Toolkit creation stays a
  manual, deploy-time edit (unchanged, by design): `/ui/toolkits/reference`
  and `gatekeeper preset list`/`show` print the copy-pasteable YAML.
- Google/Telegram are covered only for their static-credential surface
  (Telegram bot API, Google APIs that accept a plain API key) -- no
  OAuth2 authorization-code flow is implemented.
- 293 tests added/updated, including a negative corpus for SSRF,
  DNS-rebinding, path-traversal, and disallowed-RPC-method attempts
  against the new executors.

## 0.3.12

**Access map: per-identity colors. Sidebar: dropped the read/write badge.**

- **Removed the "read & write" / "read-only" sidebar badge.** The same
  information (role, hence write capability) was already shown in the
  sidebar footer next to the signed-in identity's name -- the top badge
  was redundant, and it was also the thing that kept overflowing under
  the new tighter sidebar column. `.brand` is back to a single row now
  that there's no badge fighting it for space.
- **Access map: one color per identity.** Every granted edge used to be
  the same green regardless of which identity it belonged to, so a
  busier graph gave no way to trace "which lines are dev's" without
  hovering each one. Each identity that holds at least one grant now
  gets its own color (blue, violet, pink, indigo, fuchsia, sky --
  chosen to sit clearly apart from the accent/ok/deny/warn hues, cycling
  if there are more identities than colors), applied to both its node
  and every edge leaving it. An identity with no tool rights stays
  neutral -- there is nothing to color. The filter/dim interaction and
  hover states were extended to match so highlighting a match still
  works the same way against the new colors. All new color pairs
  checked against WCAG AA against the card surface in both themes
  (4.6-8.5:1, comfortable margin throughout).

## 0.3.11

**Fix: Account page (and both 403 pages) wrongly highlighted "Overview" in the sidebar nav.**

`_NAV`'s Overview entry uses `""` as its path (it maps to `/ui/`). Pages
with no nav entry of their own -- Account, and the CSRF-refused /
not-permitted 403 pages -- also passed `active=""` as a "nothing
selected" default, so `path == active` matched Overview by accident.
Pre-existing, not introduced by the 0.3.9/0.3.10 redesign, but far more
visible under the new bracket-and-solid-fill active state than the old
soft highlight. All three call sites now pass `active="none"`, a value
no real nav path can equal.

## 0.3.10

**Layout/alignment fixes + access map redesign + toolkit icons.**

Follow-up review of the 0.3.9 redesign caught real layout bugs that a
downscaled screenshot had hidden -- found this time with DOM-level box
measurements (`getBoundingClientRect`, `getBBox`) instead of eyeballing
images, since the Browser pane wasn't reliably rendering screenshots
mid-session.

- **Sidebar "read & write" badge fixed** -- squeezed onto one flex row
  with the logo and version, it had nowhere to shrink and wrapped its
  text across four lines instead of staying on one. Brand is now two
  rows (name+version, then the badge) so nothing has to shrink.
- **Stat grid touched the card below it** -- 0px gap, confirmed by
  measurement, not just impression. `.grid` and `.split` (bare grid
  containers, unlike `.card`) had no margin-bottom of their own.
- **Mobile sidebar padding didn't match the topbar/content column** --
  11.2px vs. 16px, so the bezel's left edge sat ~5px out of line with
  the page title beneath it. Aligned to the same 1rem.
- **Call-flow pipeline captions overflowed their boxes** -- the longest
  ("JSON-RPC 2.0, tools/list, tools/call") ran 14px past the left edge
  and 11px past the right of its 130px-wide node. A font-size override
  specific to that diagram was larger than everywhere else; brought back
  in line so every caption fits, longest included.
- **Long tool IDs overflowed their Tools-page cards** -- an identifier
  like `docker.compose_restart` is one unbroken run of characters (dots,
  not spaces), so with no break opportunity it ran past the card edge
  instead of wrapping. Added `overflow-wrap: anywhere`.
- **Access map redesigned: direct edges, no hub.** Every call already
  goes through gatekeeper by definition -- the hub node in the middle
  repeated that fact without adding one, and cost every edge an extra
  hop to trace. Identities now connect straight to the toolkits they
  hold at least one tool in; blocked resources sit isolated with no
  inbound edge, since nothing reaches them from any identity and an edge
  would have had to invent a source.
- **Toolkit/executor icons added** -- a shell glyph for `local`, a
  container glyph for `docker`, plus `git-branch` and `cloud` mapped for
  future toolkit types, all deliberately generic pictograms rather than
  reproductions of any vendor's trademarked logo. Also fixes a real
  pre-existing bug found along the way: the Tools page's per-toolkit
  header called `_icon("package", 14)`, but `"package"` was never
  defined in `_ICONS` -- every toolkit section had been rendering with a
  blank icon.

## 0.3.9

**Console visual redesign -- "checkpoint console."**

A full CSS-only reskin of the operations console, replacing the generic
SaaS-dashboard look with something that reads as a security checkpoint
instead. No HTML-generation logic changed, so it applies uniformly to
every page (Overview, Tools, Identities, Audit, editors, login) at once
and carries no risk to routing, forms, CSRF, or escaping.

- **Cyan/teal accent** (`#0e7490` / `#2dd4bf` in dark) replacing the
  generic blue, driven entirely by the `--accent` token.
- **Always-dark sidebar bezel**, independent of the light/dark theme --
  a fixed console panel regardless of which theme the content column is
  in. The active nav item gets a `›` bracket instead of a filled pill.
- **Sharper corners** -- a `--radius`/`--radius-sm` scale (6px/4px)
  replacing the previous 11px/8px/7px, everywhere except pills, which
  stay fully rounded.
- **Card headers** dropped their filled background bar for a plain
  bottom rule -- an instrument-panel label, not a button.
- **Stat tiles** got outlined (not filled) chips and monospace numerals.
- **Section headers** are monospace with a `//` prefix, terminal-comment
  style.
- **Subtle dot-grid background texture**, pure CSS `radial-gradient`,
  no image request.
- Every new color pair was checked against WCAG AA (4.5:1); all pass,
  most with wide margins (5.4-16.5:1). The one flagged during design --
  white text on the light-mode accent button -- was deliberately
  verified rather than assumed, since the *previous* dark-mode accent
  had failed exactly this kind of check before (RELEASE.md 0.3.7).
- Fixed a latent bug found while touching this file: every inline
  `style="..."` attribute (old and new) was silently non-functional --
  the CSP is `style-src 'nonce-...'` with no `unsafe-inline`, which does
  not cover inline style attributes at all. All 9 instances converted to
  named classes.

## 0.3.8

**Overview page: dashboard review fixes.**

- **Access map naming collision fixed** — the hub node (this running
  service) and a protected resource can both be literally named
  "gatekeeper" (typically the service's own container, guarded against
  the docker toolkit). The two boxes used to carry the exact same bold
  label in the same diagram; the protected one now reads "own container"
  and its tooltip spells out the distinction.
- **Dashboard stat tooltips** — "Protected resources" and "Tools
  disabled" (renamed from "Tools blocked") sit side by side with the
  same red styling but measure different things: whole toolkits blocked
  for everyone vs. individual tool definitions rejected by a Tier 1
  rule. Both now carry a `title` explaining which is which.
- **Tool matrix caption** — identities with a viewer/admin role and no
  per-tool grants are omitted from the grant columns (their access comes
  from the role, not a grant per tool); the table now says so instead of
  silently showing fewer columns than the identity count implies.
- **Activity feed collapses repeats** — consecutive identical events
  (e.g. three "Sign-in failed" rows in a row) now collapse into one row
  with a "×N" suffix, freeing the feed's limited slots for events that
  actually differ.
- **Executors card is actionable** — "not probed yet" used to be a dead
  end pointing at a raw API path; there is now a "Check now" button that
  probes `/health/ready` and reloads the card in place.
- **Read & write badge more prominent** — filled with the accent color
  instead of a muted outline, since whether the console can currently
  mutate config is one of the more consequential facts on the page.

---

## 0.3.7

**Console UI review fixes + access map filter.**

- **Entity escaping bug fixed** — the Tier 1 ceiling text in the tool
  editor was built with the literal string `&le;`, then passed through
  the same escaping helper as every other value, which printed the
  entity name (`&le;`) instead of `≤` on the page.
- **Layout overflow fixed** — a long path root, scope pattern, or other
  unbounded value in a `.row` card could widen the whole page past the
  viewport, dragging the sidebar and topbar sideways with it. Also fixed
  a 17px mobile overflow caused by the sidebar grid track not shrinking
  below its content width.
- **Audit table header actually sticks** — `position: sticky` had no
  effect because the scroll container's height was unbounded; the table
  wrapper is now height-bounded so the header stays visible while
  scrolling a long audit log.
- **Dark-mode button contrast fixed** — white text on the dark-mode
  accent color measured 2.5:1 on Save/Sign in/New tool/New identity.
  Ink now switches per theme via a `--on-solid` token (7.5–8:1 in both
  themes).
- **Access map tooltips list actual tool IDs** — hovering an identity or
  toolkit node used to show only a tool *count*; it now lists the tool
  IDs themselves (capped at 8, with a "+N more" tail).
- **Access map filter** — a GET-based search field above the map
  (`?q=`, same pattern as the audit page's own filters, no script
  required) dims every identity/toolkit/protected-resource node that
  doesn't match, keeping the map's shape legible instead of removing
  the context around a single hit.
- **Call flow diagram collapsed by default** — it's static documentation
  that looks the same on every visit; it's now a native `<details>`
  disclosure instead of always occupying the top of the page.
- **"Calls, last 12 h" no longer mislabels the feed below it** — that
  card also shows sign-ins and admin changes, not just calls. Split into
  two headed sections: "Calls, last 12 h" (the chart) and "Recent
  events" (the feed).

---

## 0.3.6

**Tools page redesigned — card grid grouped by toolkit.**

- Replaced the flat 7-column table with a responsive card grid.
  Tools are grouped by toolkit prefix (`diag`, `docker`, etc.),
  each group showing a summary header with read/write/disabled counts.
- Each tool is a compact card: tool ID, title, category/idempotent
  pills, binary, and granted-to identities at a glance. Params, scopes,
  and limits are in a collapsible `<details>` (no JS — CSP-safe).
- Disabled tools are dimmed. Cards highlight on hover.
- Grid is responsive: `repeat(auto-fill, minmax(280px, 1fr))` —
  adapts from 1 column on mobile to 3-4 on desktop.

---

## 0.3.5

**UI polish.**

- **Zoom fixed** — removed `position: sticky; height: 100vh` from the
  sidebar. Browser zoom now applies uniformly to the whole page instead
  of only the sidebar.
- **Activity card relabeled** — header now says "Activity" (not "Calls,
  last 12 h"), and the empty-state message reads "No tool calls in the
  last 12 hours" — clarifying that the chart tracks tool calls
  specifically, while the feed below shows all audit events (logins,
  startup, admin changes).
- **Feed spacing** — increased row padding from .55rem to .7rem for
  better readability.
- **Tool matrix** — zebra striping, one cell per identity column, ✓/—
  indicators (from v0.3.4, verified live).

---

## 0.3.4

**Fully English + UI fixes.**

- **All German removed** — every docstring, comment, UI string, test,
  release note, requirement doc, Dockerfile, compose file, and config
  example is now English. 27 files changed.
- **Tool matrix rebuilt** — one cell per identity column (was all stuffed
  in a single `<td>`), aligned with headers. Zebra striping for
  readability. `✓` / `—` instead of raw text pills. Column widths
  optimized: tool name gets space, status/category/idempotent are
  narrow, identity columns are centered.
- **Zoom fixed** — viewport meta now explicitly allows user scaling.
  Previously the sticky sidebar captured zoom independently from the
  main content.

---

## 0.3.3

**Five UI issues fixed.**

- **Executors moved to the left column** — previously in the right sidebar
  below the activity feed, where it was cut off when space was tight. Now
  under the access map, visible without scrolling.
- **Blocked edges staggered** — all red dashed edges started from the same
  point on the hub's right side. Now the start points are distributed
  vertically along the hub edge, which preserves clarity with multiple
  protected resources.
- **Call flow pipeline enlarged** — nodes 120×52 → 130×58, subtitle
  9.5px → 10px. Container scrolls horizontally on narrow viewports. Each
  node now has a `<title>` tooltip with name + description.
- **Activity chart empty state** — instead of an empty grid, the chart now
  shows "No calls in the last 12 hours" when there are no `call`-type
  audit records.
- **Call flow CSS** — `.flow-scroll` class with `overflow-x: auto` and
  explicit font sizes for title (12.5px) and subtitle (10px).

---

## 0.3.2

**Version visible.** The sidebar and login page now show the running
version (`v0.3.2` etc.) next to the gatekeeper shield. Subtle muted grey
so it does not distract from the content.

---

## 0.3.1

**Access map with audit data.** The access map on the overview page now
shows call counts per identity and per toolkit. Each node has a tooltip
(SVG `<title>`, native browser support, no JavaScript) with the
breakdown of ok / denied / failed. High-traffic edges are drawn thicker
("hot"); they highlight on hover. The nodes themselves react with CSS
transitions on hover: border, fill, and text color change. The legend has
a third entry for "high traffic." Requires the audit log; without it the
map renders as before, only with tooltips.

---

## 0.3.1

Neu: [AGENTS.md](AGENTS.md) — was jemand wissen muss, der diesen Code ändert.

Enthält die Zusicherungen, die nicht brechen dürfen, die Konventionen, die
Release-Regel, die Architektur und eine Liste der Fallen, die dieses Projekt
bereits gekostet hat — damit künftige Arbeiten sie nicht erneut zahlen.

Außerdem: Passwort-Rotation für die Oberfläche über `/ui/account` (neben der
bisherigen Token-Rotation in der Identitätsverwaltung).

---

## 0.3.0

**The console has its own login.** `/ui` now asks for identity and
password; the API token stays where it belongs — `/mcp`. Previously both
were the same secret: anyone wanting to open the UI typed the token into
a form, carrying it through clipboard, password manager, and history.
Separate credentials mean: a lost console password cannot invoke tools, a
lost token cannot open the UI, and each can be changed independently
(FR-11.5).

**After upgrade, nothing to do.** If `identities.yaml` has no passwords
yet, the first start with `--ui` generates one for each console account
and writes it to the log once — just as the first start does with the
token. If the file is not writable, the server does not start and tells
you the way: `gatekeeper password --identity <id>`.

### Added

- **`password_hash` per identity**, scrypt like the token, optional and
  only for `viewer` and `admin`. An agent does not get one — it never logs
  in anywhere, and a password on a role without login is rejected.
- **`IdentityStore.authenticate_console(id, password)`**. For each
  failure, scrypt is computed once even for unknown identities: otherwise
  response time would be a directory of all console accounts.
- **`/ui/account`** — self-service for your own password, with the old
  password required. Also for `viewer`, who otherwise cannot write: an
  account whose password only someone else can change will never be
  changed.
- **Password field in the identity editor.** Required when creating
  console roles, leave empty when editing = unchanged.
- **`gatekeeper password --identity <id>`** sets a password directly in
  `identities.yaml` — the way back when nobody can get in.
- **`gatekeeper init`** outputs console password and API token separately,
  both exactly once (FR-2.6).

### Changed

- **The login form no longer accepts a token.** Anyone who tries gets the
  same message as any other failed attempt; the hint below the form says
  so upfront.
- **Lockout protection counts accounts, not roles.** An `admin` without a
  password cannot log in and no longer holds the door open. The check only
  runs if there was previously a login-capable admin — a setup from an
  older version does not block itself.
- **A password change terminates other sessions** of the identity; the
  triggering one stays. If an admin sets someone else's password, that
  person's session is gone — usually exactly the reason for the change.
- **`--ui` starts only with a login-capable identity.** Previously the
  role alone was sufficient.
- **The identities page shows console access** per identity: `console
  access`, `no console password`, or `api only`.

---

## 0.2.6

**Scope wildcard boundary enforced by test.** The `-` in `stack:dev-*` is
literal, not a naive prefix — `devtools` or `dev_x` must not pass for a
`dev-*` identity. Two new tests enforce this so that a future switch to
prefix comparison does not silently open the boundary.

### Added

- **`test_scope_wildcard_requires_dash_boundary`**: checks `covers_scope`
  directly against `dev-argus` (allowed) and `devtools`/`dev_x`/`dev`
  (rejected).
- **`test_scope_mismatch_rejects_sibling_prefix`**: the negative case in
  the real call path — `mediatools` is rejected with `SCOPE_MISMATCH` for
  a `media-*` identity.

---

## 0.2.5

**Two new diagrams on the overview page.** The call flow pipeline shows
the 8 layers every request passes through; the tool matrix lists every
tool with status, category, idempotency, and the identities permitted to
call it.

### Added

- **Call flow pipeline** (`_call_flow_pipeline`): horizontal SVG with the
  8 layers MCP → Auth → Authorize → Registry → Validate → argv-build →
  Executor → Audit. Each layer with name and short description.
- **Tool matrix** (`_tool_matrix`): each tool as a table row with a status
  pill (enabled/disabled), category (read/write/write_external),
  idempotency (yes/no), and a column per identity showing who may call the
  tool.

---

## 0.2.4

**SIGHUP reloads the configuration.** `kill -HUP <pid>` or
`docker kill -s HUP gatekeeper` reloads all three files (`toolkits.yaml`,
`tools.yaml`, `identities.yaml`) atomically — no restart, no connection
drop.

### Added

- **`Service.reload_config()`** loads Tier 1, catalog, and identities in
  one pass. If a file fails, the previous state remains untouched.
- **SIGHUP handler** in `cmd_serve`. On success it logs the new count of
  toolkits/tools/identities; on failure the reason.

### Changed

- **Rate limiter** is rebuilt on reload so changed limits take effect
  immediately and old windows are not carried over.

---

## 0.2.3

A non-writable audit directory previously crashed the start with a raw
`OSError`. Now it gets the same treatment as the config directory: cause,
current user, and the command that fixes it.

Starting without an audit log is still not allowed. A service that
mediates host operations but cannot record them is worse than none — the
calls happen, but nobody knows which ones afterwards.

Mainly affects installations whose `audit.dir` points to a separate
volume: Docker creates it as root, and the unprivileged user cannot enter
it.

---

## 0.2.2

Fixes the first start from 0.2.0/0.2.1 silently doing nothing when the
mounted directory did not belong to the container — and the server then
reporting `toolkits.yaml not found` even though the directory existed.

The cause was a pre-check with `os.access`: if the write permission was
missing, the first start exited without saying anything. The loader's
message then named the wrong cause. Now it writes and evaluates the
error:

```
Cannot create the configuration in /etc/gatekeeper: [Errno 13] Permission denied
This process runs as 568:568. Docker creates a missing bind-mount source as
root, which that user cannot write to.
On the host, give the directory to the container user, then start again:
  chown -R 568:568 <the directory mounted at /etc/gatekeeper>
```

**Who this affects:** Docker creates a missing bind-mount source as
`root`. If `./gatekeeper/config` does not exist on the host, it is owned
by root afterwards, and the unprivileged user in the container cannot
enter it. A container without `CAP_CHOWN` cannot fix this itself — the
message names the one command that does.

`latest` now follows the latest build without exception, not just the
latest release. Since every change is a release per the rule above, both
almost always coincide; the difference only affected pushes without a
version bump, which now also move `latest`.

The image smoke test deliberately accesses `latest` instead of relying on
the order of generated tags.

For production the recommendation is unchanged: pin a fixed version or
digest. `latest` is for trying out, not for running.

---

## 0.2.0

Fixes a bug that sent every fresh install from 0.1.0 into a restart loop,
and makes the first start self-sufficient.

### Fixed

**The `compose.yaml` from 0.1.0 was broken.** It bind-mounted
`toolkits.yaml` as a single file to keep Tier 1 read-only. Docker creates
a **directory** in that case when the source file does not exist on the
host — which is always the case on a fresh install. The container then
restarted endlessly with `IsADirectoryError`, and a folder named
`toolkits.yaml` was left on the host.

Anyone who rolled out 0.1.0 cleans it up once:

```bash
rm -rf <config>/toolkits.yaml
```

Now a single **directory** mount suffices, which does not have this
problem. Tier 1 remains protected, but by code rather than by the mount:
nobody writes `toolkits.yaml`, and a test enforces this.

**Configuration errors name the cause, not the symptom.** A directory in
place of a file now explains that Docker created it and why. The check
happens before opening, not via the exception — Linux reports
`IsADirectoryError`, Windows `PermissionError`.

### New

- **The first start creates the configuration itself.** Mount an empty,
  writable directory and start; `init` by hand is no longer needed. The
  admin token appears once in the container log — rotate it after the
  first login in `/ui`.

  Writing only happens if **none** of the three files exist. A slipped
  mount would otherwise look like a fresh install, and a new
  configuration on top would hide the error.
  `GATEKEEPER_NO_BOOTSTRAP=1` disables this.

- **`GATEKEEPER_STATE_DIR`** separates Tier 1 and Tier 2 into separate
  directories. This allows the config mount to be `:ro` while the UI
  still writes — both are directory mounts, the trap above does not
  apply.

### Changed

`docker.compose_ps` in the example catalog returns JSON instead of a text
table. An agent that counts columns would misread the first long
container name. `--format json` is fixed in the template; a parameter
value cannot override it.

### Other

Releases are now driven by the version in `pyproject.toml`, not by a
hand-set tag. Every change on `main` gets a version and notes — see [The
rule](#the-rule-every-change-is-a-release) above.

### Test bench

127 tests on Linux.

---

## 0.1.0

First release. Implements stages 1 and 3 from
[REQUIREMENTS.md](REQUIREMENTS.md) §14.

### What it does

Controlled MCP server for host operations. Agents do not get a shell,
but a fixed set of validated actions — each with its own token, own
permissions, and full audit.

- **MCP over Streamable HTTP** at `/mcp`, bearer token per identity.
  `tools/list` is filtered per identity; ungranted tools do not exist for
  the agent.
- **Executors `local` and `docker`.** What is reachable with them is
  decided exclusively by the `toolkits.yaml` file.
- **Audit log** as JSON Lines with rotation. The true denial reason is
  there even when the agent only got a non-descriptive response.
- **Operations and admin console** at `/ui`, disabled by default. Access
  map, Tier 1 boundaries, catalog, identity profiles, audit log with
  filters — and for admins, write access to Tier 2.
- **Health probes** (`/health/live`, `/health/ready`,
  `/health/startup`) and Prometheus metrics at `/metrics`.

### Empty after installation

`gatekeeper init` creates an **empty** Tier 1 (`toolkits: {}`), an empty
catalog, and exactly one admin. Immediately afterwards, gatekeeper can do
nothing — not a single command.

This is intentional. A tool that mediates root-equivalent access to a
host should not bring capabilities nobody decided on: a pre-populated
catalog would have no author in the audit log. Which binaries an agent
should be able to reach is known only by someone who knows the system.

Ready-made templates to look at — a Docker toolkit and ten compose and
diagnostic tools — are in [config/examples/](config/examples/). Adopting
them means: read, adapt, deploy.

### What it guarantees

- **No shell interpreter.** Execution exclusively via argv list. A
  parameter expands structurally to exactly one argument — a value cannot
  produce a second one, regardless of its content. Injection is not
  escaped away but structurally impossible.
- **Two tiers.** Binary allowlist, denied arguments, path roots,
  protected resources, and ceilings live in `toolkits.yaml` and are
  immutable at runtime. The catalog moves within these boundaries, never
  beyond them — not even through the UI.
- **Rights on tool IDs, not on toolkits.** A newly created tool is not
  granted to anyone automatically.
- **Denials reveal nothing.** Missing permission and unknown tool produce
  the same response for the agent.
- **Protected resources.** What is in `protected_resources` is not
  reachable by any tool — otherwise an agent could shut down the channel
  it speaks through. The names are deployment-specific; gatekeeper does
  not guess them.
- **Timeout ≠ failure.** If a non-idempotent tool hits its timeout, the
  server reports "outcome unknown" instead of "failed." Reporting a
  timeout as failure provokes exactly the retry that creates a duplicate
  on an already-completed write.

### Roles

| Role | MCP | Console read | Tier 2 write |
|---|:--:|:--:|:--:|
| `agent` | ✓ | — | — |
| `viewer` | — | ✓ | — |
| `admin` | — | ✓ | ✓ |

### Known limitations

- **The Docker socket is root-equivalent on the host.** Deliberately
  accepted: gatekeeper is precisely the whitelist that constrains this
  access. But it means: a bug in gatekeeper is a root bug. Hence the
  negative test corpus and `read_only`, `cap_drop: ALL`,
  `no-new-privileges` in `compose.yaml`.
- **Container logs regularly contain environment variables.** An agent
  with `docker.compose_logs` on a stack potentially sees its secrets.
  Masking only works when gatekeeper knows the values itself — i.e., with
  the credential store in 0.2.
- **The UI speaks HTTP.** Without TLS, the session cookie runs without the
  `Secure` flag. Behind an HTTPS proxy, gatekeeper sets it automatically.
  The port does not belong on the open network.
- **Tier 1 is only changed by redeploy.** A toolkit grants access to real
  binaries; that remains a deploy-time decision (FR-4.11). The UI creates
  tools, but never a toolkit.
- **Not yet included:** ZFS and TrueNAS API (need the `truenas` executor),
  service APIs like Sonarr/Radarr/Jellyfin (need `http` and the credential
  store), `write_external`.

### Test bench

121 tests on Linux, 49 of them in the negative corpus (NFR-8):
metacharacters, control characters, argv expansion, path traversal,
symlink escape, sibling directory with same prefix, Tier 1 violations,
overridden derived parameters, protected resources, opacity of denials.
Plus 25 tests for UI write access.

Verified against a real Docker daemon, not just unit tests: stacks
started, queried, and stopped while protection mechanisms were triggered
individually.
### 0.45.1 addendum (CI fix)

- test(mailbox): assert the V2 headers (X-webhook-timestamp + X-webhook-signature-v2) and timestamp-bound signature instead of the removed X-Gatekeeper-Signature header; fixes CI #146 test-suite failure.
