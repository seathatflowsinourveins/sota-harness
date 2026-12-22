---
status: accepted
date: 2026-12-21
layer: L5
---

# ADR-0005: Protocols, MCP, and Loopback API-Key Gateways

## Context and Problem Statement

Mixing consumer OAuth credentials onto shared proxy gateways violates fail-closed account boundaries, and several legacy LLM proxies carry severe CVEs, archival status, or maintenance risk.

## Considered Options

- **Official MCP SDKs + loopback `agentgateway/agentgateway` (`Apache-2.0`) for API-key-only Lane-2 routing** — Chosen for protocol standardization and clean OAuth separation.
- **Legacy/compromised LLM proxies (`litellm`, archived `tensorzero`, stale `Portkey-AI/gateway`)** — Rejected on security, supply-chain, or maintenance grounds.
- **Consumer-OAuth proxying (`CLIProxyAPI`)** — Rejected because consumer OAuth stays strictly inside first-party native CLIs.

## Decision Outcome

- Standardize tool transport on official **Model Context Protocol** SDKs (`modelcontextprotocol/python-sdk` `mcp>=2.3.0`, `modelcontextprotocol/typescript-sdk` v2).
- Wire project-scoped local MCP strictly via `.mcp.json` over `stdio` for `codebase-memory-mcp` and `xerj` (`--no-autostart --disable-feedback`, `XERJ_URL=http://127.0.0.1:9210`), bounded at `<= 3` eager servers with zero broker/CDP endpoints.
- Keep Lane-1 consumer OAuth strictly inside first-party native CLIs (`0%` OAuth on shared gateways).
- Route Lane-2 banked API keys strictly over loopback `127.0.0.1:20128` via **`agentgateway/agentgateway`** `v1.8.1` (`Apache-2.0`), pinned by release SHA-256 digests in `UPSTREAM_MANIFEST.toml` `[layers.L5]`:
  - `darwin-arm64`: `90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945`
  - `linux-amd64`: `69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191`
  Explicit `config.enableIpv6: false`, `config.adminAddr: "off"`, `config.statsAddr: "127.0.0.1:15020"`, `config.readinessAddr: "127.0.0.1:15021"`, and `gateways.banked-api-loopback.bindAddress: "127.0.0.1"` eliminate all upstream wildcard listener defaults (`0.0.0.0` / `::`).
  Because `agentgateway -f <file>` mutates `<file>` in place on startup to insert an auto-generated `config.session.key`, always launch it from a runtime copy outside git.
- Ship two configs: `configs/gateway/agentgateway.yaml` is the key-free base (health check and local embeddings), and `configs/gateway/agentgateway.banked.yaml` adds the banked-key routing. The banked file routes exactly the six Frontier Triad chat models as `<provider>/<model>`, with no wildcards, and answers `404` to any other name. Provider keys come only from `$OPENAI_API_KEY`, `$ANTHROPIC_API_KEY`, and `$GEMINI_API_KEY`.
  - **Client authentication:** `llm.policies.apiKey` runs in `strict` mode. Every LLM request must send `Authorization: Bearer <key>` matching `$OMNIROUTE_MASTER_API_KEY`, or it gets `401`. The gateway does not start when that variable is unset, and a `require` rule refuses every caller when it is blank. `/healthz` and the `/v1/embeddings` route to local Ollama need no key and never use a provider key. The embeddings route in both files removes `authorization`, `x-api-key`, and `x-goog-api-key`, so a key sent anyway in one of these three headers doesn't reach Ollama. A key anywhere else in the request does.
  - **No second key in a request:** The gateway takes only the bearer key off a request to a model and passes the caller's other headers on to the provider. A client key that an SDK also sends in `x-api-key` or `x-goog-api-key` would reach OpenAI or Gemini that way. A `require` rule therefore refuses every request that has `x-api-key`, `x-goog-api-key`, `api-key`, or `proxy-authorization`, whatever the value, even an empty one, with `403`. The reason isn't in the reply, so check the client's settings for a second key when a valid bearer key gets `403`.
  - **What still travels on:** `1.8.1` passes `cookie`, every other header, such as `x-authorization`, and the request body on to the provider. It passes the query of the URL on to OpenAI and to Ollama, and logs it for every route. None of these is accepted as a login. Send the client key only as the bearer key, never in a URL.
  - **Path allowlist:** `llm.policies.authorization` allows only `POST` to `/v1/chat/completions`, `/v1/messages`, and `/v1/responses`, and `GET /v1/models`; other LLM requests get `403`. Without it, `v1.8.1` forwards unrecognized paths, such as file or batch endpoints, with the provider key.
  - **Rate limits:** `llm.policies.localRateLimit` is built into `agentgateway` and has two rules. The client key's `metadata` names its client `banked-master`, and both rules count per client: `60` requests per 60 seconds, and `200000` tokens per hour for each model. Login and the rules above come first, so a request refused with `401` or `403` doesn't count. A listing of `/v1/models` and a wrong model name do count as requests. A request refused with a token-limit `429` still counts as a request, because the request rule runs before the token rule and is not refunded. Over a limit the caller gets `429` with `x-ratelimit-limit`, `x-ratelimit-remaining`, `x-ratelimit-reset`, and `retry-after`, and the provider isn't called. `/healthz` and `/v1/embeddings` have no limit.
  - **What the token limit can't do:** It slows down a job that runs away. It is not a spending cap.
    - **Counted after the reply:** The gateway subtracts the input and output tokens that the provider reports. The request that crosses the limit finishes, and so does every request already running: five parallel requests of 150000 tokens each all got `200`.
    - **Excess is forgotten:** A bucket stops at zero, so tokens used beyond the limit don't reduce the next hour.
    - **Not counted:** A reply without usage numbers, and a request that the client drops before the reply.
    - **Per model:** Each of the six models has its own bucket, so one client gets up to six times `200000` tokens per hour.
    - **Not persistent:** The buckets are in the gateway's memory, at most 65536 per rule (`MAX_BUCKETS`). Every restart fills them again, also the automatic one after a crash.
    - **Headers:** On an allowed reply the `x-ratelimit-*` headers show the request limit, even when fewer tokens are left. Only the `429` of the token limit shows the token count.
  - **Admin port off:** The admin port of `1.8.1` has no login. It shows the headers of passing requests, with client and provider keys in clear text, and its API can rewrite a writable config file. Both files therefore set `adminAddr: "off"`, and only the data, stats, and readiness ports listen. The admin UI isn't available. The environment variable `ADMIN_ADDR` would turn the port on again, so the unit keeps it away from the gateway.
  - **Read-only runtime copy:** Start it from a copy outside git made with `install -m 400`. The gateway reloads the file when it changes and writes `config.session.key` into a writable one, so a writable copy doesn't stay the reviewed file.
  - **Limit:** This does not stop a process running as the same user, which can change the copy's permissions or read the client key. The gateway checks only a request's top-level model, not models used by a provider's server-side tools.
  - **Least privilege:** `just eval-banked` starts `fnox` with `env -i` and only the variables it lists. `fnox --no-defaults` then adds only `OMNIROUTE_MASTER_API_KEY` and starts `promptfoo` directly, with no shell or `env` after it. The key is therefore never a process argument, an inherited `SHELLOPTS=xtrace` can't print it, and no provider key or proxy setting gets through. `promptfoo` gets the name of the key's variable from its config. `DOTENV_PATH=/dev/null` keeps `promptfoo` from loading provider keys from a local `.env` (tested with promptfoo `0.128.0`). What ADR-0008 says about `fnox.toml` files and mise shims applies here too.
  - **Verified binary:** `just gateway-validate` compares the installed binary with the digest above for its platform before running it, then validates temporary copies of both files with placeholder keys. `agentgateway` is installed per machine outside `mise.toml`/`mise.lock` and is not executed in `ci.yml`.
  - **SSH tunnel template:** `configs/gateway/local.sota.banked-gateway-tunnel.plist.template` passes `-F none` (skipping user and system SSH configs so no inherited `LocalForward` can leak), `IdentitiesOnly=yes`, `StrictHostKeyChecking=yes`, `GatewayPorts=no`, `ExitOnForwardFailure=yes`, explicit placeholders (`REPLACE_WITH_PORT`, `REPLACE_WITH_IDENTITY_FILE`, `REPLACE_WITH_KNOWN_HOSTS`, `REPLACE_WITH_USER@REPLACE_WITH_HOST`), and forwards **only** `127.0.0.1:20128:127.0.0.1:20128`. Don't forward the stats and readiness ports, and don't turn the admin port on to forward it (and ensure nothing already binds local `:20128`).
  - **Legacy env var name (post-freeze rename):** `OMNIROUTE_MASTER_API_KEY` is retained temporarily for backward compatibility with the live `fnox` `banked_api` profile and `just eval-banked`. Rename to a gateway-neutral secret key in a coordinated post-freeze PR once `noesis#622` lifts and `noesis` exits `omniroute`.
- Run the banked gateway on the Linux host as the systemd user unit `configs/systemd/sota-agentgateway.service`:
  - **Staged copies:** Each start copies the binary (`0500`) and `configs/gateway/agentgateway.banked.yaml` from the checkout (`0400`) to `%t/sota-agentgateway/`, a `0700` directory. `just gateway-validate-runtime` compares the staged config with that same checkout file, not with a commit, so uncommitted edits in the checkout pass `cmp`. `ExecStopPost` deletes both copies.
  - **Checked before start:** `just gateway-validate-runtime` refuses links, other modes, a config that differs from the checkout file, and a binary whose digest is not the one above. Only then does it run the staged binary with `--validate-only`, using `env -i` and placeholder keys. It returns the binary's exit code, so a failure stops that start attempt. systemd retries every 5 seconds until the cause is fixed or the unit is stopped.
  - **Pinned tools:** The unit calls `just`, `yq`, and `fnox` by their full `mise` install paths, not through shims. Contract tests and CI compare those versions with `UPSTREAM_MANIFEST.toml` `[layers.L0]`.
  - **Environment:** `/usr/bin/env -i` starts `just` with only `PATH` and `HOME`, so an inherited `JUST_DRY_RUN` or other `JUST_*` variable cannot skip the checks. It starts `fnox` with only `PATH`, `HOME`, `NO_PROXY`, and `no_proxy`, because `fnox exec` passes the variables it inherits to the gateway. This keeps consumer OAuth tokens such as `CLAUDE_CODE_OAUTH_TOKEN`, proxy settings, and `ADMIN_ADDR` away from `agentgateway`. `UnsetEnvironment=` also drops `JUST_DRY_RUN`, proxy settings, `ADMIN_ADDR`, `STATS_ADDR`, and `READINESS_ADDR`.
  - **Keys:** `fnox --no-defaults --profile banked_api exec --only OMNIROUTE_MASTER_API_KEY,OPENAI_API_KEY,ANTHROPIC_API_KEY,GEMINI_API_KEY` resolves only those four keys. The unit file holds none.
- **Rejected:** `litellm` (supply-chain/OSV risk), archived `tensorzero`, stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.

## Consequences

- `ast-grep` rejects wildcard `0.0.0.0` literals across three YAML scalar kinds (`plain_scalar`, `double_quote_scalar`, `single_quote_scalar`; configured scan excludes `.github/**` and `rules/**`), OPA (`policy/sota_harness.rego`) enforces loopback-only hosts (`127.0.0.1` or `::1`), and both files in `configs/gateway/` explicitly bind IPv4 `127.0.0.1` with `enableIpv6: false`. Contract tests and CI compare both files with their full expected structure, so a literal key, a wildcard model, a weaker client-auth, header, or path rule, a changed rate limit, an extra listener, or a committed `config.session` fails. A number that isn't a plain base-10 integer, such as `60.0`, `2.00000e+5`, or `200_000`, fails too: the contract tests check this with `_GatewaySafeLoader` and `_exact_type_equal`, and CI checks the raw scalars with `yq -N`.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) | MIT | `2.3.0` | Released 2026-10-02. `mcp` is locked in `uv.lock`. |
| [modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk) | MIT, moving to Apache-2.0 | — | Transition described in its `LICENSE` file. No package in this repository uses it yet. |
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1) | Apache-2.0 | `1.8.1` | Released 2026-12-01. Both digests above match the GitHub release assets. The banked file was run on the Mac on 2026-12-22 with placeholder keys and a local dummy upstream: `401` without the client key, `200` for all six models with it, `404` for other names, `403` for other paths. The file with the header rule and the admin port off was run on Linux on 2026-12-22 with other local ports, placeholder keys, and a made-up local provider, over HTTP/1.1 and HTTP/2: `200` for all three providers with the bearer key alone, `403` without a call to the provider as soon as one of the four refused headers was there. |
| [agentgateway API key authentication](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authentication/apikey-authn/) | Vendor docs | — | Documents `llm.policies.apiKey` and its modes. Only `strict` requires a key; the default, `optional`, lets requests without one through. |
| [BerriAI/litellm](https://github.com/BerriAI/litellm) | MIT outside `litellm/enterprise/`, per its `LICENSE` file | — | Rejected. PyPI releases 1.82.7, 1.82.8 and 1.107.0 carried malicious code ([MAL-2026-2144](https://osv.dev/vulnerability/MAL-2026-2144)). Critical proxy takeover published 2026-12-18 ([GHSA-pr9m-xfj5-j534](https://github.com/BerriAI/litellm/security/advisories/GHSA-pr9m-xfj5-j534)). |
| [tensorzero/tensorzero](https://github.com/tensorzero/tensorzero) | Apache-2.0 | — | Rejected. The repository is archived. |
| [Portkey-AI/gateway](https://github.com/Portkey-AI/gateway) | MIT | — | Rejected as stale. Latest release 2026-01-12. |
| [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) | MIT | — | Rejected on policy: it proxies consumer OAuth. Not a license finding. |

Falsification table for the limit on the client key:

| Option | License | Decision | Evidence |
| :--- | :--- | :--- | :--- |
| `localRateLimit` in `agentgateway` `1.8.1` ([source](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/localratelimit.rs), [example](https://github.com/agentgateway/agentgateway/blob/v1.8.1/examples/llm-keyed-rate-limit/config.yaml)) | Apache-2.0 | Chosen | Needs no script, database, or new program. The pinned binary was run on the Mac on 2026-12-22 with a read-only copy of the banked file, other local ports, placeholder keys, and a made-up local provider. It showed `401`, `403`, `60x 200` + `1x 429`, exempt `/healthz` and `/v1/embeddings`, restart refill, five parallel 150000-token `200` replies, token `429` with separate per-model buckets (and request-bucket decrement on token `429`), and allowed-reply header precedence. |
| `apiKey.keys[].budgets` in `agentgateway` `1.8.1` ([source](https://github.com/agentgateway/agentgateway/blob/v1.8.1/crates/agentgateway/src/http/budget/mod.rs)) | Apache-2.0 | Not enabled yet | Can block a key, and the count survives a restart. It needs `config.database`, a SQLite file or a PostgreSQL server that the gateway writes to. That file would have to be created and looked after outside the runtime folder, which the unit empties at each stop. It also counts only after the reply, and only usage that the provider reports. |
| [PR #24](https://github.com/seathatflowsinourveins/sota-harness/pull/24): `budgets` with our own check before each start | `sqlite3` is public domain (SPDX [`blessing`](https://spdx.org/licenses/blessing.html)), not OSI-approved | Rejected | Closed unmerged on 2026-12-22 after its second review. Its `gateway-budgets` recipe was 73 lines of custom Bash and required the `sqlite3` program. The checklist in `REVIEW.md` forbids custom wrappers and new non-OSI dependencies. |
