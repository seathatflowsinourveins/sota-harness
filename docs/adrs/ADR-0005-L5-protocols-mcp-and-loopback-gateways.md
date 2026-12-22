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
- Wire project-scoped local MCP strictly via `.mcp.json` over `stdio` for `codebase-memory-mcp` and `xerj` (`--no-autostart --disable-feedback`, `XERJ_URL=http://127.0.0.1:9200`), bounded at `<= 3` eager servers with zero broker/CDP endpoints.
- Keep Lane-1 consumer OAuth strictly inside first-party native CLIs (`0%` OAuth on shared gateways).
- Route Lane-2 banked API keys strictly over loopback `127.0.0.1:20128` via **`agentgateway/agentgateway`** `v1.8.1` (`Apache-2.0`), pinned by release SHA-256 digests in `UPSTREAM_MANIFEST.toml` `[layers.L5]`:
  - `darwin-arm64`: `90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945`
  - `linux-amd64`: `69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191`
  Explicit `config.enableIpv6: false`, `config.adminAddr: "127.0.0.1:15010"`, `config.statsAddr: "127.0.0.1:15020"`, `config.readinessAddr: "127.0.0.1:15021"`, and `gateways.banked-api-loopback.bindAddress: "127.0.0.1"` eliminate all upstream wildcard listener defaults (`0.0.0.0` / `::`). The admin port is `15010` instead of the upstream default `15000` to avoid a conflict with `mlflow` on the WSL host (reported by the owner, not checked from the Mac).
  Because `agentgateway -f <file>` mutates `<file>` in place on startup to insert an auto-generated `config.session.key`, always launch it from a runtime copy outside git.
- Ship two configs: `configs/gateway/agentgateway.yaml` is the key-free base (health check and local embeddings), and `configs/gateway/agentgateway.banked.yaml` adds the banked-key routing. The banked file routes exactly the six Frontier Triad chat models as `<provider>/<model>`, with no wildcards, and answers `404` to any other name. Provider keys come only from `$OPENAI_API_KEY`, `$ANTHROPIC_API_KEY`, and `$GEMINI_API_KEY`.
  - **Client authentication:** `llm.policies.apiKey` runs in `strict` mode. There is one client key per provider: `$GATEWAY_OPENAI_API_KEY`, `$GATEWAY_ANTHROPIC_API_KEY`, and `$GATEWAY_GEMINI_API_KEY`. Every LLM request must send one of them as `Authorization: Bearer <key>`, or it gets `401`. Each key reaches only its own provider's models in this file (`allowedModels`); any other model gets `403 model_not_allowed`. The gateway does not start when one of these variables is unset, and a `require` rule refuses every caller with a blank key. `/healthz` and the `/v1/embeddings` route to local Ollama need no key and never use a provider key.
  - **Hard stop:** Each client key has one budget of `200000` `Tokens` per `24h` with `onBudgetExceeded: Block`. The window starts at midnight UTC. A host may not raise an amount without an issued budget. `just gateway-validate` and `just gateway-validate-runtime` refuse a config in which a client key has no name, no `allowedModels` of exactly one provider, or no single `Tokens` budget per `24h` that blocks.
    - **What it does:** It limits what a key can start. The request that crosses the limit still finishes. After that, every request with that key gets `429 budget_exceeded`, including `GET /v1/models`, until the window ends. The other keys keep working.
    - **What it can't do in `1.8.1`:** Nothing is reserved in advance, so parallel requests that start before the limit is reached all finish. A request counts only if the provider reports its usage. A request that the client leaves before the usage arrives isn't counted, streamed or not, although the provider may finish and bill it. Refusing streams would not change that, and no setting does. A caller that leaves its requests on purpose therefore gets around the budget, so give a client key only to trusted jobs. Charges that aren't tokens, such as fees for a provider's server-side tools, aren't counted either.
    - **Background responses:** OpenAI accepts a Responses request with `background: true` without reporting usage, so no budget would count it. A `require` rule refuses every request in which `background` is anything but absent, `null`, or `false`.
    - **Where the count lives:** `config.database` points to `budgets.db` in `$STATE_DIRECTORY`. The gateway writes the count every five seconds and when it stops normally, so a killed gateway can lose about five seconds of usage. A write that fails while it runs is only logged, and a restart before the next successful write loses that usage. A new client key value, budget name, window, or unit starts a new count. `logging.database.enabled: false` keeps requests out of that file.
  - **Leaving a provider out:** A host declares both the client key and the provider key of that provider as `{ default = "" }` in its `fnox` profile. `fnox` then asks no secret provider for them, the config stays unchanged, and every call to that provider's models gets `401` or `403` at the gateway. Both must be empty: with only the provider key empty, requests still go out, but without a key. A key that isn't declared at all stops the start, so a lost key is noticed.
  - **Path allowlist:** `llm.policies.authorization` allows only `POST` to `/v1/chat/completions`, `/v1/messages`, and `/v1/responses`, and `GET /v1/models`; other LLM requests get `403`. Without it, `v1.8.1` forwards unrecognized paths, such as file or batch endpoints, with the provider key.
  - **Read-only runtime copy:** Start it from a copy outside git made with `install -m 400`. The admin port has no login, and its API can rewrite a writable config file, which the gateway then reloads. In a test on 2026-12-22 this turned `strict` off within seconds; a read-only copy blocked it.
  - **Limit:** This does not stop a process running as the same user, which can change the copy's permissions or read the client key. The gateway checks only a request's top-level model, not models used by a provider's server-side tools.
  - **Least privilege:** `just eval-banked <provider>/<model>` resolves only the client key of the named provider and passes on no provider key. `DOTENV_PATH=/dev/null` keeps promptfoo from loading them back from a local `.env` (tested with promptfoo `0.128.0`).
  - **Verified binary:** `just gateway-validate` compares the installed binary with the digest above for its platform before running it, then validates temporary copies of both files with placeholder keys. `agentgateway` is installed per machine outside `mise.toml`/`mise.lock` and is not executed in `ci.yml`.
  - **SSH tunnel template:** `configs/gateway/local.sota.banked-gateway-tunnel.plist.template` passes `-F none` (skipping user and system SSH configs so no inherited `LocalForward` can leak), `IdentitiesOnly=yes`, `StrictHostKeyChecking=yes`, `GatewayPorts=no`, `ExitOnForwardFailure=yes`, explicit placeholders (`REPLACE_WITH_PORT`, `REPLACE_WITH_IDENTITY_FILE`, `REPLACE_WITH_KNOWN_HOSTS`, `REPLACE_WITH_USER@REPLACE_WITH_HOST`), and forwards **only** `127.0.0.1:20128:127.0.0.1:20128`. Do **not** forward `adminAddr` `127.0.0.1:15010` persistently because the admin API has no login (and ensure nothing already binds local `:20128`).
  - **Retired client key:** The gateway and the evals no longer read `OMNIROUTE_MASTER_API_KEY`, which had no limit. Remove it from a `fnox` profile only after `noesis#622` lifts and `noesis` exits `omniroute`, because `noesis` may still read it.
- Run the banked gateway on the Linux host as the systemd user unit `configs/systemd/sota-agentgateway.service`. Do not enable or start the unit on a host before each client key used there has an issued budget:
  - **Count file:** `StateDirectory=` keeps `budgets.db` in `%S/sota-agentgateway/`, a `0700` directory that survives a stop and a reboot. `agentgateway` `1.8.1` recreates a missing file without a message and counts from zero, and no setting prevents that, so `AssertPathExists=` makes systemd refuse the start instead. A file that is read-only or not a database, or a directory that is missing or read-only, stops the gateway itself with exit code 1. Once per host, after the budget is issued, create the empty file. If the file is ever lost, find out why first, because creating it again resets every count:

    ```bash
    state="${XDG_STATE_HOME:-$HOME/.local/state}/sota-agentgateway"
    install -d -m 0700 "$state"
    test -e "$state/budgets.db" || install -m 0600 /dev/null "$state/budgets.db"
    ```

  - **Staged copies:** Each start copies the binary (`0500`) and the banked config (`0400`) to `%t/sota-agentgateway/`, a `0700` directory. `ExecStopPost` deletes both.
  - **Checked before start:** `just gateway-validate-runtime` refuses links, other modes, a config that differs from the tracked file, and a binary whose digest is not the one above. Only then does it run the staged binary with `--validate-only`, using `env -i` and placeholder keys. It returns the binary's exit code, so a failure stops that start attempt. systemd retries every 5 seconds until the cause is fixed or the unit is stopped.
  - **Pinned tools:** The unit calls `just`, `yq`, and `fnox` by their full `mise` install paths, not through shims. Contract tests and CI compare those versions with `UPSTREAM_MANIFEST.toml` `[layers.L0]`.
  - **Environment:** `/usr/bin/env -i` starts `just` with only `PATH` and `HOME`, so an inherited `JUST_DRY_RUN` or other `JUST_*` variable cannot skip the checks. It starts `fnox` with only `PATH`, `HOME`, `NO_PROXY`, `no_proxy`, and `STATE_DIRECTORY`, because `fnox exec` passes the variables it inherits to the gateway. This keeps consumer OAuth tokens such as `CLAUDE_CODE_OAUTH_TOKEN`, proxy settings, and `ADMIN_ADDR` away from `agentgateway`. `UnsetEnvironment=` also drops `JUST_DRY_RUN`, proxy settings, `ADMIN_ADDR`, `STATS_ADDR`, and `READINESS_ADDR`.
  - **Keys:** `fnox --no-defaults --profile banked_api exec --only` resolves only the three client keys and the three provider keys. The unit file holds none.
- **Rejected:** `litellm` (supply-chain/OSV risk), archived `tensorzero`, stale `Portkey-AI/gateway`, and OAuth-proxying `CLIProxyAPI`.

### Rejected ways to stop spending

Checked 2026-12-22 UTC against `agentgateway` `v1.8.1` (source, schema, and the pinned binary) and the providers' documentation.

| Alternative | Why it was rejected |
| :--- | :--- |
| Budgets in `USD` | The price catalog built into `1.8.1` has no `gpt-6.3-astra`, `claude-opus-5-6`, or `claude-sonnet-5-6`. A budget in `USD` never counts an unpriced model and never blocks it, without an error. `Tokens` needs no catalog. |
| The providers' own stops | Each covers only a prepaid account with automatic top-up off. No page we read promises that no card is charged, and we found no documented API that shows the balance or the current top-up setting, so a program can't check this stop. The pages are listed below. |
| A limit by requests or rate (`localRateLimit`) | A number of requests says nothing about their size. The count lives in memory and is lost on every restart. |
| `onBudgetExceeded: Audit` | It records the overrun and lets the request through. |
| One client key for all providers | Its budget would be shared, and its holder could reach every provider. |

What the providers' pages say about their own stops, read 2026-12-22 UTC:

| Product | At a balance of zero | Automatic top-up and charges | Balance and top-up setting for a program |
| :--- | :--- | :--- | :--- |
| OpenAI API, prepaid billing | [Usage stops](https://help.openai.com/en/articles/8264644-setting-up-and-managing-prepaid-api-billing) after a delay; "Do not rely on the prepaid balance as an instantaneous spending cutoff." | The same page says that auto-reload is on by default during setup. | Neither appears in the [Admin API reference](https://developers.openai.com/api/reference/resources/admin). |
| Claude API, Claude Console organization that buys credits | ["You can no longer call the API"](https://support.claude.com/en/articles/8977456-how-do-i-pay-for-my-claude-api-usage) until credits are added. Organizations invoiced through Sales pay in arrears instead. | Auto-reload can be set up on the Billing page. The [credit terms](https://www.anthropic.com/legal/credit-terms) allow recurring charges while it is active. | Neither is among the APIs listed for a [Console Admin API key](https://platform.claude.com/docs/en/manage-claude/admin-api-keys). The [Compliance API](https://platform.claude.com/docs/en/api/compliance/activities) can record changes to auto-recharge once it is enabled, but it doesn't return the current setting. |
| Gemini API, Prepay plan | [All API keys on the billing account stop](https://ai.google.dev/gemini-api/docs/billing), with overages during about 10 minutes of billing latency. | Auto-reload is optional, per the same page. Once paid credits are used up, the [credit terms](https://cloud.google.com/terms/supplemental-paid-credit) let Google suspend the service or "invoice or charge Customer". | The billing page says that the balance is managed in Google AI Studio. The [Cloud Billing API](https://docs.cloud.google.com/billing/docs/reference/rest) has no field for either. |

## Consequences

- `ast-grep` rejects wildcard `0.0.0.0` literals across three YAML scalar kinds (`plain_scalar`, `double_quote_scalar`, `single_quote_scalar`; configured scan excludes `.github/**` and `rules/**`), OPA (`policy/sota_harness.rego`) enforces loopback-only hosts (`127.0.0.1` or `::1`), and both files in `configs/gateway/` explicitly bind IPv4 `127.0.0.1` with `enableIpv6: false`. Contract tests and CI compare both files with their full expected structure, so a literal key, a wildcard model, a weaker client-auth or path rule, an extra listener, or a committed `config.session` fails.

## Primary-Source Evidence

Checked 2026-12-22 UTC. Licenses are the SPDX identifiers GitHub reports unless noted. `—` means `UPSTREAM_MANIFEST.toml` sets no version.

| Upstream | License | Version | Proof / status |
| :--- | :--- | :--- | :--- |
| [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) | MIT | `2.3.0` | Released 2026-10-02. `mcp` is locked in `uv.lock`. |
| [modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk) | MIT, moving to Apache-2.0 | — | Transition described in its `LICENSE` file. No package in this repository uses it yet. |
| [agentgateway/agentgateway](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1) | Apache-2.0 | `1.8.1` | Released 2026-12-01. Both digests above match the GitHub release assets. Historical: on 2026-12-22 the Mac ran the earlier banked file, which had one client key and no budgets, with placeholder keys and a local dummy upstream: `401` without the client key, `200` for all six models with it, `404` for other names, `403` for other paths. That run says nothing about the present file. |
| [agentgateway budgets](https://agentgateway.dev/docs/standalone/latest/documentation/llm/cost-controls/budget-limits/) and [`v1.8.1` source](https://github.com/agentgateway/agentgateway/tree/v1.8.1/crates/agentgateway/src/http/budget) | Apache-2.0 | `1.8.1` | The banked file was run on Linux on 2026-12-22 with placeholder keys, a made-up local provider that reports 40 tokens per call, and budgets of 100: `200` three times, then `429 budget_exceeded`, also after a restart. `crates/agentgateway/src/database.rs` sets `create_if_missing(true)` for every SQLite URL. |
| [agentgateway API key authentication](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authentication/apikey-authn/) | Vendor docs | — | Documents `llm.policies.apiKey` and its modes. Only `strict` requires a key; the default, `optional`, lets requests without one through. |
| [BerriAI/litellm](https://github.com/BerriAI/litellm) | MIT outside `litellm/enterprise/`, per its `LICENSE` file | — | Rejected. PyPI releases 1.82.7, 1.82.8 and 1.107.0 carried malicious code ([MAL-2026-2144](https://osv.dev/vulnerability/MAL-2026-2144)). Critical proxy takeover published 2026-12-18 ([GHSA-pr9m-xfj5-j534](https://github.com/BerriAI/litellm/security/advisories/GHSA-pr9m-xfj5-j534)). |
| [tensorzero/tensorzero](https://github.com/tensorzero/tensorzero) | Apache-2.0 | — | Rejected. The repository is archived. |
| [Portkey-AI/gateway](https://github.com/Portkey-AI/gateway) | MIT | — | Rejected as stale. Latest release 2026-01-12. |
| [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) | MIT | — | Rejected on policy: it proxies consumer OAuth. Not a license finding. |
