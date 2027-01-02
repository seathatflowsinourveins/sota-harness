# REVIEW.md — Independent Opposite-Family Blind Review Contract

Every pull request merging into `main` must pass:

1. **Hosted CI:** `100%` green checks across `ubuntu-latest` and `macos-15`.
2. **Opposite-Family Review:**
   - `author_family != reviewer_family` (e.g., Anthropic authored -> OpenAI `gpt-6.3-astra` or Google `gemini-4-neon` reviewed; Google authored -> OpenAI `gpt-6.3-astra` or Anthropic `claude-opus-5-6` reviewed). `gemini-helium` is approved for focused executor tasks only (ADR-0002), so its verdict does not count.
   - `same_family_waiver_permitted = false`.
   - `cold_start_required = true`: the reviewer works in a fresh cold-start session.
   - If more than one model family wrote the PR, the reviewer's family must differ from every one of them.
   - Exact final head SHA reviewed read-only.
   - The base is a freshly fetched `refs/remotes/origin/main`, never the local `main`, which can be behind, and never the short `origin/main`, which can also name a local tag or branch. OpenAI reviews run `git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main` and then `codex review --no-read-memories --base refs/remotes/origin/main` (`just review-codex` runs both), or `codex exec -p deep review --no-read-memories --base refs/remotes/origin/main` or `codex exec -p adversarial review --no-read-memories --base refs/remotes/origin/main` in its place. Without `--no-read-memories`, a reviewer whose memories are turned on doesn't start cold. Before any review, `git rev-parse HEAD` must print the PR's final head SHA. A review against a stale base or another head does not count.
   - The verdict is posted as a PR comment before merge and starts with `Reviewer: <family> <model slug> <effort> | Author: <every author family and model slug> | Head: <full SHA> | P0=<n> P1=<n>`. A review without this line does not count.
   - After the required verdict comment(s), the session that merges posts the result as the commit status `cold-review` on the reviewed SHA: `gh api --hostname github.com repos/seathatflowsinourveins/sota-harness/statuses/<SHA> -f state=success -f context=cold-review -f description="<reviewer(s)>: P0=0 P1=0" -f target_url="<comment>"`. Once `cold-review` is added to the required checks of `protect-main` (`30185270`), GitHub requires the latest `cold-review` status check or commit status context on the PR head to pass. Because an unrestricted required context can also be satisfied by a same-named GitHub Actions check (including `skipped` or `neutral` conclusions), and because GitHub attaches commit statuses to commits rather than pull requests (so reusing an already-approved head SHA in another or replacement PR inherits its prior `cold-review: success`), the merging session must verify before merging that the actual head REST commit status `cold-review` is `success` and that the canonical verdict comment(s) belong to the **current** PR and match its exact final head SHA. Post `success` only if every earlier `P0` or `P1` reported on that SHA has been fixed or explicitly refuted on the PR and the review meets every point of this list (and Rule 5 when applicable); re-running a failed review without addressing its findings does not clear them. If a later review of the same SHA finds a `P0` or `P1`, or an earlier verdict turns out not to count, overwrite the status on that SHA with `state=failure`, the reason or new counts, and `target_url` pointing to the comment that explains it.
   - Exit criterion: `P0 = 0 AND P1 = 0`.
3. **Hard 2-Round Fix Circuit Breaker:** `max_fix_rounds = 2` for the whole PR, whether or not the blockers are the same. If review or CI still fails after the second fix round, record the blocker honestly and escalate rather than looping. A stopped PR doesn't stay open: close it with the reason and keep its branch, or replace it as described below. A fix round is one push that answers a failed review or CI run, so the first review is not a fix round. A PR that replaces a closed PR says `Replaces #<N>` and inherits its open `P0` and `P1` findings and its count of fix rounds. The count restarts only if the new PR removes the design those findings are about; the first reviewer checks this. If the inherited count is used up, the work stops until the owner decides.
4. **Adversarial Focus Checklist:**
   - Install, integrate, and reference verified SOTA upstream frameworks directly (never reimplement or wrap them) in every lane (`harness_l0_l10`, `trading_l11`).
   - Zero non-test script files (`.py`, `.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`), tracked `#!` shebang files, tracked executable `100755` files, or custom frameworks and shell wrappers outside `tests/`.
   - Zero new programs inside config files: a workflow step, `justfile` recipe, hook, or skill calls upstream commands, without a loop, branch, function, parser, or threshold of its own. The checks refuse only some of them, so read every long `jq`, `awk`, and `python -c` command too. ADR-0007 lists the programs that are left, and that list may only get shorter.
   - Zero legacy model slugs, retired bot names, or dependencies introduced that do not pass the fail-closed Personal Experimental Quality, SOTAness & Active-Maintenance Gate (`personal_experimental_quality_first`: never reject SOTA repos solely on license; record SPDX/terms for provenance transparency only; reject archived, stale/unmaintained, or low-quality/low-adoption wrapper repos). `UPSTREAM_MANIFEST.toml` records the terms as `license_notes` and the rejected repos in `[quality_maintenance_firewall]`.
   - Zero secret, token, email, or host-specific home-path literals.
   - Zero wildcard (`0.0.0.0`) binds (for a container, see **Binds** below) or forbidden broker ports (`4001`, `4002`, `7496`, `7497`, `8796`, `8798`, `9223`).
   - Exact `10` bounded MADR 4.0 ADRs (`ADR-0001`..`ADR-0010`) with strict `zensical build --clean --strict`.
   - Merge mode: `--squash --delete-branch --match-head-commit <reviewed SHA>` (never `--admin`, never `--no-verify`, never force-push).
5. **Frontier Triad Dual-Opposite-Family Quorum for Rule and Gate Changes:** Any PR that modifies one of the rule, prompt, policy, scanner, hook, manifest, or CI/gate files below (or weakens, removes, or adds an exception to a check in any other file) must pass independent cold-start `xhigh` blind reviews from two distinct primary Frontier Triad models (`claude-opus-5-6`, `gpt-6.3-astra`, `gemini-4-neon` only; `claude-sonnet-5-6` fallback and `gemini-helium` excluded; `P0=0 P1=0` on the exact final head SHA against freshly fetched `refs/remotes/origin/main`, with both canonical verdict comments posted on that PR) before posting `cold-review` (`success`) and squash-merging. Examples include (non-exhaustive): `REVIEW.md`, `HANDOFF_BOOTSTRAP.md`, `README.md`, every `AGENTS.md`, `AGENTS.override.md`, and `CLAUDE.md`, `.claude/`, `CODEOWNERS`, `configs/fleet/SOUL_BASE.md`, `configs/fleet/ORCA_FLEET_MANIFEST.toml`, `configs/agents/*.yaml`, `configs/claude/settings.template.json`, `configs/codex/*.toml`, `UPSTREAM_MANIFEST.toml`, `policy/`, `rules/`, `.github/workflows/`, `justfile`, `.pre-commit-config.yaml`, `.gitleaks.toml`, `sgconfig.yml`, `.github/osv-scanner.toml`, `mise.toml`, `pyproject.toml`, `tests/test_gates.py`, and `tests/test_*_contracts.py`.
   - **Author-family rule:** A PR authored by a single model family requires both remaining Frontier Triad families (`author_family != reviewer_1_family`, `author_family != reviewer_2_family`, and `reviewer_1_family != reviewer_2_family`). A PR with no model-family author (such as Dependabot or a direct edit by the owner) requires any two distinct Frontier Triad families (`reviewer_1_family != reviewer_2_family`). A PR authored by more than one model family cannot obtain two distinct opposite families and must be split or re-authored by a single family.
   - **`xhigh` cold-start isolated invocations and model verification:**
     - **OpenAI (`gpt-6.3-astra`):** `codex exec -p adversarial review --no-read-memories --base refs/remotes/origin/main` (with `config.toml` and `adversarial.config.toml` installed in `$CODEX_HOME` so `-p adversarial` does not fall back to `high` or `low`; ADR-0008). Verify the CLI banner reports `model: gpt-6.3-astra` and `reasoning effort: xhigh`.
     - **Anthropic (`claude-opus-5-6`):** `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 claude -p --model claude-opus-5-6 --effort xhigh --restricted --strict-mcp-config --no-session-persistence --tools Read,Grep,Glob --output-format json` with trusted review instructions and the diff supplied on stdin (`--no-session-persistence` prevents saving a session, not loading auto-memory; `--restricted` ignores user, project, and local settings and hooks, disables code-running tools, and confines file tools to the workdir; `--strict-mcp-config` skips configured MCP servers including memory stores). Verify `modelUsage` in the JSON result contains only `claude-opus-5-6` (reject any `claude-sonnet-5-6` fallback response).
     - **Google (`gemini-4-neon`):** Run a fresh cold-start `gemini-4-neon` session at `xhigh` with read-only inspection only, supplied with trusted review instructions and the `git diff refs/remotes/origin/main...HEAD` output (never `gemini-helium`), and verify the reported model is `gemini-4-neon`.
   - **Irreducible owner gates unchanged:** Every gate listed in `AGENTS.md` rule 8 (including active freeze gates such as the `seathatflowsinourveins/noesis#622` freeze-lift comment and any owner-only comment or out-of-band confirmation required by ADR-0010) continues to require direct owner action. Only routine GitHub UI clicks (such as clicking "Ready for review") are replaced by this quorum.

## Before the First Review

This is advice for authors and never a finding. ADR-0008 has the numbers behind it.

- Keep the PR small. If a hand-written change is above about `400` changed lines and its parts work on their own, split it. Lockfiles, generated files, moved code, and pure deletions don't count.
- If someone is still working on an open PR that changes the same source file, wait for it.
- Update the branch from `main` right before the review, and merge right after it. If `main` moves in between, the review has to be repeated.
- A PR that repairs a merged PR says `Repairs #<N>`. Without that, nobody can count what the reviews miss.

## Always Check

- **Lockstep:** a pin, port, model slug, or effort level that changed in some but not all of the configs, `UPSTREAM_MANIFEST.toml`, the ADRs, `tests/test_harness_contracts.py`, and `.github/workflows/ci.yml`.
- **Credentials:** a key that is not a `$ENV_VAR` reference, or consumer OAuth on the `:20128` gateway.
- **Binds:** a listener or management endpoint outside `127.0.0.1` / `::1`, or on a forbidden port; only two bounded host-bind exceptions apply, never `0.0.0.0` or a LAN address: (1) the Mac Orca desktop runtime pinned via `--bind` to the host's private Tailscale `utun` interface (Tailscale CGNAT `100.64.0.0/10:6768`) solely for paired Mac↔WSL remote orchestration ([ADR-0003](docs/adrs/ADR-0003-L2-interactive-harnesses-and-orca-fleet.md)), and (2) the key-only `openssh-server` of `SOTA-Harness-VM` on `192.168.77.2:22` on the Hyper-V internal switch `SOTA-Internal` ([ADR-0010](docs/adrs/ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md)), post-freeze only, after the `noesis#622` freeze-lift comment, independent out-of-band owner confirmation, an `L11` maintenance window, the `15` ACL deny rules, and the `3` Defender Firewall blocks. A container may also listen on an address inside its own bridge network, but only if an ADR records that listener, every published port names `127.0.0.1` or `::1` as its host address, and no other machine can reach the container directly. Host, `macvlan`, `ipvlan`, and routed networks are therefore never allowed. The forbidden ports stay forbidden inside a container too.
- **Gates:** a check that was weakened, skipped, or can no longer fail. Tests cover only parts of the gate definitions (`ci.yml`, `justfile`, scanner rules, ignore files, tool settings) and no ignore comments, so compare the old and the new version of each one.
- **Claims:** a statement in an ADR, config comment, or PR body that its citation or command output does not support.
- **Primary-source convergence:** a newly adopted or recommended model, library, or tool without live primary-source dates (`createdAt`/`published_at`), its archive and maintenance status, its adoption, an SPDX license (for provenance only), proof that the official tag or registry entry exists, host and hardware fit, and a falsification table of rejected alternatives.
- **Quality and maintenance:** a new dependency, action, image, or tool that is archived, stale or unmaintained, or a low-quality or low-adoption wrapper; an adopted winner that `[quality_maintenance_firewall]` rejects; or license terms that the evidence or `license_notes` leave out or get wrong. The license itself is never a reason to reject.
- **`L11` boundary:** wording that weakens the `noesis#622` freeze signal, the no-rename and no-bulk-drain rules, or the TradingView scope in ADR-0010.

Report each finding with a severity (`P0`, `P1`, `P2`), a `file:line`, and a failure someone else can reproduce. In `/code-review`, `P0` and `P1` are Important and `P2` is a Nit.

## Severity

The automated checks are there to catch mistakes. Judging intent is the job of this review. Give each finding the highest severity that fits, and choose the higher one when in doubt.

- **`P0`:** a leaked secret, a breach, data loss, or a way to reach live trading or a broker port.
- **`P1`:** any of these:
  - a change that breaks a rule of the Adversarial Focus Checklist or of Always Check, for example a non-test script, an archived, stale, or low-quality wrapper dependency, or a pin that changed in only some of the places
  - a bug, a vulnerability, or a broken config, or something that worked on `main` and no longer does
  - a gate that catches less than it does on `main`
  - a gate that misses an honest mistake of the kind it says it catches, such as a typo or a stale value
  - a bypass that a reader can't see in the diff, such as a look-alike letter, or that works without any change to this repository, such as untrusted input
  - a false claim that someone could act on; a smaller inaccuracy is a `P2`
- **`P2`:** everything that fits neither. This includes a bypass of a check that needs an edit crafted for it, if a reader can see that edit in the diff. Examples are an escaped TOML key, an import hidden behind an unusual source encoding, and a `docs_dir` changed to get past the navigation test.

If the PR under review contains a crafted edit that gets past a check, that edit is a `P1` or a `P0`, whatever the check says.

## Skip / Low-Value Noise

This list never overrides the gates or the Always Check rules above, and never hides a `P0` or `P1`.

- Formatting, lint, type, and file-syntax problems that CI already reports.
- Routine resolver version bumps in `uv.lock` and `mise.lock`. Still report a changed digest or URL for an unchanged version, a hand edit, or a new package that is banned, archived, stale, or a low-quality wrapper.
- Banned names and wildcard binds used on purpose as negative fixtures in `tests/`, `policy/`, and `rules/`.
- The license of a repo by itself, such as the terms recorded in `license_notes` or those of the first-party vendor CLIs listed in ADR-0003. A missing or wrong record of those terms is still a finding.
- Style, naming, or refactoring preferences that do not change behavior or meaning.
