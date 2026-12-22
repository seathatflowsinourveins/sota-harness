# REVIEW.md — Independent Opposite-Family Blind Review Contract

Every pull request merging into `main` must pass:

1. **Hosted CI:** `100%` green checks across `ubuntu-latest` and `macos-15`.
2. **Opposite-Family Review:**
   - `author_family != reviewer_family` (e.g., Anthropic authored -> OpenAI `gpt-6.3-astra` or Google `gemini-4-neon` reviewed; Google authored -> OpenAI `gpt-6.3-astra` or Anthropic `claude-opus-5-6` reviewed).
   - `same_family_waiver_permitted = false`.
   - Exact final head SHA reviewed read-only.
   - Exit criterion: `P0 = 0 AND P1 = 0`.
3. **Hard 2-Round Fix Circuit Breaker:** If a PR fails review or CI twice on the same blocker, record the blocker honestly and escalate rather than looping.
4. **Adversarial Focus Checklist:**
   - Zero custom `.py` scripts/frameworks outside `tests/`.
   - Zero legacy model slugs, retired bot names, or non-OSI dependencies introduced, apart from the two bounded personal-workspace `license_exceptions` recorded in `UPSTREAM_MANIFEST.toml` (`just` `CC0-1.0`, `xerj` prebuilt binary).
   - Zero secret, token, email, or host-specific home-path literals.
   - Zero wildcard (`0.0.0.0`) binds or forbidden broker ports (`4001`, `4002`, `7496`, `7497`, `8796`, `8798`, `9223`).
   - Exact `10` bounded MADR 4.0 ADRs (`ADR-0001`..`ADR-0010`) with strict `zensical build --clean --strict`.
   - Merge mode: `--squash --delete-branch` (never `--admin`, never `--no-verify`).
