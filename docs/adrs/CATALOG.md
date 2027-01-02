# ADR Catalog — `sota-harness` (Bounded `10/10` MADR 4.0)

Three columns show how current each ADR is. Each one repeats a frontmatter field:

- **`Date`** (`date`): the UTC day on which the decision was last updated. Edits to evidence alone do not change it.
- **`Evidence Checked (UTC)`** (`evidence_checked_utc`): the RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) of the latest recorded update or check to `## Primary-Source Evidence`. When only a subset was checked again, the other rows keep their own earlier dates. At the `1.0.0` baseline, only ADR-0002 and ADR-0006 were checked again. The other eight took the UTC commit timestamp of the last commit that modified that section.
- **`Version`** (`version`): strict `MAJOR.MINOR.PATCH` SemVer. All 10 ADRs start at the `1.0.0` baseline.
    - `patch` (`x.y.Z`): typo, link, or formatting cleanup with no decision or evidence change.
    - `minor` (`x.Y.0`): pin bump, observed-version update, or primary-source evidence refresh.
    - `major` (`X.0.0`): decision reversal, scope change, or supersession.

**Anti-self-reinforcement contract:** Future sessions and cold-start opposite-family reviewers should challenge stale `evidence_checked_utc` claims and version tags against live upstream truth. An earlier catalog entry does not prove itself.

| ID | Layer | Status | Version | Title | Date | Evidence Checked (UTC) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [ADR-0001](ADR-0001-L0-toolchain-secrets-and-zero-self-invention.md) | `L0` | accepted | `2.15.0` | Toolchain, Secrets, and Zero Self-Invention | `2027-01-02` | `2027-01-02T14:33:41Z` |
| [ADR-0002](ADR-0002-L1-frontier-model-triad-and-local-embeddings.md) | `L1` | accepted | `1.2.0` | Frontier Model Triad and Local Embeddings | `2027-01-02` | `2027-01-02T08:37:02Z` |
| [ADR-0003](ADR-0003-L2-interactive-harnesses-and-orca-fleet.md) | `L2` | accepted | `3.0.0` | Interactive Harnesses and Stateless Agentic Loops | `2027-01-02` | `2027-01-02T10:38:36Z` |
| [ADR-0004](ADR-0004-L3-L4-agentic-sdks-and-durable-workflows.md) | `L3-L4` | accepted | `3.0.1` | Agentic SDKs and Durable Workflows | `2027-01-02` | `2027-01-01T22:10:00Z` |
| [ADR-0005](ADR-0005-L5-protocols-mcp-and-loopback-gateways.md) | `L5` | accepted | `1.10.0` | Protocols, MCP, and Loopback API-Key Gateways | `2027-01-02` | `2027-01-02T17:06:10Z` |
| [ADR-0006](ADR-0006-L6-code-graph-memory-and-skills.md) | `L6` | accepted | `2.7.0` | Code Graph, Memory, and Declarative Skills | `2027-01-01` | `2027-01-02T14:33:41Z` |
| [ADR-0007](ADR-0007-L7-policy-formal-verification-and-supply-chain.md) | `L7` | accepted | `1.17.2` | Policy, Formal Verification, and Supply Chain | `2027-01-01` | `2027-01-01T09:03:47Z` |
| [ADR-0008](ADR-0008-L8-adversarial-review-and-eval-loops.md) | `L8` | accepted | `5.0.0` | Adversarial Review and Evaluation Loops | `2027-01-02` | `2027-01-02T16:17:38Z` |
| [ADR-0009](ADR-0009-L9-observability-and-strict-docs.md) | `L9` | accepted | `2.9.0` | Observability and Strict Documentation | `2027-01-02` | `2027-01-02T09:42:45Z` |
| [ADR-0010](ADR-0010-L10-L11-trading-boundary-and-clean-cutover.md) | `L10-L11` | accepted | `3.0.0` | Visualization, Live-Trading Boundary, and Clean Cutover | `2027-01-02` | `2027-01-02T07:05:34Z` |
