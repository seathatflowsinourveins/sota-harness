package sota.review

import rego.v1

# Approved December 2026 Frontier Triad hosted models (UPSTREAM_MANIFEST.toml, ADR-0002).
# Local embedding model embeddinggemma-2:740m is intentionally excluded from authoring/reviewing.
model_families := {
	"claude-opus-5-6": "anthropic",
	"claude-sonnet-5-6": "anthropic",
	"gpt-6.3-astra": "openai",
	"gemini-4-neon": "google",
	"gemini-4-carbon": "google",
	"gemini-4-hydrogen": "google",
	"gemini-helium": "google",
}

# Accepted family labels in REVIEW.md verdict headers (canonical lowercase or standard title case).
family_header_labels := {
	"anthropic": {"anthropic", "Anthropic"},
	"openai": {"openai", "OpenAI"},
	"google": {"google", "Google"},
}

# Focused executor only (ADR-0002, REVIEW.md): gemini-helium verdict never counts toward merge.
barred_reviewer_models := {"gemini-helium"}

allowed_reviewer_models := {model |
	some model, _ in model_families
	not model in barred_reviewer_models
}

allowed_reviewer_efforts := {"high", "xhigh"}

same_family_waiver_permitted := false

max_fix_rounds := 2

required_sha_fields := {"head", "sensor_head", "reviewed_head", "base", "reviewed_base"}

required_true_booleans := {
	"read_only",
	"cold_start",
	"blind",
	"linux_ci_passed",
	"macos_ci_passed",
	"local_sensors_passed",
}

required_nonneg_int_fields := {"p0", "p1", "fix_rounds"}

replacement_required_int_fields := {
	"inherited_fix_rounds",
	"inherited_open_p0",
	"inherited_open_p1",
}

replacement_only_fields := {
	"inherited_fix_rounds",
	"inherited_open_p0",
	"inherited_open_p1",
	"design_removed_verified_by_first_reviewer",
}

# Closed top-level receipt schema: unknown keys are explicitly denied so typos or unreviewed
# attributes cannot slip through silently.
allowed_input_keys := {
	"head",
	"sensor_head",
	"reviewed_head",
	"base",
	"reviewed_base",
	"authors",
	"reviewer",
	"reviewer_effort",
	"read_only",
	"cold_start",
	"blind",
	"linux_ci_passed",
	"macos_ci_passed",
	"local_sensors_passed",
	"fix_rounds",
	"p0",
	"p1",
	"verdict_comment",
	"same_family_waiver_permitted",
	"replaces_pr",
	"inherited_fix_rounds",
	"inherited_open_p0",
	"inherited_open_p1",
	"design_removed_verified_by_first_reviewer",
}

sha40_re := `^[0-9a-f]{40}$`

# Exact REVIEW.md:13 first-line contract ending at P0=<n> P1=<n>; P2 details belong on later lines.
verdict_header_re := `^Reviewer: ([A-Za-z]+) ([a-z0-9][a-z0-9._-]*) ([a-z]+) \| Author: ([^|]+) \| Head: ([0-9a-f]{40}) \| P0=(0|[1-9][0-9]*) P1=(0|[1-9][0-9]*)$`

verdict_author_entry_re := `^([A-Za-z]+) ([a-z0-9][a-z0-9._-]*)$`

default allow := false

valid_sha_field(field) if {
	is_object(input)
	val := input[field]
	is_string(val)
	regex.match(sha40_re, val)
}

# Keyed by field name rather than numeric value because OPA memoizes function calls by numeric
# equality (0 == 0.0), which would mask float spellings when another field holds the same integer.
# json.marshal preserves the exact JSON numeric token ("0" vs "0.0" vs "1e0" vs "-0").
# Note: OPA `eval --stdin-input` falls back to YAML decoding on non-JSON input (normalizing floats
# like `1.0` when comments or non-RFC-8259 numeric tokens such as `01`/`00`/`+1`/`1.` are present)
# and silently drops earlier duplicate JSON keys; CLI callers must pipe one immutable strict
# RFC 8259 duplicate-key-free JSON byte stream into `opa eval` via `python3 -I` as in ADR-0008.
strict_nonneg_int_field(field) if {
	is_object(input)
	val := input[field]
	is_number(val)
	regex.match(`^(0|[1-9][0-9]*)$`, json.marshal(val))
	val >= 0
	val == floor(val)
}

strict_pos_int_field(field) if {
	strict_nonneg_int_field(field)
	input[field] >= 1
}

# Presence-based check (never `!= null`), so explicit `"replaces_pr": null` is rejected rather
# than treated as a non-replacement PR.
is_replacement_pr if {
	is_object(input)
	"replaces_pr" in object.keys(input)
}

design_removed_verified if {
	is_replacement_pr
	object.get(input, "design_removed_verified_by_first_reviewer", false) == true
}

replacement_pr_valid if {
	is_object(input)
	not is_replacement_pr
	every field in replacement_only_fields {
		not field in object.keys(input)
	}
}

replacement_pr_valid if {
	is_replacement_pr
	strict_pos_int_field("replaces_pr")
	strict_nonneg_int_field("inherited_fix_rounds")
	strict_nonneg_int_field("inherited_open_p0")
	strict_nonneg_int_field("inherited_open_p1")
	design_removed_verified
}

replacement_pr_valid if {
	is_replacement_pr
	strict_pos_int_field("replaces_pr")
	strict_nonneg_int_field("inherited_fix_rounds")
	strict_nonneg_int_field("inherited_open_p0")
	strict_nonneg_int_field("inherited_open_p1")
	not design_removed_verified
	object.get(input, "design_removed_verified_by_first_reviewer", false) == false
	input.inherited_open_p0 == 0
	input.inherited_open_p1 == 0
	input.inherited_fix_rounds < max_fix_rounds
}

effective_fix_rounds := input.fix_rounds if {
	not is_replacement_pr
	strict_nonneg_int_field("fix_rounds")
}

effective_fix_rounds := input.fix_rounds if {
	is_replacement_pr
	strict_pos_int_field("replaces_pr")
	strict_nonneg_int_field("inherited_fix_rounds")
	strict_nonneg_int_field("inherited_open_p0")
	strict_nonneg_int_field("inherited_open_p1")
	strict_nonneg_int_field("fix_rounds")
	design_removed_verified
}

effective_fix_rounds := input.inherited_fix_rounds + input.fix_rounds if {
	is_replacement_pr
	strict_pos_int_field("replaces_pr")
	strict_nonneg_int_field("inherited_fix_rounds")
	strict_nonneg_int_field("inherited_open_p0")
	strict_nonneg_int_field("inherited_open_p1")
	strict_nonneg_int_field("fix_rounds")
	not design_removed_verified
	input.inherited_fix_rounds < max_fix_rounds
}

verdict_first_line := trim_suffix(split(input.verdict_comment, "\n")[0], "\r") if {
	is_object(input)
	is_string(input.verdict_comment)
}

verdict_header_match := matches[0] if {
	matches := regex.find_all_string_submatch_n(verdict_header_re, verdict_first_line, 1)
	count(matches) == 1
}

verdict_author_entries := regex.split(`(?:, |; | \+ )`, verdict_header_match[4]) if {
	verdict_header_match[4] == trim_space(verdict_header_match[4])
}

valid_verdict_author_entry(entry) if {
	parts := regex.find_all_string_submatch_n(verdict_author_entry_re, entry, 1)
	count(parts) == 1
	fam_label := parts[0][1]
	model := parts[0][2]
	fam := model_families[model]
	fam_label in family_header_labels[fam]
}

verdict_header_author_models := {model |
	some entry in verdict_author_entries
	parts := regex.find_all_string_submatch_n(verdict_author_entry_re, entry, 1)
	count(parts) == 1
	model := parts[0][2]
	fam := model_families[model]
	parts[0][1] in family_header_labels[fam]
}

allow if {
	is_object(input)
	count(object.keys(input) - allowed_input_keys) == 0
	valid_sha_field("head")
	valid_sha_field("sensor_head")
	valid_sha_field("reviewed_head")
	valid_sha_field("base")
	valid_sha_field("reviewed_base")
	input.head == input.sensor_head
	input.head == input.reviewed_head
	input.base == input.reviewed_base
	input.head != input.base
	is_array(input.authors)
	count(input.authors) > 0
	is_string(input.reviewer)
	input.reviewer in allowed_reviewer_models
	is_string(input.reviewer_effort)
	input.reviewer_effort in allowed_reviewer_efforts
	input.read_only == true
	input.cold_start == true
	input.blind == true
	input.linux_ci_passed == true
	input.macos_ci_passed == true
	input.local_sensors_passed == true
	is_string(input.verdict_comment)
	count(verdict_header_match) > 0
	strict_nonneg_int_field("p0")
	strict_nonneg_int_field("p1")
	strict_nonneg_int_field("fix_rounds")
	input.p0 == 0
	input.p1 == 0
	replacement_pr_valid
	effective_fix_rounds <= max_fix_rounds
	count(deny) == 0
}

deny contains msg if {
	not is_object(input)
	msg := "review receipt input must be a JSON object"
}

deny contains msg if {
	is_object(input)
	some key in object.keys(input)
	not key in allowed_input_keys
	msg := sprintf("unknown top-level receipt field forbidden: %q", [key])
}

deny contains msg if {
	is_object(input)
	some field in required_sha_fields
	not is_string(object.get(input, field, null))
	msg := sprintf("missing required 40-hex SHA string field: %s", [field])
}

deny contains msg if {
	is_object(input)
	some field in required_sha_fields
	val := input[field]
	is_string(val)
	not regex.match(sha40_re, val)
	msg := sprintf("field %s must be a lowercase 40-character hex SHA, got %q", [field, val])
}

deny contains msg if {
	valid_sha_field("head")
	valid_sha_field("sensor_head")
	input.head != input.sensor_head
	msg := sprintf("head SHA (%s) must equal sensor_head SHA (%s)", [input.head, input.sensor_head])
}

deny contains msg if {
	valid_sha_field("head")
	valid_sha_field("reviewed_head")
	input.head != input.reviewed_head
	msg := sprintf("head SHA (%s) must equal reviewed_head SHA (%s)", [input.head, input.reviewed_head])
}

deny contains msg if {
	valid_sha_field("base")
	valid_sha_field("reviewed_base")
	input.base != input.reviewed_base
	msg := sprintf("stale base rejected: base SHA (%s) must equal reviewed_base SHA (%s)", [input.base, input.reviewed_base])
}

deny contains msg if {
	valid_sha_field("head")
	valid_sha_field("base")
	input.head == input.base
	msg := "head SHA must differ from base SHA (empty diff cannot satisfy review gate)"
}

deny contains msg if {
	is_object(input)
	not is_array(object.get(input, "authors", null))
	msg := "missing required array field: authors"
}

deny contains msg if {
	is_object(input)
	is_array(input.authors)
	count(input.authors) == 0
	msg := "authors array must be non-empty"
}

deny contains msg if {
	is_object(input)
	is_array(input.authors)
	some author in input.authors
	not is_string(author)
	msg := sprintf("authors entries must be strings, got %v", [author])
}

deny contains msg if {
	is_object(input)
	is_array(input.authors)
	some author in input.authors
	is_string(author)
	not author in object.keys(model_families)
	msg := sprintf("author model %q is outside the approved Frontier Triad allowlist", [author])
}

deny contains msg if {
	is_object(input)
	not is_string(object.get(input, "reviewer", null))
	msg := "missing required string field: reviewer"
}

deny contains msg if {
	is_object(input)
	is_string(input.reviewer)
	input.reviewer in barred_reviewer_models
	msg := sprintf("reviewer model %q is approved for focused executor tasks only and cannot act as reviewer", [input.reviewer])
}

deny contains msg if {
	is_object(input)
	is_string(input.reviewer)
	not input.reviewer in barred_reviewer_models
	not input.reviewer in allowed_reviewer_models
	msg := sprintf("reviewer model %q is outside the approved Frontier Triad reviewer allowlist", [input.reviewer])
}

deny contains msg if {
	is_object(input)
	is_array(input.authors)
	is_string(input.reviewer)
	rev_fam := model_families[input.reviewer]
	some author in input.authors
	is_string(author)
	auth_fam := model_families[author]
	rev_fam == auth_fam
	msg := sprintf("opposite-family review required: reviewer %s (%s) shares family with author %s (%s); same_family_waiver_permitted is false", [input.reviewer, rev_fam, author, auth_fam])
}

deny contains msg if {
	is_object(input)
	"same_family_waiver_permitted" in object.keys(input)
	input.same_family_waiver_permitted != false
	msg := "same_family_waiver_permitted must be false (same-family waivers are forbidden by REVIEW.md)"
}

deny contains msg if {
	is_object(input)
	not is_string(object.get(input, "reviewer_effort", null))
	msg := "missing required string field: reviewer_effort"
}

deny contains msg if {
	is_object(input)
	is_string(input.reviewer_effort)
	not input.reviewer_effort in allowed_reviewer_efforts
	msg := sprintf("reviewer_effort must be one of high or xhigh, got %q", [input.reviewer_effort])
}

deny contains msg if {
	is_object(input)
	some field in required_true_booleans
	not is_boolean(object.get(input, field, null))
	msg := sprintf("missing required boolean field: %s", [field])
}

deny contains msg if {
	is_object(input)
	some field in required_true_booleans
	is_boolean(input[field])
	input[field] != true
	msg := sprintf("required review gate condition must be true: %s", [field])
}

deny contains msg if {
	is_object(input)
	some field in required_nonneg_int_fields
	not field in object.keys(input)
	msg := sprintf("missing required integer field: %s", [field])
}

deny contains msg if {
	is_object(input)
	some field in required_nonneg_int_fields
	field in object.keys(input)
	not strict_nonneg_int_field(field)
	msg := sprintf("field %s must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got %s", [field, json.marshal(input[field])])
}

deny contains msg if {
	strict_nonneg_int_field("p0")
	input.p0 != 0
	msg := sprintf("blocking P0 findings must be 0, got %d", [input.p0])
}

deny contains msg if {
	strict_nonneg_int_field("p1")
	input.p1 != 0
	msg := sprintf("blocking P1 findings must be 0, got %d", [input.p1])
}

deny contains msg if {
	is_object(input)
	not is_replacement_pr
	some field in replacement_only_fields
	field in object.keys(input)
	msg := sprintf("replacement-PR field %q is forbidden unless replaces_pr is set", [field])
}

deny contains msg if {
	is_replacement_pr
	not strict_pos_int_field("replaces_pr")
	msg := sprintf("field replaces_pr must be a strict positive JSON integer PR number, got %s", [json.marshal(input.replaces_pr)])
}

deny contains msg if {
	is_replacement_pr
	some field in replacement_required_int_fields
	not field in object.keys(input)
	msg := sprintf("replacement PR (replaces_pr set) requires strict non-negative integer field: %s", [field])
}

deny contains msg if {
	is_replacement_pr
	some field in replacement_required_int_fields
	field in object.keys(input)
	not strict_nonneg_int_field(field)
	msg := sprintf("field %s must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got %s", [field, json.marshal(input[field])])
}

deny contains msg if {
	is_replacement_pr
	"design_removed_verified_by_first_reviewer" in object.keys(input)
	not is_boolean(input.design_removed_verified_by_first_reviewer)
	msg := sprintf("field design_removed_verified_by_first_reviewer must be a boolean, got %s", [json.marshal(input.design_removed_verified_by_first_reviewer)])
}

deny contains msg if {
	is_replacement_pr
	strict_nonneg_int_field("inherited_open_p0")
	not design_removed_verified
	input.inherited_open_p0 != 0
	msg := sprintf("replacement PR inherits %d unresolved P0 finding(s); must be 0 unless design_removed_verified_by_first_reviewer is true", [input.inherited_open_p0])
}

deny contains msg if {
	is_replacement_pr
	strict_nonneg_int_field("inherited_open_p1")
	not design_removed_verified
	input.inherited_open_p1 != 0
	msg := sprintf("replacement PR inherits %d unresolved P1 finding(s); must be 0 unless design_removed_verified_by_first_reviewer is true", [input.inherited_open_p1])
}

deny contains msg if {
	is_replacement_pr
	strict_nonneg_int_field("inherited_fix_rounds")
	not design_removed_verified
	input.inherited_fix_rounds >= max_fix_rounds
	msg := sprintf("replacement PR inherits exhausted fix-round budget (%d >= %d); work must stop for owner decision unless design_removed_verified_by_first_reviewer is true", [input.inherited_fix_rounds, max_fix_rounds])
}

deny contains msg if {
	strict_nonneg_int_field("fix_rounds")
	not is_replacement_pr
	input.fix_rounds > max_fix_rounds
	msg := sprintf("fix_rounds (%d) exceeds max_fix_rounds (%d) circuit breaker", [input.fix_rounds, max_fix_rounds])
}

deny contains msg if {
	is_replacement_pr
	design_removed_verified
	strict_nonneg_int_field("fix_rounds")
	input.fix_rounds > max_fix_rounds
	msg := sprintf("fix_rounds (%d) after design-removal reset exceeds max_fix_rounds (%d) circuit breaker", [input.fix_rounds, max_fix_rounds])
}

deny contains msg if {
	is_replacement_pr
	not design_removed_verified
	strict_nonneg_int_field("inherited_fix_rounds")
	strict_nonneg_int_field("fix_rounds")
	input.inherited_fix_rounds < max_fix_rounds
	total := input.inherited_fix_rounds + input.fix_rounds
	total > max_fix_rounds
	msg := sprintf("effective fix_rounds (%d inherited + %d current = %d) exceeds max_fix_rounds (%d) circuit breaker", [input.inherited_fix_rounds, input.fix_rounds, total, max_fix_rounds])
}

deny contains msg if {
	is_object(input)
	not is_string(object.get(input, "verdict_comment", null))
	msg := "missing required string field: verdict_comment"
}

deny contains msg if {
	is_object(input)
	is_string(input.verdict_comment)
	count(trim_space(input.verdict_comment)) == 0
	msg := "verdict_comment must be a non-empty PR comment starting with the REVIEW.md verdict header"
}

deny contains msg if {
	is_object(input)
	is_string(input.verdict_comment)
	count(trim_space(input.verdict_comment)) > 0
	not verdict_header_match
	msg := "verdict_comment must start with REVIEW.md header: Reviewer: <family> <model slug> <effort> | Author: <every author family and model slug> | Head: <full SHA> | P0=<n> P1=<n>"
}

deny contains msg if {
	is_string(input.reviewer)
	verdict_header_match[2] != input.reviewer
	msg := sprintf("verdict_comment header reviewer model %q does not match receipt reviewer %q", [verdict_header_match[2], input.reviewer])
}

deny contains msg if {
	is_string(input.reviewer)
	fam := model_families[input.reviewer]
	not verdict_header_match[1] in family_header_labels[fam]
	msg := sprintf("verdict_comment header reviewer family %q does not match canonical family %q for %s", [verdict_header_match[1], fam, input.reviewer])
}

deny contains msg if {
	is_string(input.reviewer_effort)
	verdict_header_match[3] != input.reviewer_effort
	msg := sprintf("verdict_comment header reviewer effort %q does not match receipt reviewer_effort %q", [verdict_header_match[3], input.reviewer_effort])
}

deny contains msg if {
	verdict_header_match[4] != trim_space(verdict_header_match[4])
	msg := "verdict_comment header Author segment must not have leading or trailing whitespace"
}

deny contains msg if {
	some entry in verdict_author_entries
	not valid_verdict_author_entry(entry)
	msg := sprintf("verdict_comment header contains invalid or mislabeled author entry: %q", [entry])
}

deny contains msg if {
	is_array(input.authors)
	count(input.authors) > 0
	every a in input.authors {
		is_string(a)
		a in object.keys(model_families)
	}
	every entry in verdict_author_entries {
		valid_verdict_author_entry(entry)
	}
	input_author_set := {a | some a in input.authors}
	verdict_header_author_models != input_author_set
	msg := sprintf("verdict_comment header author models %v do not match receipt authors %v", [verdict_header_author_models, input_author_set])
}

deny contains msg if {
	valid_sha_field("head")
	verdict_header_match[5] != input.head
	msg := sprintf("verdict_comment header Head SHA %s does not match receipt head SHA %s", [verdict_header_match[5], input.head])
}

deny contains msg if {
	strict_nonneg_int_field("p0")
	expected_p0 := json.marshal(input.p0)
	verdict_header_match[6] != expected_p0
	msg := sprintf("verdict_comment header P0=%s does not match receipt p0=%s", [verdict_header_match[6], expected_p0])
}

deny contains msg if {
	strict_nonneg_int_field("p1")
	expected_p1 := json.marshal(input.p1)
	verdict_header_match[7] != expected_p1
	msg := sprintf("verdict_comment header P1=%s does not match receipt p1=%s", [verdict_header_match[7], expected_p1])
}
