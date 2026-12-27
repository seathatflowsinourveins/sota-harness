package sota.review_test

import rego.v1

import data.sota.review

head_sha := "3d3c42e5aac5ba805825da76410c181273ba90b1"

base_sha := "a3b87d4b519e1111111111111111111111111111"

other_sha := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

valid_input := {
	"head": head_sha,
	"sensor_head": head_sha,
	"reviewed_head": head_sha,
	"base": base_sha,
	"reviewed_base": base_sha,
	"authors": ["claude-opus-5-6"],
	"reviewer": "gpt-6.3-astra",
	"reviewer_effort": "high",
	"read_only": true,
	"cold_start": true,
	"blind": true,
	"linux_ci_passed": true,
	"macos_ci_passed": true,
	"local_sensors_passed": true,
	"fix_rounds": 0,
	"p0": 0,
	"p1": 0,
	"verdict_comment": "Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0\n\nVerified read-only on fresh checkout.",
}

denied_only_for(fields, msgs) if {
	bad := object.union(valid_input, fields)
	not review.allow with input as bad
	review.deny == msgs with input as bad
}

allowed_with(fields) if {
	good := object.union(valid_input, fields)
	review.allow with input as good
	count(review.deny) == 0 with input as good
}

test_valid_baseline_allowed if {
	review.allow with input as valid_input
	count(review.deny) == 0 with input as valid_input
	review.effective_fix_rounds == 0 with input as valid_input
}

test_valid_cross_family_pairs_and_effort_levels_allowed if {
	allowed_with({
		"authors": ["gpt-6.3-astra"],
		"reviewer": "claude-opus-5-6",
		"reviewer_effort": "xhigh",
		"verdict_comment": "Reviewer: anthropic claude-opus-5-6 xhigh | Author: openai gpt-6.3-astra | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0",
	})
	allowed_with({
		"authors": ["gpt-6.3-astra", "claude-sonnet-5-6"],
		"reviewer": "gemini-4-neon",
		"reviewer_effort": "xhigh",
		"verdict_comment": "Reviewer: Google gemini-4-neon xhigh | Author: OpenAI gpt-6.3-astra, Anthropic claude-sonnet-5-6 | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0\n\nP2=1: minor nit.",
	})
	allowed_with({
		"authors": ["gemini-helium", "gemini-4-hydrogen"],
		"reviewer": "claude-sonnet-5-6",
		"reviewer_effort": "high",
		"verdict_comment": "Reviewer: Anthropic claude-sonnet-5-6 high | Author: Google gemini-helium + Google gemini-4-hydrogen | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0",
	})
	allowed_with({
		"authors": ["claude-opus-5-6"],
		"reviewer": "gemini-4-carbon",
		"reviewer_effort": "high",
		"same_family_waiver_permitted": false,
		"verdict_comment": "Reviewer: google gemini-4-carbon high | Author: anthropic claude-opus-5-6 | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0\r\nNotes.",
	})
}

test_non_object_empty_and_unknown_keys_denied if {
	not review.allow
	not review.allow with input as null
	not review.allow with input as []
	not review.allow with input as "receipt"
	not review.allow with input as 42
	not review.allow with input as {}
	review.deny == {"review receipt input must be a JSON object"} with input as []
	review.deny == {"review receipt input must be a JSON object"} with input as null
	count(review.deny) > 0 with input as {}
	denied_only_for({"unexpected_key": "value"}, {
		"unknown top-level receipt field forbidden: \"unexpected_key\"",
	})
	denied_only_for({"waiver": true, "extra": 1}, {
		"unknown top-level receipt field forbidden: \"waiver\"",
		"unknown top-level receipt field forbidden: \"extra\"",
	})
}

test_sha_mismatch_and_invalid_format_denied if {
	denied_only_for({"base": other_sha}, {
		sprintf("stale base rejected: base SHA (%s) must equal reviewed_base SHA (%s)", [other_sha, base_sha]),
	})
	denied_only_for({"reviewed_base": other_sha}, {
		sprintf("stale base rejected: base SHA (%s) must equal reviewed_base SHA (%s)", [base_sha, other_sha]),
	})
	denied_only_for({"sensor_head": other_sha}, {
		sprintf("head SHA (%s) must equal sensor_head SHA (%s)", [head_sha, other_sha]),
	})
	denied_only_for({"reviewed_head": other_sha}, {
		sprintf("head SHA (%s) must equal reviewed_head SHA (%s)", [head_sha, other_sha]),
	})
	denied_only_for({"base": head_sha, "reviewed_base": head_sha}, {
		"head SHA must differ from base SHA (empty diff cannot satisfy review gate)",
	})
	every bad_sha in [
		"",
		"3d3c42e5aac5ba805825da76410c181273ba90b",
		"3d3c42e5aac5ba805825da76410c181273ba90b10",
		"3D3C42E5AAC5BA805825DA76410C181273BA90B1",
		"3d3c42e5aac5ba805825da76410c181273ba90b1\n",
		"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
	] {
		denied_only_for({"reviewed_base": bad_sha}, {
			sprintf("field reviewed_base must be a lowercase 40-character hex SHA, got %q", [bad_sha]),
		})
	}
}

test_missing_required_fields_denied if {
	every field in ["head", "sensor_head", "reviewed_head", "base", "reviewed_base"] {
		bad := object.remove(valid_input, [field])
		not review.allow with input as bad
		sprintf("missing required 40-hex SHA string field: %s", [field]) in review.deny with input as bad
	}
	every field in ["read_only", "cold_start", "blind", "linux_ci_passed", "macos_ci_passed", "local_sensors_passed"] {
		bad := object.remove(valid_input, [field])
		not review.allow with input as bad
		review.deny == {sprintf("missing required boolean field: %s", [field])} with input as bad
	}
	every field in ["p0", "p1", "fix_rounds"] {
		bad := object.remove(valid_input, [field])
		not review.allow with input as bad
		sprintf("missing required integer field: %s", [field]) in review.deny with input as bad
	}
}

test_collapsed_sensors_passed_cannot_substitute_ci_booleans if {
	bad := object.union(
		object.remove(valid_input, ["linux_ci_passed", "macos_ci_passed", "local_sensors_passed"]),
		{"sensors_passed": true},
	)
	not review.allow with input as bad
	review.deny == {
		"unknown top-level receipt field forbidden: \"sensors_passed\"",
		"missing required boolean field: linux_ci_passed",
		"missing required boolean field: macos_ci_passed",
		"missing required boolean field: local_sensors_passed",
	} with input as bad
}

test_false_gate_booleans_denied if {
	every field in ["read_only", "cold_start", "blind", "linux_ci_passed", "macos_ci_passed", "local_sensors_passed"] {
		denied_only_for({field: false}, {sprintf("required review gate condition must be true: %s", [field])})
		denied_only_for({field: "true"}, {sprintf("missing required boolean field: %s", [field])})
	}
}

test_same_family_and_multi_author_and_waiver_denied if {
	denied_only_for(
		{
			"authors": ["claude-opus-5-6"],
			"reviewer": "claude-sonnet-5-6",
			"verdict_comment": "Reviewer: Anthropic claude-sonnet-5-6 high | Author: Anthropic claude-opus-5-6 | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0",
		},
		{
			"opposite-family review required: reviewer claude-sonnet-5-6 (anthropic) shares family with author claude-opus-5-6 (anthropic); same_family_waiver_permitted is false",
		},
	)
	denied_only_for(
		{
			"authors": ["claude-opus-5-6", "gpt-6.3-astra"],
			"reviewer": "gpt-6.3-astra",
			"verdict_comment": "Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6, OpenAI gpt-6.3-astra | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0",
		},
		{
			"opposite-family review required: reviewer gpt-6.3-astra (openai) shares family with author gpt-6.3-astra (openai); same_family_waiver_permitted is false",
		},
	)

	# All three families authored -> no Frontier Triad reviewer can be opposite-family.
	denied_only_for(
		{
			"authors": ["claude-opus-5-6", "gpt-6.3-astra", "gemini-4-neon"],
			"reviewer": "gemini-4-carbon",
			"verdict_comment": "Reviewer: Google gemini-4-carbon high | Author: Anthropic claude-opus-5-6, OpenAI gpt-6.3-astra, Google gemini-4-neon | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0",
		},
		{
			"opposite-family review required: reviewer gemini-4-carbon (google) shares family with author gemini-4-neon (google); same_family_waiver_permitted is false",
		},
	)

	# Same-family waiver attempt is always denied (including null).
	denied_only_for({"same_family_waiver_permitted": true}, {
		"same_family_waiver_permitted must be false (same-family waivers are forbidden by REVIEW.md)",
	})
	denied_only_for({"same_family_waiver_permitted": null}, {
		"same_family_waiver_permitted must be false (same-family waivers are forbidden by REVIEW.md)",
	})
}

test_gemini_helium_and_unlisted_models_denied_as_reviewer if {
	denied_only_for(
		{
			"reviewer": "gemini-helium",
			"verdict_comment": "Reviewer: Google gemini-helium high | Author: Anthropic claude-opus-5-6 | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0",
		},
		{
			"reviewer model \"gemini-helium\" is approved for focused executor tasks only and cannot act as reviewer",
		},
	)
	bad_embed := object.union(valid_input, {
		"reviewer": "embeddinggemma-2:740m",
		"verdict_comment": "Reviewer: Google embeddinggemma-2:740m high | Author: Anthropic claude-opus-5-6 | Head: 3d3c42e5aac5ba805825da76410c181273ba90b1 | P0=0 P1=0",
	})
	not review.allow with input as bad_embed
	"reviewer model \"embeddinggemma-2:740m\" is outside the approved Frontier Triad reviewer allowlist" in review.deny with input as bad_embed

	bad_author := object.union(valid_input, {"authors": ["unknown-model-x"]})
	not review.allow with input as bad_author
	"author model \"unknown-model-x\" is outside the approved Frontier Triad allowlist" in review.deny with input as bad_author
}

test_reviewer_effort_enforced if {
	every effort in ["low", "medium", "max", "HIGH", ""] {
		bad := object.union(valid_input, {
			"reviewer_effort": effort,
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra %s | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=0", [effort, head_sha]),
		})
		not review.allow with input as bad
		sprintf("reviewer_effort must be one of high or xhigh, got %q", [effort]) in review.deny with input as bad
	}
}

test_verdict_comment_presence_and_header_validation if {
	denied_only_for({"verdict_comment": ""}, {
		"verdict_comment must be a non-empty PR comment starting with the REVIEW.md verdict header",
	})
	denied_only_for({"verdict_comment": "   \n"}, {
		"verdict_comment must be a non-empty PR comment starting with the REVIEW.md verdict header",
	})
	denied_only_for({"verdict_comment": "Looks good to me!"}, {
		"verdict_comment must start with REVIEW.md header: Reviewer: <family> <model slug> <effort> | Author: <every author family and model slug> | Head: <full SHA> | P0=<n> P1=<n>",
	})

	# Header must be on the first line with no leading text or space.
	denied_only_for(
		{
			"verdict_comment": sprintf("Summary:\nReviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=0", [head_sha]),
		},
		{
			"verdict_comment must start with REVIEW.md header: Reviewer: <family> <model slug> <effort> | Author: <every author family and model slug> | Head: <full SHA> | P0=<n> P1=<n>",
		},
	)

	# Exact REVIEW.md:13 line 1 forbids trailing P2=<n> on the first line.
	denied_only_for(
		{
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=0 P2=1", [head_sha]),
		},
		{
			"verdict_comment must start with REVIEW.md header: Reviewer: <family> <model slug> <effort> | Author: <every author family and model slug> | Head: <full SHA> | P0=<n> P1=<n>",
		},
	)

	# Wrong head SHA in header.
	denied_only_for(
		{
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=0", [other_sha]),
		},
		{
			sprintf("verdict_comment header Head SHA %s does not match receipt head SHA %s", [other_sha, head_sha]),
		},
	)

	# Wrong reviewer family in header.
	denied_only_for(
		{
			"verdict_comment": sprintf("Reviewer: Anthropic gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=0", [head_sha]),
		},
		{
			"verdict_comment header reviewer family \"Anthropic\" does not match canonical family \"openai\" for gpt-6.3-astra",
		},
	)

	# Extra undisclosed author in header.
	denied_only_for(
		{
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6, OpenAI gpt-6.3-astra | Head: %s | P0=0 P1=0", [head_sha]),
		},
		{
			"verdict_comment header author models {\"claude-opus-5-6\", \"gpt-6.3-astra\"} do not match receipt authors {\"claude-opus-5-6\"}",
		},
	)

	# Mismatched P1 in header vs receipt.
	denied_only_for(
		{
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=1", [head_sha]),
		},
		{
			"verdict_comment header P1=1 does not match receipt p1=0",
		},
	)

	# Trailing digit spoofing on P1.
	denied_only_for(
		{
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=01", [head_sha]),
		},
		{
			"verdict_comment must start with REVIEW.md header: Reviewer: <family> <model slug> <effort> | Author: <every author family and model slug> | Head: <full SHA> | P0=<n> P1=<n>",
		},
	)
}

test_blocking_findings_and_fix_round_limits_denied if {
	denied_only_for(
		{
			"p0": 1,
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=1 P1=0", [head_sha]),
		},
		{"blocking P0 findings must be 0, got 1"},
	)
	denied_only_for(
		{
			"p1": 1,
			"verdict_comment": sprintf("Reviewer: OpenAI gpt-6.3-astra high | Author: Anthropic claude-opus-5-6 | Head: %s | P0=0 P1=1", [head_sha]),
		},
		{"blocking P1 findings must be 0, got 1"},
	)
	allowed_with({"fix_rounds": 1})
	allowed_with({"fix_rounds": 2})
	denied_only_for({"fix_rounds": 3}, {"fix_rounds (3) exceeds max_fix_rounds (2) circuit breaker"})
}

test_strict_json_integers_reject_floats_exponents_negatives_and_non_numbers if {
	# Raw JSON unmarshaling ensures float tokens like 0.0, 1.0, 1.5, 1e0 are preserved and rejected,
	# even when another field in the same receipt holds integer 0 or 1.
	bad_p0_float := object.union(valid_input, json.unmarshal(`{"p0": 0.0}`))
	not review.allow with input as bad_p0_float
	review.deny == {"field p0 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got 0.0"} with input as bad_p0_float

	bad_p1_float := object.union(valid_input, json.unmarshal(`{"p1": 0.0}`))
	not review.allow with input as bad_p1_float
	review.deny == {"field p1 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got 0.0"} with input as bad_p1_float

	bad_rounds_1_0 := object.union(valid_input, json.unmarshal(`{"fix_rounds": 1.0}`))
	not review.allow with input as bad_rounds_1_0
	review.deny == {"field fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got 1.0"} with input as bad_rounds_1_0

	bad_rounds_1_5 := object.union(valid_input, json.unmarshal(`{"fix_rounds": 1.5}`))
	not review.allow with input as bad_rounds_1_5
	review.deny == {"field fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got 1.5"} with input as bad_rounds_1_5

	bad_rounds_sci := object.union(valid_input, json.unmarshal(`{"fix_rounds": 1e0}`))
	not review.allow with input as bad_rounds_sci
	review.deny == {"field fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got 1e0"} with input as bad_rounds_sci

	bad_neg_zero := object.union(valid_input, json.unmarshal(`{"p0": -0}`))
	not review.allow with input as bad_neg_zero
	review.deny == {"field p0 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got -0"} with input as bad_neg_zero

	denied_only_for({"fix_rounds": -1}, {
		"field fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got -1",
	})
	denied_only_for({"fix_rounds": "0"}, {
		"field fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got \"0\"",
	})
	denied_only_for({"fix_rounds": false}, {
		"field fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got false",
	})
}

test_replacement_pr_inheritance_blockers_and_design_removal_reset if {
	# Inherited 1 + current 1 = 2 <= 2 with 0 inherited blockers -> allowed.
	allowed_with({
		"replaces_pr": 42,
		"inherited_fix_rounds": 1,
		"inherited_open_p0": 0,
		"inherited_open_p1": 0,
		"fix_rounds": 1,
		"design_removed_verified_by_first_reviewer": false,
	})
	review.effective_fix_rounds == 2 with input as object.union(valid_input, {
		"replaces_pr": 42,
		"inherited_fix_rounds": 1,
		"inherited_open_p0": 0,
		"inherited_open_p1": 0,
		"fix_rounds": 1,
	})

	# Inherited open P0 or P1 findings block merge unless design removal is verified (REVIEW.md:15).
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 1,
			"inherited_open_p0": 1,
			"inherited_open_p1": 0,
			"fix_rounds": 0,
			"design_removed_verified_by_first_reviewer": false,
		},
		{
			"replacement PR inherits 1 unresolved P0 finding(s); must be 0 unless design_removed_verified_by_first_reviewer is true",
		},
	)
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 1,
			"inherited_open_p0": 0,
			"inherited_open_p1": 1,
			"fix_rounds": 0,
			"design_removed_verified_by_first_reviewer": false,
		},
		{
			"replacement PR inherits 1 unresolved P1 finding(s); must be 0 unless design_removed_verified_by_first_reviewer is true",
		},
	)

	# Inherited 1 + current 2 = 3 > 2 -> denied without design removal.
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 1,
			"inherited_open_p0": 0,
			"inherited_open_p1": 0,
			"fix_rounds": 2,
			"design_removed_verified_by_first_reviewer": false,
		},
		{
			"effective fix_rounds (1 inherited + 2 current = 3) exceeds max_fix_rounds (2) circuit breaker",
		},
	)

	# Inherited 2 (exhausted budget) -> denied even with fix_rounds: 0 unless design removed.
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 2,
			"inherited_open_p0": 0,
			"inherited_open_p1": 0,
			"fix_rounds": 0,
			"design_removed_verified_by_first_reviewer": false,
		},
		{
			"replacement PR inherits exhausted fix-round budget (2 >= 2); work must stop for owner decision unless design_removed_verified_by_first_reviewer is true",
		},
	)

	# Design removal verified by first reviewer resets inherited blockers & fix rounds (REVIEW.md:15).
	allowed_with({
		"replaces_pr": 42,
		"inherited_fix_rounds": 2,
		"inherited_open_p0": 1,
		"inherited_open_p1": 2,
		"fix_rounds": 0,
		"design_removed_verified_by_first_reviewer": true,
	})
	allowed_with({
		"replaces_pr": 42,
		"inherited_fix_rounds": 2,
		"inherited_open_p0": 1,
		"inherited_open_p1": 1,
		"fix_rounds": 2,
		"design_removed_verified_by_first_reviewer": true,
	})
	review.effective_fix_rounds == 1 with input as object.union(valid_input, {
		"replaces_pr": 42,
		"inherited_fix_rounds": 2,
		"inherited_open_p0": 1,
		"inherited_open_p1": 1,
		"fix_rounds": 1,
		"design_removed_verified_by_first_reviewer": true,
	})

	# Even after design-removal reset, exceeding 2 current rounds is denied.
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 2,
			"inherited_open_p0": 1,
			"inherited_open_p1": 1,
			"fix_rounds": 3,
			"design_removed_verified_by_first_reviewer": true,
		},
		{
			"fix_rounds (3) after design-removal reset exceeds max_fix_rounds (2) circuit breaker",
		},
	)

	# Missing required inherited fields on replacement PR are denied fail-closed.
	denied_only_for({"replaces_pr": 42}, {
		"replacement PR (replaces_pr set) requires strict non-negative integer field: inherited_fix_rounds",
		"replacement PR (replaces_pr set) requires strict non-negative integer field: inherited_open_p0",
		"replacement PR (replaces_pr set) requires strict non-negative integer field: inherited_open_p1",
	})
	denied_only_for({"replaces_pr": 42, "inherited_fix_rounds": 1}, {
		"replacement PR (replaces_pr set) requires strict non-negative integer field: inherited_open_p0",
		"replacement PR (replaces_pr set) requires strict non-negative integer field: inherited_open_p1",
	})
}

test_replacement_pr_nulls_and_orphan_fields_denied if {
	# Explicit null on replaces_pr alone or with all replacement fields is denied.
	denied_only_for(
		{
			"replaces_pr": null,
			"inherited_fix_rounds": 0,
			"inherited_open_p0": 0,
			"inherited_open_p1": 0,
		},
		{
			"field replaces_pr must be a strict positive JSON integer PR number, got null",
		},
	)
	denied_only_for(
		{
			"replaces_pr": null,
			"inherited_fix_rounds": null,
			"inherited_open_p0": null,
			"inherited_open_p1": null,
			"design_removed_verified_by_first_reviewer": null,
		},
		{
			"field replaces_pr must be a strict positive JSON integer PR number, got null",
			"field inherited_fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got null",
			"field inherited_open_p0 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got null",
			"field inherited_open_p1 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got null",
			"field design_removed_verified_by_first_reviewer must be a boolean, got null",
		},
	)

	# Explicit null on each individual replacement-only field when replaces_pr is set.
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": null,
			"inherited_open_p0": 0,
			"inherited_open_p1": 0,
		},
		{
			"field inherited_fix_rounds must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got null",
		},
	)
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 1,
			"inherited_open_p0": null,
			"inherited_open_p1": 0,
		},
		{
			"field inherited_open_p0 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got null",
		},
	)
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 1,
			"inherited_open_p0": 0,
			"inherited_open_p1": null,
		},
		{
			"field inherited_open_p1 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got null",
		},
	)
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 1,
			"inherited_open_p0": 0,
			"inherited_open_p1": 0,
			"design_removed_verified_by_first_reviewer": null,
		},
		{
			"field design_removed_verified_by_first_reviewer must be a boolean, got null",
		},
	)

	# Any replacement-only field (null, 0, false, true, or positive) is forbidden when replaces_pr is absent.
	every field in ["inherited_fix_rounds", "inherited_open_p0", "inherited_open_p1", "design_removed_verified_by_first_reviewer"] {
		denied_only_for({field: null}, {
			sprintf("replacement-PR field %q is forbidden unless replaces_pr is set", [field]),
		})
	}
	denied_only_for({"inherited_fix_rounds": 0}, {
		"replacement-PR field \"inherited_fix_rounds\" is forbidden unless replaces_pr is set",
	})
	denied_only_for({"inherited_open_p0": 0}, {
		"replacement-PR field \"inherited_open_p0\" is forbidden unless replaces_pr is set",
	})
	denied_only_for({"inherited_open_p1": 0}, {
		"replacement-PR field \"inherited_open_p1\" is forbidden unless replaces_pr is set",
	})
	denied_only_for({"design_removed_verified_by_first_reviewer": false}, {
		"replacement-PR field \"design_removed_verified_by_first_reviewer\" is forbidden unless replaces_pr is set",
	})
	denied_only_for({"design_removed_verified_by_first_reviewer": true}, {
		"replacement-PR field \"design_removed_verified_by_first_reviewer\" is forbidden unless replaces_pr is set",
	})

	# Bad types/values on replacement-PR fields.
	denied_only_for(
		{
			"replaces_pr": 0,
			"inherited_fix_rounds": 0,
			"inherited_open_p0": 0,
			"inherited_open_p1": 0,
		},
		{
			"field replaces_pr must be a strict positive JSON integer PR number, got 0",
		},
	)
	denied_only_for(
		{
			"replaces_pr": 42,
			"inherited_fix_rounds": 1,
			"inherited_open_p0": 0,
			"inherited_open_p1": 0,
			"design_removed_verified_by_first_reviewer": "true",
		},
		{
			"field design_removed_verified_by_first_reviewer must be a boolean, got \"true\"",
		},
	)
	bad_repl_float := object.union(valid_input, json.unmarshal(`{"replaces_pr": 42.0, "inherited_fix_rounds": 1, "inherited_open_p0": 0, "inherited_open_p1": 0}`))
	not review.allow with input as bad_repl_float
	review.deny == {"field replaces_pr must be a strict positive JSON integer PR number, got 42.0"} with input as bad_repl_float

	bad_inh_p1_float := object.union(valid_input, json.unmarshal(`{"replaces_pr": 42, "inherited_fix_rounds": 1, "inherited_open_p0": 0, "inherited_open_p1": 0.0}`))
	not review.allow with input as bad_inh_p1_float
	review.deny == {"field inherited_open_p1 must be a strict non-negative JSON integer (no floats, negatives, or non-numbers), got 0.0"} with input as bad_inh_p1_float
}
