"""Checks shared with the Linux observability tests."""

import json
from typing import Any

import pytest

type Answer = dict[str, Any]


def field(answer: Answer, *path: str | int) -> Any:
    """An absent field or frame is null. A wrong container type is a bad response."""
    value: Any = answer
    for key in path:
        if value is None:
            return None
        if isinstance(key, str):
            assert isinstance(value, dict), (path, answer)
            value = value.get(key)
        else:
            assert isinstance(value, list), (path, answer)
            value = value[key] if key < len(value) else None
    return value


def check_publishers(services: list[Answer]) -> None:
    ports = []
    for service in services:
        publishers = service.get("Publishers")
        if publishers is None:
            continue
        assert isinstance(publishers, list), service
        for port in publishers:
            assert isinstance(port, dict), service
            number = port.get("PublishedPort")
            if number is not None:
                assert type(number) is int, port
                if number > 0:
                    ports.append(port)
    assert len(ports) == 4 and all(p.get("URL") == "127.0.0.1" for p in ports), services


def _check_attributes(span: Answer, expected: dict[str, tuple[str, str | float]]) -> None:
    attributes = span.get("attributes")
    assert isinstance(attributes, list) and all(isinstance(a, dict) for a in attributes), span
    for key, (kind, want) in expected.items():
        values = [field(a, "value", kind) for a in attributes if a.get("key") == key]
        if kind == "int_value":
            values = [str(value) for value in values]
        assert want in values, (key, kind, want, attributes)


def check_smoke_trace(answer: Answer) -> None:
    assert field(answer, "trace", "trace_info", "state") == "OK", answer
    span = field(answer, "trace", "spans", 0)
    assert isinstance(span, dict), answer
    _check_attributes(
        span,
        {
            "agw.ai.usage.cost.total": ("string_value", "0.0025"),
            "agw.ai.time_to_first_token": ("double_value", 0.125),
        },
    )


def check_error_trace(answer: Answer) -> None:
    assert "SENTINEL_SECRET_" not in json.dumps(answer), answer
    assert field(answer, "trace", "trace_info", "state") == "ERROR", answer
    spans = field(answer, "trace", "spans")
    assert isinstance(spans, list) and len(spans) == 1, answer
    span = spans[0]
    assert field(span, "name") == "ci-error", span
    assert field(span, "status", "message") in (None, ""), span
    assert field(span, "trace_state") in (None, ""), span
    events = span.get("events")
    assert isinstance(events, list) and len(events) == 1, span
    assert field(span, "events", 0, "name") == "redacted", events
    assert field(span, "events", 0, "attributes") in (None, [], {}), events
    _check_attributes(
        span,
        {
            "service.name": ("string_value", "claude-code"),
            "gen_ai.request.model": ("string_value", "gemini-4-hydrogen"),
            "gen_ai.usage.reasoning_tokens": ("int_value", "128"),
            "agw.ai.usage.cost.total": ("double_value", 0.0025),
            "http.response.status_code": ("int_value", "200"),
            "client.address": ("string_value", "127.0.0.1"),
        },
    )


def check_dashboard(answer: Answer, expected: Answer) -> None:
    assert field(answer, "meta", "provisioned") is True, answer
    assert field(answer, "meta", "canSave") is False, answer
    assert field(answer, "dashboard", "editable") is False, answer
    actual = {k: v for k, v in answer["dashboard"].items() if k not in ("id", "version")}
    # JSON distinguishes booleans from numbers even where Python compares them equal.
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), actual


def check_panel(answer: Answer, refs: list[str]) -> None:
    def check_keys(value: object) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                assert not key.startswith("error"), (key, value)
                check_keys(child)
        elif isinstance(value, list):
            for child in value:
                check_keys(child)

    results = answer.get("results")
    assert isinstance(results, dict) and sorted(results) == refs, answer
    check_keys(answer)


def panel_values(answer: Answer) -> Any:
    return field(answer, "results", "A", "frames", 0, "data", "values")


def check_visitor(answer: Answer, *, connected: bool) -> None:
    assert (panel_values(answer) == [["grafana_ro"]]) is connected, answer


def check_panel_values(answers: list[Answer], version: str) -> None:
    panels = [panel_values(answer) for answer in answers]
    assert len(panels) == 4, panels
    assert panels[0] == [["grafana_ro"], ["on"]], panels
    assert panels[1] == [[version]], panels
    stats = panels[2]
    assert isinstance(stats, list) and len(stats) == 2, stats
    for column in stats:
        assert isinstance(column, list) and len(column) == 1, stats
        number = column[0]
        assert type(number) in (int, float) and number > 0 and number.is_integer(), stats
    assert panels[3] == [], panels


def check_truncated(answer: Answer, rows: int) -> None:
    column = field(answer, "results", "A", "frames", 0, "data", "values", 0)
    notices = field(answer, "results", "A", "frames", 0, "schema", "meta", "notices")
    assert isinstance(column, list), answer
    assert len(column) == rows, (len(column), rows)
    assert isinstance(notices, list) and len(notices) == 1, ("notices", notices)


def test_ci_refuses_wrong_dashboard_panel_values() -> None:
    def check(panels: list[Any]) -> None:
        answers = [{"results": {"A": {"frames": [{"data": {"values": v}}]}}} for v in panels]
        check_panel_values(answers, "18.7")

    # Grafana sends a bigint as a JSON integer, and no rows as an empty list.
    good: list[Any] = [[["grafana_ro"], ["on"]], [["18.7"]], [[8000000], [1]], []]
    check(good)
    with pytest.raises(AssertionError):
        check(good[:3])
    for panel, values in (
        (0, [["postgres"], ["on"]]),
        (0, [["grafana_ro"], ["off"]]),
        (0, [["grafana_ro"], [True]]),
        (1, [["18.6"]]),
        (1, [[18.7]]),
        (2, [["0"], ["not a number"]]),
        (2, [["8000000"], ["1"]]),
        (2, [[8000000], ["1"]]),
        (2, [["1.5"]]),
        (2, [[1.5], [1]]),
        (2, [[0], [1]]),
        (2, [[8000000], [-1]]),
        (2, [[None], [1]]),
        (2, [[True], [1]]),
        (2, [[[1]], [1]]),
        (2, [[8000000, 1], [1]]),
        (2, [[8000000], []]),
        (2, [[8000000]]),
        (2, [[8000000], [1], [1]]),
        (2, [8000000, 1]),
        (2, []),
        (2, None),
        (3, [["l10"], ["t"], [0]]),
        (3, None),
    ):
        with pytest.raises(AssertionError):
            check([*good[:panel], values, *good[panel + 1 :]])


def test_visitor_must_lose_access_when_the_password_is_wrong() -> None:
    success = {"results": {"A": {"frames": [{"data": {"values": [["grafana_ro"]]}}]}}}
    failure = {"results": {"A": {"error": "access denied", "frames": []}}}
    check_visitor(success, connected=True)
    check_visitor(failure, connected=False)
    with pytest.raises(AssertionError):
        check_visitor(success, connected=False)
    with pytest.raises(AssertionError):
        check_visitor(failure, connected=True)


@pytest.mark.parametrize("rows", [10_000, 11])
def test_truncation_needs_the_exact_row_count_and_one_notice(rows: int) -> None:
    def answer(count: int, notices: int) -> Answer:
        frame = {"data": {"values": [[1] * count]}, "schema": {"meta": {"notices": [{}] * notices}}}
        return {"results": {"A": {"frames": [frame]}}}

    check_truncated(answer(rows, 1), rows)
    for count, notices in ((rows - 1, 1), (rows + 1, 1), (rows, 0), (rows, 2)):
        with pytest.raises(AssertionError):
            check_truncated(answer(count, notices), rows)


def test_panel_needs_the_requested_results_without_nested_errors() -> None:
    check_panel({"results": {"A": {}}}, ["A"])
    for result in ({"B": {}}, {"A": {}, "B": {}}, {"A": {"frames": [{"errorSource": ""}]}}):
        with pytest.raises(AssertionError):
            check_panel({"results": result}, ["A"])


def test_dashboard_allows_only_the_server_id_and_version_to_change() -> None:
    expected = {"editable": False, "panels": [{"id": 1}]}
    meta = {"provisioned": True, "canSave": False}
    served = dict(expected, id=3, version=1)
    check_dashboard({"meta": meta, "dashboard": served}, expected)
    for change in ({"editable": 0}, {"panels": [{"id": True}]}, {"extra": 1}):
        with pytest.raises(AssertionError):
            check_dashboard({"meta": meta, "dashboard": served | change}, expected)
    for flag in ({"provisioned": False}, {"canSave": True}):
        with pytest.raises(AssertionError):
            check_dashboard({"meta": meta | flag, "dashboard": served}, expected)


def test_published_ports_must_all_be_local() -> None:
    port = {"URL": "127.0.0.1", "PublishedPort": 3000}
    check_publishers([{"Publishers": [port] * 4}, {"Publishers": None}])
    for ports in ([port] * 3, [port] * 5, [port] * 3 + [port | {"URL": "example.org"}]):
        with pytest.raises(AssertionError):
            check_publishers([{"Publishers": ports}])


def test_trace_cost_must_remain_a_decimal_string() -> None:
    cost = {"key": "agw.ai.usage.cost.total", "value": {"string_value": "0.0025"}}
    latency = {"key": "agw.ai.time_to_first_token", "value": {"double_value": 0.125}}
    span = {"attributes": [cost, latency]}
    answer = {"trace": {"trace_info": {"state": "OK"}, "spans": [span]}}
    check_smoke_trace(answer)
    cost["value"] = {"double_value": 0.0025}
    with pytest.raises(AssertionError):
        check_smoke_trace(answer)


def test_error_trace_must_keep_safe_attributes_and_remove_secrets_everywhere() -> None:
    span: Answer = {
        "name": "ci-error",
        "events": [{"name": "redacted"}],
        "attributes": [
            {"key": "service.name", "value": {"string_value": "claude-code"}},
            {"key": "gen_ai.request.model", "value": {"string_value": "gemini-4-hydrogen"}},
            {"key": "gen_ai.usage.reasoning_tokens", "value": {"int_value": "128"}},
            {"key": "agw.ai.usage.cost.total", "value": {"double_value": 0.0025}},
            {"key": "http.response.status_code", "value": {"int_value": 200}},
            {"key": "client.address", "value": {"string_value": "127.0.0.1"}},
        ],
    }
    trace = {"trace_info": {"state": "ERROR"}, "spans": [span]}
    check_error_trace({"trace": trace})
    with pytest.raises(AssertionError):
        check_error_trace({"trace": trace, "other": ["SENTINEL_SECRET_RES"]})
    for change in (
        {"status": {"message": "leak"}},
        {"trace_state": "leak"},
        {"events": [{"name": "redacted", "attributes": [{}]}]},
        {"events": [{"name": "exception"}]},
        {"attributes": span["attributes"][:-1]},
    ):
        with pytest.raises(AssertionError):
            check_error_trace({"trace": trace | {"spans": [span | change]}})
