"""Public acceptance tests for the RADIUS CoA exercise."""

from __future__ import annotations

import pytest

from coapush import (
    STAGES,
    backoff_schedule,
    build_reply,
    enforce_change,
    match_session,
    parse_request,
    profile,
    run_coa,
    validate_request,
)

AUTH = "a" * 32
POLICY = {"retries": 3, "timeout": 5}
SESSIONS = {
    "sess-1": {
        "nas_ip": "192.0.2.10",
        "user": "alice",
        "framed_ip": "10.0.0.5",
        "state": "active",
    },
    "sess-2": {
        "nas_ip": "192.0.2.11",
        "user": "bob",
        "framed_ip": "10.0.0.6",
        "state": "closed",
    },
}


def coa_attrs():
    return [
        {"type": 1, "value": "alice"},
        {"type": 4, "value": "192.0.2.10"},
        {"type": 8, "value": "10.0.0.9"},
        {"type": 44, "value": "sess-1"},
        {"type": 33, "value": "p1"},
        {"type": 33, "value": "p2"},
    ]


def disconnect_attrs():
    return [
        {"type": 1, "value": "alice"},
        {"type": 4, "value": "192.0.2.10"},
        {"type": 44, "value": "sess-1"},
    ]


def request(code=43, identifier=7, attributes=None, authenticator=AUTH):
    return {
        "code": code,
        "identifier": identifier,
        "authenticator": authenticator,
        "attributes": coa_attrs() if attributes is None else attributes,
    }


def test_vocabulary_and_packet_limits():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["attributes"] == [1, 4, 8, 33, 44]
    assert front["max_proxy"] == 4
    assert parse_request(request())["stages"] == ["parse"]

    with pytest.raises(ValueError):
        parse_request(request(code=41))
    with pytest.raises(ValueError):
        parse_request(request(identifier=256))
    with pytest.raises(ValueError):
        parse_request(request(attributes=[]))
    with pytest.raises(ValueError):
        parse_request(request(attributes=coa_attrs()[:1] + [{"type": 99, "value": "x"}]))


def test_authenticator_is_32_lower_hex():
    with pytest.raises(ValueError):
        parse_request(request(authenticator="a" * 30))
    with pytest.raises(ValueError):
        parse_request(request(authenticator="a" * 31))
    with pytest.raises(ValueError):
        parse_request(request(authenticator="A" * 32))
    with pytest.raises(ValueError):
        parse_request(request(authenticator="g" * 32))
    assert parse_request(request(authenticator="f" * 32))["state"] == "parsed"


def test_coa_requires_change_attribute():
    missing = [{"type": 1, "value": "alice"}, {"type": 44, "value": "sess-1"}]
    out = validate_request(parse_request(request(attributes=missing)))
    assert out["state"] == "rejected" and out["stage"] == "validate"
    assert out["reason"] == "change_missing"
    assert out["stages"] == ["parse", "validate"]
    assert out["response"] is None and out["audit"] == []


def test_disconnect_rejects_change_attribute():
    extra = disconnect_attrs() + [{"type": 8, "value": "10.0.0.9"}]
    out = run_coa(request(code=40, attributes=extra), SESSIONS, POLICY)
    assert out["state"] == "rejected" and out["stage"] == "validate"
    assert out["reason"] == "change_not_allowed"
    assert out["stages"] == ["parse", "validate"]


def test_accept_reply_echoes_proxy_in_order():
    out = run_coa(request(), SESSIONS, POLICY)
    assert out["state"] == "replied" and out["stages"] == list(STAGES)
    assert out["response"]["code"] == 44 and out["response"]["identifier"] == 7
    assert [item["value"] for item in out["response"]["attributes"]] == ["p1", "p2"]
    assert len(out["response"]["authenticator"]) == 32
    assert out["session_after"]["framed_ip"] == "10.0.0.9"
    assert out["audit"][0]["result"] == "ack"
    assert backoff_schedule(POLICY) == [5, 10, 20]