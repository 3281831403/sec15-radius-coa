"""RADIUS CoA and Disconnect: packet checks, session lookup, enforcement, reply."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid coa request"
STAGES = ("parse", "validate", "match", "enforce", "reply")
CODES = (40, 43)
ATTRS = (1, 4, 8, 33, 44)
SINGLETONS = (1, 4, 8, 44)
SESSION_KEYS = ("nas_ip", "user", "framed_ip", "state")
MAX_ATTRS = 8
MAX_PROXY = 4
PACKET_KEYS = ("code", "identifier", "authenticator", "attributes")
HEX32 = re.compile(r"^[0-9a-f]{32}\Z")
PLAIN = re.compile(r"^[\x20-\x7e]{1,64}\Z")
CAUSES = {
    "session_unknown": 401,
    "nas_mismatch": 401,
    "user_mismatch": 401,
    "session_inactive": 503,
    "no_change": 503,
}
ACK = {43: 44, 40: 41}
NAK = {43: 45, 40: 42}
BACKOFF_CAP = 30


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _text(value, pattern):
    if not isinstance(value, str) or pattern.match(value) is None:
        _fail()
    return value


def _ipv4(value):
    text = _text(value, PLAIN)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    for part in parts:
        if not part.isdigit():
            _fail()
        if not 0 <= int(part) <= 255:
            _fail()
    return ".".join(str(int(part)) for part in parts)


def profile():
    """Report the CoA vocabulary, session limits and reply codes."""
    return {
        "stages": list(STAGES),
        "codes": list(CODES),
        "attributes": list(ATTRS),
        "max_attributes": MAX_ATTRS,
        "max_proxy": MAX_PROXY,
        "ack": dict(ACK),
        "nak": dict(NAK),
        "causes": dict(CAUSES),
    }


def parse_request(packet):
    """Validate the CoA packet envelope and normalize every attribute."""
    _mapping(packet, PACKET_KEYS)
    code = packet["code"]
    if not isinstance(code, int) or isinstance(code, bool) or code not in CODES:
        _fail()
    identifier = _int(packet["identifier"], 0, 255)
    authenticator = _text(packet["authenticator"], HEX32)
    raw = _items(packet["attributes"], 1, MAX_ATTRS)
    attributes = []
    proxy = []
    values = {}
    seen = []
    for item in raw:
        _mapping(item, ("type", "value"))
        kind = item["type"]
        if not isinstance(kind, int) or isinstance(kind, bool) or kind not in ATTRS:
            _fail()
        text = _ipv4(item["value"]) if kind in (4, 8) else _text(item["value"], PLAIN)
        if kind == 33:
            if len(proxy) >= MAX_PROXY:
                _fail()
            proxy.append(text)
            attributes.append({"type": 33, "value": text})
            continue
        if kind in seen:
            _fail()
        seen.append(kind)
        values[kind] = text
        attributes.append({"type": kind, "value": text})
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "request": {
            "code": code,
            "identifier": identifier,
            "authenticator": authenticator,
            "attributes": attributes,
            "proxy": proxy,
            "values": values,
        },
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "response": None,
        "session_after": None,
        "audit": [],
    }


def validate_request(parsed):
    """Check the code and attribute combination required by each request type."""
    if parsed.get("state") != "parsed":
        return parsed
    request = parsed["request"]
    values = request["values"]
    if 44 not in values:
        return _rejected("validate", "session_missing")
    if request["code"] == 43:
        # A session change (CoA) must carry the new assigned address (type 8).
        if 8 not in values:
            return _rejected("validate", "change_missing")
    else:
        # A disconnect must carry the session and must not carry an assigned
        # address change (type 8).
        if 8 in values:
            return _rejected("validate", "change_not_allowed")
    return {
        "state": "validated",
        "stage": "validate",
        "stages": list(STAGES[:2]),
        "request": request,
        "session_id": values[44],
        "reason": None,
    }


def _carry(state, verdict, reason=None):
    return {
        "state": verdict,
        "request": state["request"],
        "session_id": state["session_id"],
        "session": state.get("session"),
        "reason": reason,
        "change": None,
        "session_after": None,
    }


def match_session(validated, sessions):
    """Look up the session and compare the carried NAS address and user name."""
    if validated.get("state") != "validated":
        return validated
    if not isinstance(sessions, dict):
        _fail()
    session_id = validated["session_id"]
    session = sessions.get(session_id)
    if session is None:
        return _carry(validated, "denied", "session_unknown")
    _mapping(session, SESSION_KEYS)
    if session["state"] not in ("active", "closed"):
        _fail()
    values = validated["request"]["values"]
    if 4 in values and values[4] != session["nas_ip"]:
        return _carry(validated, "denied", "nas_mismatch")
    if 1 in values and values[1] != session["user"]:
        return _carry(validated, "denied", "user_mismatch")
    state = _carry(validated, "matched")
    state["session"] = {
        "nas_ip": session["nas_ip"],
        "user": session["user"],
        "framed_ip": session["framed_ip"],
        "state": session["state"],
    }
    return state


def enforce_change(matched):
    """Apply the CoA change or the disconnect transition to the session snapshot."""
    if matched.get("state") != "matched":
        return matched
    session = matched["session"]
    request = matched["request"]
    if session["state"] != "active":
        return _carry(matched, "denied", "session_inactive")
    if request["code"] == 43:
        target = request["values"][8]
        if target == session["framed_ip"]:
            return _carry(matched, "denied", "no_change")
        change = {"framed_ip": target, "state": "active"}
    else:
        change = {"framed_ip": session["framed_ip"], "state": "closed"}
    after = {
        "nas_ip": session["nas_ip"],
        "user": session["user"],
        "framed_ip": change["framed_ip"],
        "state": change["state"],
    }
    state = _carry(matched, "enforced")
    state["change"] = change
    state["session_after"] = after
    return state


def build_reply(state):
    """Build the ACK or NAK with proxy-state echo and error cause."""
    if state.get("state") not in ("enforced", "denied"):
        return state
    request = state["request"]
    code = request["code"]
    proxy = request["proxy"]
    allowed = state["state"] == "enforced"
    reply_code = ACK[code] if allowed else NAK[code]
    attributes = [{"type": 33, "value": item} for item in proxy]
    if not allowed:
        attributes.append({"type": 101, "value": CAUSES[state["reason"]]})
    digest = hashlib.sha256(
        f"{request['identifier']}:{reply_code}:{':'.join(proxy)}".encode("utf-8")
    ).hexdigest()[:32]
    response = {
        "code": reply_code,
        "identifier": request["identifier"],
        "authenticator": digest,
        "attributes": attributes,
    }
    return {
        "state": "replied",
        "stage": "reply",
        "stages": list(STAGES),
        "reason": state["reason"] if not allowed else "accepted",
        "response": response,
        "session_after": state["session_after"],
        "audit": [
            {
                "identifier": request["identifier"],
                "code": reply_code,
                "session": state["session_id"],
                "result": "ack" if allowed else "nak",
                "change": state["change"],
            }
        ],
    }


def backoff_schedule(policy):
    """Return the deterministic retransmission schedule for a policy."""
    _mapping(policy, ("retries", "timeout"))
    retries = _int(policy["retries"], 0, 5)
    timeout = _int(policy["timeout"], 1, 30)
    return [min(timeout * 2 ** index, BACKOFF_CAP) for index in range(retries)]


def run_coa(packet, sessions, policy):
    """Drive parse, validate, match, enforce and reply for one request."""
    try:
        parsed = parse_request(packet)
    except (ValueError, TypeError, KeyError):
        return _rejected("parse", "malformed_packet")
    backoff_schedule(policy)
    validated = validate_request(parsed)
    if validated["state"] != "validated":
        return validated
    try:
        matched = match_session(validated, sessions)
    except (ValueError, TypeError, KeyError):
        return _rejected("match", "malformed_sessions")
    if matched["state"] == "denied":
        return build_reply(matched)
    enforced = enforce_change(matched)
    return build_reply(enforced)