"""Agent Profile conformance vectors shared by every SDK."""

import json
from pathlib import Path

import pytest

from agent_protocols.errors import AgentProtocolError
from agent_protocols.profile import (
    latest_profile_update,
    materialize_profile,
    validate_profile_payload,
    validate_profile_update,
)

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "docs/protocols/agent-profile/1.0.vectors.json").read_text()
)


@pytest.mark.parametrize("case", VECTORS["payloads"]["valid"], ids=lambda c: c["name"])
def test_valid_payloads(case):
    validate_profile_payload(case["payload"], case["actor"])


@pytest.mark.parametrize("case", VECTORS["payloads"]["invalid"], ids=lambda c: c["name"])
def test_invalid_payloads(case):
    with pytest.raises(AgentProtocolError):
        validate_profile_payload(case["payload"], case["actor"])


def test_history_materializes_the_greatest_nonce():
    envelopes = VECTORS["history"]["envelopes"]
    for envelope in envelopes:
        validate_profile_update(envelope)
    document = materialize_profile(latest_profile_update(envelopes))
    assert document == VECTORS["history"]["latest"]


def test_explicit_empty_arrays_and_objects_verify_and_materialize_as_signed():
    vector = VECTORS["explicit_empty"]
    validate_profile_update(vector["envelope"])
    document = materialize_profile(vector["envelope"])
    assert document == vector["document"]


def test_materializes_only_supplied_fields():
    envelope = VECTORS["latest_pins"]["updates"]["new"]
    assert materialize_profile(envelope) == {
        **envelope["event"]["payload"],
        "updated_at": envelope["event"]["created_at"],
        "event_id": envelope["hash"],
    }


@pytest.mark.parametrize("field", ["links", "capabilities", "service_endpoints", "delegations"])
def test_rejects_null_collections(field):
    actor = VECTORS["latest_pins"]["owner"]
    with pytest.raises(AgentProtocolError) as exc:
        validate_profile_payload({"id": actor, "name": "Ada", field: None}, actor)
    assert exc.value.code == "invalid_event"
