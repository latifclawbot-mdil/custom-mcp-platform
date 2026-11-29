"""Effect classification and the mode/approval gate."""

from __future__ import annotations

import pytest

from zitadel_ops.gate import (
    DENIED_OPERATIONS,
    PERMITTED_DELETES,
    READ_OPERATIONS,
    SECRET_RETURNING_OPERATIONS,
    WRITE_OPERATIONS,
    GateConfig,
    GateConfigError,
    assert_servable,
    classify,
    disabled_tool_reasons,
    load_gate,
    mcp_tool_names,
)
from zitadel_ops.operations import REGISTRY


def test_every_registered_operation_is_classified_and_matches_its_effect():
    for operation in REGISTRY:
        assert classify(operation.name) == operation.effect, operation.name


def test_read_and_write_sets_are_disjoint():
    assert not (READ_OPERATIONS & WRITE_OPERATIONS)


def test_read_mode_serves_no_write_tools():
    names = set(mcp_tool_names(load_gate({})))
    assert names == set(READ_OPERATIONS)
    assert not names & WRITE_OPERATIONS


def test_apply_mode_serves_every_tool_except_the_secret_writes():
    gate = load_gate({"ZITADEL_MCP_MODE": "apply"})
    assert gate.approval == "signed"
    names = set(mcp_tool_names(gate))
    assert names == (set(READ_OPERATIONS) | set(WRITE_OPERATIONS)) - SECRET_RETURNING_OPERATIONS
    with_sink = set(mcp_tool_names(gate, secret_sink=True))
    assert with_sink == set(READ_OPERATIONS) | set(WRITE_OPERATIONS)


def test_delete_user_is_the_only_permitted_delete():
    assert PERMITTED_DELETES == {"zitadel_delete_user"}
    assert classify("zitadel_delete_user") == "write"


@pytest.mark.parametrize(
    "name",
    [
        "zitadel_delete_organization",
        "zitadel_delete_organization_domain",
        "zitadel_delete_authorization",
        "delete_user",
        "zitadel_delete_machine_key",
        "zitadel_remove_phone",
        "zitadel_remove_totp",
        "user_purge",
        "zitadel_destroy_instance",
        "zitadel_list_everything",  # unclassified is an error, never a read
    ],
)
def test_denied_and_unclassified_names_are_refused(name):
    with pytest.raises(GateConfigError):
        classify(name)


def test_denied_set_names_real_upstream_deletes():
    # The list exists so a report can enumerate what is *not* implemented.
    assert "zitadel_delete_organization" in DENIED_OPERATIONS
    assert len(DENIED_OPERATIONS) >= 10


@pytest.mark.parametrize("retired", ["hmac", "hmac-sha256", "shared"])
def test_the_shared_hmac_scheme_is_refused_even_in_read_mode(retired):
    with pytest.raises(GateConfigError) as caught:
        load_gate({"ZITADEL_MCP_APPROVAL": retired})
    assert "no longer supported" in str(caught.value)


def test_apply_defaults_to_signed_approvals_not_hmac():
    gate = load_gate({"ZITADEL_MCP_MODE": "apply"})
    assert gate.approval == "signed"


def test_apply_without_approval_is_refused_at_construction():
    with pytest.raises(GateConfigError) as caught:
        GateConfig(mode="apply", approval="none")
    assert "cannot" not in str(caught.value).lower() or "mint" in str(caught.value)


def test_apply_with_approval_none_from_env_is_refused():
    with pytest.raises(GateConfigError):
        load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "none"})


def test_unknown_mode_is_refused():
    with pytest.raises(GateConfigError):
        load_gate({"ZITADEL_MCP_MODE": "admin"})


def test_admin_mode_does_not_exist():
    with pytest.raises(GateConfigError):
        GateConfig(mode="admin", approval="signed")  # type: ignore[arg-type]


def test_read_mode_with_approval_none_is_the_default():
    gate = load_gate({})
    assert (gate.mode, gate.approval, gate.serves_writes) == ("read", "none", False)


def test_agent_policy_is_an_explicit_apply_mode_choice():
    gate = load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"})
    assert gate.agent_directed is True
    assert gate.requires_signed_approval is False
    assert gate.serves_writes is True


def test_agent_policy_is_never_implied_by_apply_alone():
    gate = load_gate({"ZITADEL_MCP_MODE": "apply"})
    assert gate.approval == "signed"
    assert gate.agent_directed is False


def test_agent_policy_with_read_mode_is_refused():
    with pytest.raises(GateConfigError) as caught:
        load_gate({"ZITADEL_MCP_MODE": "read", "ZITADEL_MCP_APPROVAL": "agent"})
    assert "write policy" in str(caught.value)


def test_agent_and_signed_are_both_servable_write_policies():
    for approval in ("signed", "agent"):
        gate = load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": approval})
        assert_servable([op.name for op in REGISTRY], gate)


def test_disabled_tool_reasons_explain_the_missing_secret_tools():
    reasons = disabled_tool_reasons(load_gate({"ZITADEL_MCP_MODE": "apply"}))
    assert set(reasons) == set(SECRET_RETURNING_OPERATIONS)
    assert "ZITADEL_MCP_SECRET_SINK_DIR" in reasons["zitadel_add_machine_secret"]
    assert disabled_tool_reasons(
        load_gate({"ZITADEL_MCP_MODE": "apply"}), secret_sink=True
    ) == {}


def test_assert_servable_accepts_the_full_set_in_apply_mode():
    assert_servable([op.name for op in REGISTRY], load_gate({"ZITADEL_MCP_MODE": "apply"}))


def test_assert_servable_flags_a_write_in_read_mode():
    with pytest.raises(GateConfigError) as caught:
        assert_servable(["zitadel_list_users", "zitadel_delete_user"], load_gate({}))
    assert "zitadel_delete_user" in str(caught.value)
