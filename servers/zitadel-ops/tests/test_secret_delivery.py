"""Named secret destinations: the provider-neutral delivery seam, unit level.

The rule these tests pin: a secret goes to a file the **operator** declared, by
name, written atomically, never replacing an existing consumer credential unless
the call asked for it, idempotent by content, and never rendered in any result,
error or report. A caller cannot name a path.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from zitadel_ops.delivery import DeliveryConfigError, resolve_target
from zitadel_ops.errors import OperationError, SecretDeliveryError
from zitadel_ops.secret_delivery import (
    ENV_SECRET_DESTINATIONS,
    MAX_SECRET_BYTES,
    DestinationSpec,
    SecretDeliverySeam,
    parse_destinations,
)
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.settings import ZitadelSettings, SettingsError, load_settings

SECRET = "m2m-client-secret-0123456789abcdef"


def _dir(tmp_path: Path, name: str = "dest", mode: int = 0o700) -> Path:
    directory = tmp_path / name
    directory.mkdir(mode=mode, exist_ok=True)
    directory.chmod(mode)
    return directory


def _seam(tmp_path: Path, *, name: str = "app", file: str = "app-client.secret") -> SecretDeliverySeam:
    return SecretDeliverySeam.load(f"{name}={_dir(tmp_path) / file}")


def _no_temp_files(directory: Path) -> bool:
    return not [item for item in directory.iterdir() if item.name.endswith(".secret.tmp")]


# -- delivery ---------------------------------------------------------------


def test_delivery_writes_the_exact_value_with_private_permissions_and_no_temp_left(tmp_path):
    directory = _dir(tmp_path)
    seam = _seam(tmp_path)
    meta = seam.deliver(destination="app", value=SECRET)

    target = directory / "app-client.secret"
    assert target.read_text() == SECRET, "the file is the value, byte for byte (no newline)"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert meta["outcome"] == "delivered"
    assert meta["effect"] == "created"
    assert meta["destination"] == "app"
    assert meta["secretBytes"] == len(SECRET)
    assert meta["secretSha256Prefix"] == hashlib.sha256(SECRET.encode()).hexdigest()[:16]
    assert meta["materialReturned"] is False
    assert meta["consumerAcknowledged"] is False
    assert _no_temp_files(directory)


def test_the_result_never_carries_the_value_or_a_prefix_of_it(tmp_path):
    seam = _seam(tmp_path)
    meta = seam.deliver(destination="app", value=SECRET)
    rendered = json.dumps(meta)
    assert SECRET not in rendered
    assert SECRET[:8] not in rendered


def test_an_existing_destination_is_not_replaced_without_the_option(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    target.write_text("the-consumer-holds-this")
    target.chmod(0o600)
    seam = _seam(tmp_path)

    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)
    assert "replace=true" in str(caught.value)
    assert caught.value.effect_possible is False
    assert target.read_text() == "the-consumer-holds-this"
    assert SECRET not in str(caught.value)
    assert _no_temp_files(directory)


def test_replace_overwrites_atomically_and_reports_the_previous_holder(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    target.write_text("old-credential")
    target.chmod(0o600)
    before_inode = target.stat().st_ino
    seam = _seam(tmp_path)

    meta = seam.deliver(destination="app", value=SECRET, replace=True)
    assert meta["effect"] == "replaced"
    assert meta["replaced"] is True
    assert target.read_text() == SECRET
    # A rename, not a truncate-and-write: a reader holding the old file keeps
    # its content and no reader ever sees a partial file.
    assert target.stat().st_ino != before_inode
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_redelivering_the_same_value_to_an_occupied_destination_is_refused(tmp_path):
    """Same bytes are not a licence to issue again.

    A caller cannot prove the file holds what it is about to ask for, and this
    server cannot know whether asking would rotate the credential, so an
    occupied destination is refused unless ``replace`` is explicit — even when
    the bytes happen to match.
    """
    directory = _dir(tmp_path)
    seam = _seam(tmp_path)
    first = seam.deliver(destination="app", value=SECRET)
    target = directory / "app-client.secret"
    stat_before = target.stat()

    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)
    assert "already holds a credential" in str(caught.value)
    assert "replace=true" in str(caught.value)
    after = target.stat()
    assert (after.st_ino, after.st_mtime_ns) == (stat_before.st_ino, stat_before.st_mtime_ns)
    assert target.read_text() == SECRET
    assert _no_temp_files(directory)

    # The explicit option is what permits a write, and it says so in the result.
    replaced = seam.deliver(destination="app", value=SECRET, replace=True)
    assert replaced["outcome"] == "delivered"
    assert replaced["effect"] == "replaced"
    assert replaced["secretSha256Prefix"] == first["secretSha256Prefix"]
    assert target.read_text() == SECRET


def test_dirty_dry_run_writes_nothing_and_says_what_would_happen(tmp_path):
    directory = _dir(tmp_path)
    seam = _seam(tmp_path)
    preview = seam.deliver(destination="app", value=SECRET, dry_run=True)
    assert preview["outcome"] == "would-deliver"
    assert preview["dryRun"] is True
    assert list(directory.iterdir()) == []

    (directory / "app-client.secret").write_text("existing")
    (directory / "app-client.secret").chmod(0o600)
    preview = seam.deliver(destination="app", value=SECRET, dry_run=True)
    assert preview["outcome"] == "would-deliver"
    assert (directory / "app-client.secret").read_text() == "existing"


def test_an_unconfigured_destination_is_refused_by_name_and_lists_the_configured_ones(tmp_path):
    seam = _seam(tmp_path)
    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="billing", value=SECRET)
    assert "billing" in str(caught.value)
    assert "app" in str(caught.value)
    assert _no_temp_files(_dir(tmp_path))


@pytest.mark.parametrize("name", ["../app", "app/../../etc", "", "/etc/passwd", "app file"])
def test_a_caller_cannot_name_a_path_as_a_destination(tmp_path, name):
    seam = _seam(tmp_path)
    with pytest.raises(SecretDeliveryError):
        seam.deliver(destination=name, value=SECRET)


def test_empty_and_oversized_values_are_refused_before_any_write(tmp_path):
    directory = _dir(tmp_path)
    seam = _seam(tmp_path)
    for value in ("", "a" * (MAX_SECRET_BYTES + 1)):
        with pytest.raises(SecretDeliveryError):
            seam.deliver(destination="app", value=value)
    assert list(directory.iterdir()) == []


def test_a_lone_surrogate_value_is_refused(tmp_path):
    directory = _dir(tmp_path)
    seam = _seam(tmp_path)
    with pytest.raises(SecretDeliveryError):
        seam.deliver(destination="app", value="\ud800")
    assert list(directory.iterdir()) == []


# -- atomicity and failure reporting ---------------------------------------


def _fault_at(step: str, code: int = 28):
    def fault(point: str, _name: str) -> None:
        if point == step:
            raise OSError(code, os.strerror(code))

    return fault


@pytest.mark.parametrize("step", ["write", "fsync", "commit"])
def test_a_failure_before_the_commit_leaves_the_destination_untouched(tmp_path, step):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    target.write_text("previous")
    target.chmod(0o600)
    spec = DestinationSpec(name="app", path=str(target))
    seam = SecretDeliverySeam(destinations={"app": spec}, fault=_fault_at(step))

    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET, replace=True)
    assert caught.value.effect_possible is False, "nothing reached the destination name"
    assert target.read_text() == "previous"
    assert SECRET not in str(caught.value)
    assert _no_temp_files(directory), "the temp file is removed on failure"


def test_an_fsync_after_the_commit_reports_that_the_effect_may_have_happened(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    spec = DestinationSpec(name="app", path=str(target))
    seam = SecretDeliverySeam(destinations={"app": spec}, fault=_fault_at("fsync-dir"))

    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)
    assert caught.value.effect_possible is True
    # Stronger than "the effect may have happened": the destination provably
    # holds the secret, and the message says so without advising a retry.
    assert caught.value.committed is True
    assert "unconfirmed durable" in str(caught.value)
    assert "now holds the new secret" in str(caught.value)
    assert "Do not issue another credential" in str(caught.value)
    assert "retry" not in str(caught.value).lower()
    assert target.read_text() == SECRET, "the content is visible; only durability is unconfirmed"
    assert SECRET not in str(caught.value)


def test_a_concurrent_creator_wins_and_the_secret_is_never_written_over_it(tmp_path):
    """The create is an exclusive link: a file that appears between the check
    and the commit is not replaced, even though the check said "absent"."""
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    spec = DestinationSpec(name="app", path=str(target))
    real_link = os.link

    def racing_link(src, dst, **kwargs):
        target.write_text("written-by-another-process")
        target.chmod(0o600)
        return real_link(src, dst, **kwargs)

    seam = SecretDeliverySeam(destinations={"app": spec})
    original = os.link
    os.link = racing_link
    try:
        with pytest.raises(SecretDeliveryError) as caught:
            seam.deliver(destination="app", value=SECRET)
    finally:
        os.link = original
    assert "another writer" in str(caught.value)
    assert target.read_text() == "written-by-another-process"
    assert _no_temp_files(directory)


def test_the_unsupported_platform_refusal_is_explicit(tmp_path, monkeypatch):
    seam = _seam(tmp_path)
    import zitadel_ops.secret_delivery as module

    monkeypatch.setattr(module, "_supported", lambda: False)
    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)
    assert "refusing a path-based fallback" in str(caught.value)
    assert list(_dir(tmp_path).iterdir()) == []


# -- the directory and file checks -----------------------------------------


def test_a_group_readable_parent_is_refused_at_load_and_at_delivery(tmp_path):
    with pytest.raises(SecretDeliveryError) as caught:
        SecretDeliverySeam.load(f"app={_dir(tmp_path, mode=0o750) / 'x.secret'}")
    assert "0700" in str(caught.value)

    seam = _seam(tmp_path)
    _dir(tmp_path).chmod(0o755)
    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)
    assert "group or others" in str(caught.value)
    assert list(_dir(tmp_path).iterdir()) == []


def test_a_symlinked_parent_is_refused(tmp_path):
    real = _dir(tmp_path, "real")
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(SecretDeliveryError) as caught:
        SecretDeliverySeam.load(f"app={link / 'x.secret'}")
    assert "symlink" in str(caught.value)


def test_a_symlink_at_the_destination_is_refused_not_followed(tmp_path):
    directory = _dir(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("must-not-be-touched")
    target = directory / "app-client.secret"
    target.symlink_to(elsewhere)

    # Refused at load: an unsafe existing target stops the server rather than
    # failing after a credential was issued for it.
    with pytest.raises(SecretDeliveryError) as caught:
        SecretDeliverySeam.load(f"app={target}")
    assert "symlink" in str(caught.value)

    # And again at delivery, if it was replaced by a symlink after load.
    spec = DestinationSpec(name="app", path=str(target))
    seam = SecretDeliverySeam(destinations={"app": spec})
    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET, replace=True)
    assert "symlink" in str(caught.value)
    assert elsewhere.read_text() == "must-not-be-touched"


def test_a_hard_linked_destination_is_refused(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    target.write_text("shared")
    target.chmod(0o600)
    os.link(target, tmp_path / "outside-link")

    with pytest.raises(SecretDeliveryError) as caught:
        SecretDeliverySeam.load(f"app={target}")
    assert "hard links" in str(caught.value)

    seam = SecretDeliverySeam(destinations={"app": DestinationSpec(name="app", path=str(target))})
    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET, replace=True)
    assert "hard links" in str(caught.value)
    assert target.read_text() == "shared"


def test_a_group_readable_existing_destination_is_refused(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    target.write_text("loose")
    target.chmod(0o644)
    with pytest.raises(SecretDeliveryError) as caught:
        SecretDeliverySeam.load(f"app={target}")
    assert "group or others" in str(caught.value)

    seam = SecretDeliverySeam(destinations={"app": DestinationSpec(name="app", path=str(target))})
    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET, replace=True)
    assert "group or others" in str(caught.value)
    assert target.read_text() == "loose"


def test_a_directory_at_the_destination_name_is_refused(tmp_path):
    directory = _dir(tmp_path)
    (directory / "app-client.secret").mkdir()
    with pytest.raises(SecretDeliveryError) as caught:
        SecretDeliverySeam.load(f"app={directory / 'app-client.secret'}")
    assert "not a regular file" in str(caught.value)


def test_a_missing_parent_directory_is_not_created(tmp_path):
    with pytest.raises(SecretDeliveryError) as caught:
        SecretDeliverySeam.load(f"app={tmp_path / 'absent' / 'x.secret'}")
    assert "cannot be opened" in str(caught.value)
    assert not (tmp_path / "absent").exists()


# -- configuration parsing --------------------------------------------------


def test_parsing_accepts_names_absolute_paths_and_a_multi_line_list():
    specs = parse_destinations(
        "app=/srv/a/app.secret, billing=/srv/b/billing.secret\nreport=/srv/c/report.secret"
    )
    assert [spec.name for spec in specs] == ["app", "billing", "report"]
    assert all(os.path.isabs(spec.path) for spec in specs)


@pytest.mark.parametrize(
    "raw, fragment",
    [
        ("app", "name=/absolute/path"),
        ("app=relative/x.secret", "absolute"),
        ("=a/x", "is not"),
        ("app=/", "must name a file"),
        ("a b=/srv/x.secret", "1..64 characters"),
        ("app=/srv/a.secret,app=/srv/b.secret", "twice"),
        ("app=/srv/a.secret,other=/srv/../srv/a.secret", "same file"),
    ],
)
def test_parsing_refuses_malformed_entries(raw, fragment):
    with pytest.raises(SecretDeliveryError) as caught:
        parse_destinations(raw)
    assert fragment in str(caught.value)


def test_an_empty_variable_means_no_destinations():
    assert parse_destinations("") == ()
    assert parse_destinations(None) == ()
    assert SecretDeliverySeam.load("  ").names() == []


def test_more_than_the_bound_is_refused():
    raw = ",".join(f"d{index}=/srv/{index}.secret" for index in range(40))
    with pytest.raises(SecretDeliveryError) as caught:
        parse_destinations(raw)
    assert "more than" in str(caught.value)


# -- settings integration ---------------------------------------------------


def _base_env(tmp_path: Path) -> dict[str, str]:
    from fake_zitadel import make_key_pair

    private_pem, _ = make_key_pair(2048)
    key_file = tmp_path / "key.json"
    key_file.write_text(
        json.dumps(
            {
                "type": "serviceaccount",
                "keyId": "1",
                "key": private_pem,
                "userId": "200000000000000001",
            }
        )
    )
    key_file.chmod(0o600)
    return {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        "ZITADEL_SERVICE_USER_ID": "200000000000000001",
        "ZITADEL_PRIVATE_KEY_FILE": str(key_file),
    }


def test_settings_load_destinations_and_the_default(tmp_path):
    env = _base_env(tmp_path)
    target = _dir(tmp_path) / "app.secret"
    settings = load_settings(
        {
            **env,
            ENV_SECRET_DESTINATIONS: f"app={target},billing={_dir(tmp_path, 'b') / 'b.secret'}",
            "ZITADEL_MCP_SECRET_DEFAULT_DESTINATION": "billing",
        }
    )
    assert settings.secret_destinations is not None
    assert settings.secret_destinations.names() == ["app", "billing"]
    assert settings.secret_default_destination == "billing"
    assert settings.delivers_secrets is True
    assert settings.secret_sink is None


def test_a_default_that_is_not_configured_stops_the_server(tmp_path):
    env = _base_env(tmp_path)
    with pytest.raises(SettingsError) as caught:
        load_settings(
            {
                **env,
                ENV_SECRET_DESTINATIONS: f"app={_dir(tmp_path) / 'a.secret'}",
                "ZITADEL_MCP_SECRET_DEFAULT_DESTINATION": "billing",
            }
        )
    assert "billing" in str(caught.value)


def test_an_unsafe_destination_stops_the_server_rather_than_failing_a_live_call(tmp_path):
    env = _base_env(tmp_path)
    with pytest.raises(SettingsError) as caught:
        load_settings(
            {**env, ENV_SECRET_DESTINATIONS: f"app={_dir(tmp_path, mode=0o755) / 'a.secret'}"}
        )
    assert ENV_SECRET_DESTINATIONS in str(caught.value)
    assert "group or others" in str(caught.value)


def test_settings_repr_does_not_mention_destinations(tmp_path):
    env = _base_env(tmp_path)
    settings = load_settings(
        {**env, ENV_SECRET_DESTINATIONS: f"app={_dir(tmp_path) / 'a.secret'}"}
    )
    assert str(_dir(tmp_path)) not in repr(settings)


# -- resolution -------------------------------------------------------------


def _settings(**kwargs) -> ZitadelSettings:
    return ZitadelSettings(
        base_url="https://idp.example.org",
        user_id="200000000000000001",
        **kwargs,
    )


def test_resolution_prefers_the_configured_default(tmp_path):
    seam = SecretDeliverySeam.load(
        f"app={_dir(tmp_path) / 'a.secret'},billing={_dir(tmp_path, 'b') / 'b.secret'}"
    )
    target = resolve_target(
        _settings(secret_destinations=seam, secret_default_destination="billing"), None
    )
    assert (target.name, target.kind) == ("billing", "destination")


def test_resolution_uses_the_only_destination_or_the_legacy_sink(tmp_path):
    seam = _seam(tmp_path)
    assert resolve_target(_settings(secret_destinations=seam), None).name == "app"
    sink = SecretSink.load(str(_dir(tmp_path, "s")))
    assert resolve_target(_settings(secret_sink=sink), None).kind == "sink"


def test_several_destinations_without_a_default_require_a_name(tmp_path):
    seam = SecretDeliverySeam.load(
        f"app={_dir(tmp_path) / 'a.secret'},billing={_dir(tmp_path, 'b') / 'b.secret'}"
    )
    with pytest.raises(DeliveryConfigError) as caught:
        resolve_target(_settings(secret_destinations=seam), None)
    assert caught.value.code == "destination_required"


def test_an_unknown_name_is_a_configuration_refusal_not_a_provider_error(tmp_path):
    with pytest.raises(DeliveryConfigError) as caught:
        resolve_target(_settings(secret_destinations=_seam(tmp_path)), "/etc/passwd")
    assert caught.value.code == "destination_not_configured"
    assert isinstance(caught.value, OperationError), "nothing was sent to the provider"
    assert caught.value.field == "destination"


def test_no_mechanism_at_all_is_refused_with_both_variable_names():
    with pytest.raises(DeliveryConfigError) as caught:
        resolve_target(_settings(), None)
    assert caught.value.code == "destination_not_configured"
    assert ENV_SECRET_DESTINATIONS in str(caught.value)
    assert "ZITADEL_MCP_SECRET_SINK_DIR" in str(caught.value)


def test_preflight_refuses_an_occupied_destination_before_the_provider_call(tmp_path):
    directory = _dir(tmp_path)
    (directory / "app-client.secret").write_text("held")
    (directory / "app-client.secret").chmod(0o600)
    target = resolve_target(_settings(secret_destinations=_seam(tmp_path)), "app")
    with pytest.raises(DeliveryConfigError) as caught:
        target.preflight(replace=False)
    assert caught.value.code == "destination_exists"

    preview = target.preflight(replace=True)
    assert preview["existing"] is True


def test_preflight_of_the_legacy_sink_refuses_replace(tmp_path):
    sink = SecretSink.load(str(_dir(tmp_path, "s")))
    target = resolve_target(_settings(secret_sink=sink), None)
    with pytest.raises(DeliveryConfigError) as caught:
        target.preflight(replace=True)
    assert caught.value.code == "replace_not_supported"


def test_legacy_sink_delivery_reports_the_same_shape(tmp_path):
    directory = _dir(tmp_path, "s")
    target = resolve_target(_settings(secret_sink=SecretSink.load(str(directory))), None)
    meta = target.store(label="machine-secret-1", value=SECRET, replace=False)
    assert meta["secretFile"].startswith(str(directory))
    assert meta["destination"] == "sink"
    assert meta["consumerAcknowledged"] is False
    assert SECRET not in json.dumps(meta)
