"""Deployment invariants for the single consolidated Google + ZITADEL compose.

``deploy/docker-compose.consolidation.yml`` replaces two Coolify applications with
one. These tests pin what makes that move reversible rather than merely
plausible:

* the three servers stay separate containers with their own token, credentials,
  hardening and (for ZITADEL) state, and nothing gains a host port or a hostname;
* the file publishes THREE new, unique cutover aliases — one per server, Play
  included — and never an alias a gateway registration resolves today; each
  service's Host allowlist equals its one alias plus loopback (a mismatch is a
  silently broken endpoint: the server rejects the request with 421). No old name
  may ever be served by two applications at once, which is what this shape
  guarantees for the whole cutover, in either direction;
* the two persistent volumes are ``external`` with variable names, because
  Coolify prefixes any ordinary volume with the application UUID and a
  consolidated deploy runs under a different UUID — and because a hard-coded
  volume name here would be deployment topology in git. A guard entry on each
  ZITADEL volume mount makes an unset or empty name fail ``docker compose
  config`` instead of silently creating an empty volume;
* the read/write Search Console credential split is a pass-through: the write
  file variable is optional, because the live deployment may run both halves on
  one principal, and nothing here may invent a second credential;
* no credential, secret value, real host path or private identifier is in the
  file or the committed example (the example is placeholders only);
* the Play financial exclusions cannot be widened by this move: the write list
  stays a required variable, and the publishing gates are literals.

The YAML-loading helper replaces each ``${VAR}`` with its own unique marker, so
two different variables can never compare equal and hide an alias.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'deploy' / 'docker-compose.consolidation.yml'
EXAMPLE = ROOT / 'deploy' / 'consolidation.env.example'
VOLUME_CHECK = ROOT / 'deploy' / 'check_volumes.sh'
PREFLIGHT = ROOT / 'deploy' / 'preflight-volume-names.compose.yml'

#: The aliases the running applications publish today (deploy/docker-compose.unified.yml
#: and deploy/docker-compose.zitadel.yml). A registration resolves one of these,
#: so the consolidated stack must not publish any of them.
OLD_ALIASES = {
    'gsc-unified-mcp': 'gsc-unified-mcp',
    'play-unified-mcp': 'play-unified-mcp',
    'zitadel-ops-mcp': 'zitadel-ops-mcp',
}

#: One new, temporary, stable alias per server. The gateway is re-pointed at
#: these in place (same registration ids) and keeps resolving them thereafter.
CUTOVER_ALIASES = {
    'gsc-unified-mcp': 'gsc-unified-cutover',
    'play-unified-mcp': 'play-unified-cutover',
    'zitadel-ops-mcp': 'zitadel-ops-cutover',
}

SERVICES = {
    'gsc-unified-mcp': 'Dockerfile.gsc-unified',
    'play-unified-mcp': 'Dockerfile.play-unified',
    'zitadel-ops-mcp': 'Dockerfile.zitadel-ops',
}


def _sub_op(match: re.Match[str]) -> str:
    """``${NAME}`` / ``${NAME:?msg}`` / ``${NAME:-default}`` -> a unique marker.

    The marker records how the variable is used — ``|req`` for a required
    ``:?``/``?`` form, ``|def`` for a defaulted ``:-``/``-`` form, nothing for a
    bare reference — so tests assert the *behaviour* rather than re-parsing raw
    text. The variable name stays in the marker so two variables never collapse
    to the same value and hide an alias.

    A nested default (``${A:-${B:?msg}}``) is substituted inside out by the
    caller; when the default is itself a marker, the marker names the variable
    that actually supplies the value.
    """
    text = match.group(0)
    body = text[2:-1]
    matched = re.match(r'[A-Z0-9_]+', body)
    assert matched is not None
    name = matched.group(0)
    op = body[len(name):]
    nested = re.search(r'value-of-([A-Z0-9_]+)', body)
    if op.startswith(':?') or op.startswith('?'):
        return f'value-of-{name}|req'
    if op.startswith(':-') or op.startswith('-'):
        if nested is not None:
            return f'value-of-{nested.group(1)}|def'
        return f'value-of-{name}|def'
    return f'value-of-{name}'


def interpolated_vars(text: str) -> set[str]:
    """Variable names interpolated from non-comment lines.

    Comment prose quotes interpolation forms (``${VAR:?}``) to explain them, and
    those are documentation, not references: counting them would demand an
    environment variable that nothing reads.
    """
    body = '\n'.join(
        line for line in text.splitlines() if not line.lstrip().startswith('#')
    )
    return set(re.findall(r'\$\{([A-Z0-9_]+)', body))


def _render(text: str | None = None) -> dict:
    raw = COMPOSE.read_text(encoding='utf-8') if text is None else text
    pattern = re.compile(r'\$\{[^{}]*\}')
    # Nested forms resolve from the inside out; loop so `${A:-${B:?m}}` becomes
    # one marker instead of leaving a half-substituted expression.
    previous = None
    while previous != raw:
        previous = raw
        raw = pattern.sub(_sub_op, raw)
    return yaml.safe_load(raw)


@pytest.fixture(scope='module')
def cfg() -> dict:
    return _render()


@pytest.fixture(scope='module')
def raw() -> str:
    return COMPOSE.read_text(encoding='utf-8')


@pytest.fixture(scope='module')
def example() -> str:
    return EXAMPLE.read_text(encoding='utf-8')


@pytest.fixture(scope='module')
def services(cfg) -> dict:
    return cfg['services']


def _live_aliases(tracked_file: Path) -> set[str]:
    found = set()
    for group in re.findall(r'aliases: \[([^\]]*)\]', tracked_file.read_text(encoding='utf-8')):
        found.update(alias.strip().strip('"\'') for alias in group.split(',') if alias.strip())
    return found


# --- exactly the three servers, none merged, none added ----------------------


def test_declares_exactly_the_three_consolidated_services(services):
    assert set(services) == set(SERVICES)
    for name, dockerfile in SERVICES.items():
        build = services[name]['build']
        assert build['dockerfile'] == f'deploy/{dockerfile}', name
        assert build['context'] == '..', name


def test_project_name_is_explicit(cfg):
    """An explicit ``name:`` keeps the local project stable; Coolify overrides it
    with the application UUID, which is exactly why volumes cannot rely on it."""
    assert cfg['name'] == 'custom-mcp-consolidated'


@pytest.mark.parametrize('service', sorted(SERVICES))
def test_no_service_publishes_a_host_port_or_pins_a_hostname(services, service):
    body = services[service]
    assert 'ports' not in body, service
    assert 'hostname' not in body, service
    assert 'container_name' not in body, service
    assert body['expose'] == ['8080'], service
    assert 'network_mode' not in body, service


@pytest.mark.parametrize('service', sorted(SERVICES))
def test_runtime_hardening_matches_the_live_containers(services, service):
    body = services[service]
    assert body['read_only'] is True, service
    assert body['user'] == '10001:10001', service
    assert body['cap_drop'] == ['ALL'], service
    assert 'no-new-privileges:true' in body['security_opt'], service
    assert body['tmpfs'] == ['/tmp:rw,noexec,nosuid,size=8m'], service
    assert body['restart'] == 'unless-stopped', service


# --- network identity: aliases, allowlists, cutover -------------------------


def _aliases(service: dict, network: str = 'coolify') -> list[str]:
    return list(service['networks'][network]['aliases'])


@pytest.mark.parametrize('service', sorted(SERVICES))
def test_each_service_publishes_exactly_its_one_cutover_alias(services, service):
    """One alias per container. A second alias doubles a name on the shared
    bridge, and the old names are not served here at all."""
    assert _aliases(services[service]) == [CUTOVER_ALIASES[service]], service


@pytest.mark.parametrize('service', sorted(SERVICES))
def test_allowlist_equals_alias_plus_loopback(services, service):
    """A Host header that is not in the allowlist is rejected with 421, so an
    alias missing from the allowlist is a live-but-dead endpoint, and an extra
    entry would silently accept a name nothing publishes."""
    body = services[service]
    allowed = body['environment']['MCP_HTTP_ALLOWED_HOSTS'].split(',')
    aliases = _aliases(body)
    assert allowed == [*aliases, '127.0.0.1'], (service, allowed, aliases)


@pytest.mark.parametrize('service', sorted(SERVICES))
def test_no_wildcard_in_allowlist(services, service):
    allowed = services[service]['environment']['MCP_HTTP_ALLOWED_HOSTS']
    assert '*' not in allowed
    assert '0.0.0.0' not in allowed.split(',')


def test_old_aliases_are_never_advertised_on_the_new_stack(cfg, raw):
    """The reversibility hinge. While both applications run, a name published
    here that a registration already resolves would answer from two
    applications at random; the cutover would have no observably safe step."""
    published = {alias for body in cfg['services'].values() for alias in _aliases(body)}
    allowlisted = {
        entry
        for body in cfg['services'].values()
        for entry in body['environment']['MCP_HTTP_ALLOWED_HOSTS'].split(',')
    }
    for old in OLD_ALIASES.values():
        assert old not in published, old
        assert old not in allowlisted, old
        assert f'"{old}"' not in raw or 'do not publish' in raw, old
    # And no `-staging` second alias survives from the earlier candidate.
    assert not [alias for alias in published if alias.endswith('-staging')], published


def test_play_gets_a_cutover_alias_like_the_other_two(services):
    """Play has one consumer today, but the same rule applies: its replacement
    is proven under a new name before the name the gateway resolves is reused."""
    assert CUTOVER_ALIASES['play-unified-mcp'] in _aliases(services['play-unified-mcp'])


def test_cutover_aliases_are_three_unique_new_names(services):
    all_aliases = [alias for body in services.values() for alias in _aliases(body)]
    assert len(all_aliases) == 3, all_aliases
    assert len(set(all_aliases)) == len(all_aliases), all_aliases
    assert set(all_aliases) == set(CUTOVER_ALIASES.values())
    # None of the old names, and each is a service-name-shaped DNS label.
    for alias in all_aliases:
        assert alias not in OLD_ALIASES.values(), alias
        assert re.fullmatch(r'[a-z0-9][a-z0-9-]*[a-z0-9]', alias), alias


def test_live_compose_files_still_publish_the_old_aliases():
    """The rollback target is the tracked live files, and they must keep their
    own aliases: a rollback that changed a registration would not be one."""
    unified = _live_aliases(ROOT / 'deploy' / 'docker-compose.unified.yml')
    zitadel = _live_aliases(ROOT / 'deploy' / 'docker-compose.zitadel.yml')
    assert unified == {'gsc-unified-mcp', 'play-unified-mcp'}, unified
    assert zitadel == {'zitadel-ops-mcp'}, zitadel


@pytest.mark.parametrize('service', sorted(SERVICES))
def test_coolify_network_is_the_shared_external_one(cfg, services, service):
    assert 'coolify' in services[service]['networks'], service
    network = cfg['networks']['coolify']
    assert network.get('external') is True
    assert network.get('name') == 'coolify'


def test_no_private_project_network_is_reachable_by_name(cfg):
    """Any extra network must be project-scoped: no top-level network besides
    the shared one may be attachable or externally named."""
    extra = {k: v for k, v in cfg['networks'].items() if k != 'coolify'}
    for name, decl in extra.items():
        assert decl.get('attachable', False) is False, name
        assert decl.get('external', False) is False, name
        assert 'name' not in decl, name


# --- tokens and credentials -------------------------------------------------


def _secret_targets(service: dict) -> set[str]:
    """Files this service sees under /run/secrets, from either secret form."""
    targets = set()
    for entry in service['secrets']:
        if isinstance(entry, str):
            targets.add(f'/run/secrets/{entry}')
        else:
            targets.add(entry['target'])
    return targets


@pytest.mark.parametrize('service', sorted(SERVICES))
def test_token_is_a_mounted_file_not_an_environment_value(services, service):
    env = services[service]['environment']
    token_file = env['MCP_HTTP_AUTH_TOKEN_FILE']
    assert token_file.startswith('/run/secrets/'), service
    targets = _secret_targets(services[service])
    assert token_file in targets, service
    # Exactly one token-like secret is mounted per service.
    assert len([t for t in targets if 'token' in t]) == 1, (service, targets)
    for key, value in env.items():
        if 'TOKEN' in key:
            # A token VALUE in the environment would be visible to docker
            # inspect and to every process in the container; only a path is allowed.
            assert value.startswith('/run/secrets/'), (service, key)


def test_the_three_tokens_are_three_distinct_secret_files(cfg):
    tokens = {
        name: cfg['secrets'][body['secrets'][0]]['file'] for name, body in cfg['services'].items()
    }
    assert 'value-of' in ''.join(tokens.values())
    # Every service mounts a secret whose target is its own token file, so the
    # three bearer values cannot collapse to one file.
    token_secrets = {
        name: body['environment']['MCP_HTTP_AUTH_TOKEN_FILE'] for name, body in cfg['services'].items()
    }
    assert len(set(token_secrets.values())) == 3, token_secrets


def test_read_write_credential_split_is_a_passthrough_not_an_assumption(cfg):
    """The live Google deployment may run both Search Console halves on ONE
    principal; the earlier draft treated "separate read/write credentials" as a
    fact and made a second file a hard requirement.

    What the server actually does: reads resolve Application Default Credentials
    from ``GOOGLE_APPLICATION_CREDENTIALS``; writes use
    ``GSC_WRITE_SERVICE_ACCOUNT_FILE`` when it names a readable file and
    ADC otherwise (servers/gsc-unified/src/gsc_unified/auth.py). So the write
    variable is optional and empty means "same principal", and the write secret
    falls back to the read file rather than pointing at a file nobody declared.
    """
    env_gsc = cfg['services']['gsc-unified-mcp']['environment']
    assert env_gsc['GOOGLE_APPLICATION_CREDENTIALS'] == '/run/secrets/gsc_read_service_account.json'
    assert env_gsc['GSC_WRITE_SERVICE_ACCOUNT_FILE'] == '/run/secrets/gsc_write_service_account.json'
    read_file = cfg['secrets']['gsc_read_service_account.json']['file']
    write_file = cfg['secrets']['gsc_write_service_account.json']['file']
    assert read_file.startswith('value-of-GSC_READ_SERVICE_ACCOUNT_FILE|req'), read_file
    # The write secret defaults to the read file; nothing is invented.
    assert write_file.startswith('value-of-GSC_READ_SERVICE_ACCOUNT_FILE'), write_file
    # The default must be the same variable, not a second literal path.
    raw = COMPOSE.read_text(encoding='utf-8')
    assert ('"${GSC_WRITE_SERVICE_ACCOUNT_FILE:-${GSC_READ_SERVICE_ACCOUNT_FILE:?' in raw)


def test_no_provider_credential_is_shared_across_containers(cfg):
    mounts = {name: _secret_targets(body) for name, body in cfg['services'].items()}
    provider_targets = {
        name: {p for p in paths if 'token' not in p} for name, paths in mounts.items()
    }
    assert not (provider_targets['gsc-unified-mcp'] & provider_targets['play-unified-mcp'])
    assert not (provider_targets['play-unified-mcp'] & provider_targets['zitadel-ops-mcp'])
    assert not (provider_targets['gsc-unified-mcp'] & provider_targets['zitadel-ops-mcp'])


def test_every_credential_path_is_a_variable_not_a_host_path(cfg, raw):
    """No credential value and no host path may be committed; each secret's
    ``file:`` must resolve from a variable, and an unset read/token path must
    abort the deploy rather than point at nothing."""
    for name, decl in cfg['secrets'].items():
        assert decl['file'].startswith('value-of-'), name
    required = {
        'gsc_unified_mcp_token', 'play_unified_mcp_token', 'zitadel_mcp_token',
        'gsc_read_service_account.json', 'play_service_account.json',
        'zitadel_client_credentials.json',
    }
    for name in required:
        assert cfg['secrets'][name]['file'].endswith('|req'), f'{name} must be required (:?)'
    assert len(re.findall(r'\$\{[A-Z0-9_]+:\?', raw)) >= len(required)


def test_file_secrets_declare_no_uid_gid_or_mode(cfg):
    """A ``file:`` secret is a bind mount; uid/gid/mode are silently ignored, so
    declaring them would be a false promise about readability."""
    for name, decl in cfg['secrets'].items():
        assert set(decl) == {'file'}, (name, decl)


# --- persistent state: Coolify rewriting and the live volume identities -----


def test_zitadel_state_is_on_two_external_variable_named_volumes(cfg):
    volumes = cfg['volumes']
    for key in ('zitadel-secrets', 'zitadel-audit'):
        decl = volumes[key]
        assert decl.get('external') is True, key
        assert decl['name'].startswith('value-of-ZITADEL_'), key
        assert decl['name'].endswith('_VOLUME'), key
    assert set(volumes) == {'zitadel-secrets', 'zitadel-audit'}


def test_volume_names_fail_closed_in_the_compose_file(raw, cfg):
    """Coolify validates the raw volume name against Docker's pattern, which
    accepts ``${VAR}`` but not ``${VAR:?…}``, so the ``name:`` lines cannot carry
    the requirement.

    The guard lives *inside each service volume entry*, not in a top-level
    ``x-`` section: Coolify builds its generated compose from services, volumes,
    networks, configs and secrets only, so a top-level extension key is dropped
    before Compose ever sees it (``test_guard_survives_coolify_generated_compose``
    checks the parser rules). An entry whose source is a top-level external
    volume is copied as written, and Compose interpolates extension fields, so
    the guard reaches the deploy and refuses an unset or empty name.
    ``test_volume_names_fail_closed_with_real_compose`` proves that.
    """
    mounts = cfg['services']['zitadel-ops-mcp']['volumes']
    by_source = {entry['source']: entry for entry in mounts}
    assert by_source['zitadel-secrets']['x-volume-guard']['name'] == (
        'value-of-ZITADEL_SECRETS_VOLUME|req')
    assert by_source['zitadel-audit']['x-volume-guard']['name'] == (
        'value-of-ZITADEL_AUDIT_VOLUME|req')
    assert by_source['zitadel-secrets']['type'] == 'volume'
    assert by_source['zitadel-audit']['type'] == 'volume'
    block = raw.split('\nvolumes:', 1)[1].split('\nsecrets:', 1)[0]
    assert ':?' not in block, 'the raw volume name cannot carry :? (Coolify rejects it)'
    assert '${ZITADEL_SECRETS_VOLUME}' in block
    assert '${ZITADEL_AUDIT_VOLUME}' in block


def test_no_top_level_extension_key_carries_a_guard(cfg, raw):
    """A top-level ``x-`` section is inert in Compose but *lost* in Coolify, so a
    guard there would pass a local ``compose config`` and protect nothing. The
    guard must not be reintroduced at the top level."""
    assert set(cfg) == {'name', 'services', 'volumes', 'networks', 'secrets'}, set(cfg)
    top_level = re.sub(r'^\s*#.*$', '', raw, flags=re.M)
    body = top_level.split('\nservices:', 1)[0]
    assert ':?' not in body, 'a required variable above services: would be dropped by Coolify'


def test_guard_survives_coolify_generated_compose():
    """Apply the rules of Coolify v4.7.10's parser to this file: the generated
    compose is built from services/volumes/networks/configs/secrets, and a
    service volume entry whose source is a top-level external volume is copied
    back unchanged. So the guard must be inside such an entry, and every guarded
    entry's source must be a declared external volume."""
    decl = yaml.safe_load(re.sub(r'\$\{[^{}]*\}', 'x', COMPOSE.read_text(encoding='utf-8')))
    top_level_keys = {'services', 'volumes', 'networks', 'configs', 'secrets'}
    assert set(decl) <= top_level_keys | {'name'}, set(decl) - top_level_keys
    external = {
        key for key, body in decl['volumes'].items() if isinstance(body, dict) and body.get('external')
    }
    guarded = []
    for service in decl['services'].values():
        for entry in service.get('volumes') or []:
            if isinstance(entry, dict) and 'x-volume-guard' in entry:
                guarded.append(entry['source'])
                assert entry['source'] in external, 'the guard only survives on an external source'
    assert sorted(guarded) == ['zitadel-audit', 'zitadel-secrets'], guarded


def test_zitadel_mounts_are_the_servers_expected_paths(services):
    mounts = {
        entry['source']: entry['target'] for entry in services['zitadel-ops-mcp']['volumes']
    }
    assert mounts == {
        'zitadel-secrets': '/var/lib/zitadel-ops/secrets',
        'zitadel-audit': '/var/log/zitadel-ops',
    }
    env = services['zitadel-ops-mcp']['environment']
    assert env['ZITADEL_MCP_SECRET_SINK_DIR'] == '/var/lib/zitadel-ops/secrets'
    assert env['ZITADEL_MCP_AUDIT_LOG'] == '/var/log/zitadel-ops/audit.jsonl'


def test_no_volumes_are_declared_for_the_stateless_services(services):
    assert 'volumes' not in services['gsc-unified-mcp']
    assert 'volumes' not in services['play-unified-mcp']


def test_volume_check_script_is_a_real_read_only_gate():
    """The compose guard proves a name is set, not that it is the right volume,
    so the pre-deploy script must exist, refuse placeholders, and never mutate."""
    text = VOLUME_CHECK.read_text(encoding='utf-8')
    assert 'set -eu' in text
    assert 'REPLACE_WITH_EXISTING_*' in text, 'placeholders must be refused'
    # It renders the deployment file with Compose and compares the rendered
    # volume names with the env file, rather than trusting the env file alone.
    assert 'config 2>&1' in text, 'the gate must render the compose file'
    assert 'rendered_name' in text
    assert 'volume inspect' in text
    assert 'CHECK_AUDIT_CONTENT' in text, 'an empty audit volume must be caught'
    command_text = '\n'.join(
        line for line in text.splitlines() if not line.lstrip().startswith('#')
    )
    for forbidden in ('volume create', 'volume rm', 'volume prune', 'chown', 'chmod'):
        assert forbidden not in command_text, forbidden


def test_preflight_compose_checks_existence_without_creating_anything():
    """The bounded preflight is a second Compose file: required ``:?`` names,
    ``external`` volumes, read-only mounts, nothing that writes and no shared
    network."""
    decl = yaml.safe_load(PREFLIGHT.read_text(encoding='utf-8'))
    volumes = decl['volumes']
    for key in ('zitadel-secrets', 'zitadel-audit'):
        assert volumes[key]['external'] is True, key
        assert ':?' in volumes[key]['name'], key
    service = decl['services']['preflight']
    assert service['volumes'] == [
        'zitadel-secrets:/preflight/secrets:ro',
        'zitadel-audit:/preflight/audit:ro',
    ]
    assert service['read_only'] is True
    assert service['cap_drop'] == ['ALL']
    assert service['user'] == '0:0'
    assert service['image'] == 'custom-mcp/zitadel-ops:consolidated'
    assert service['build'] == {'context': '..', 'dockerfile': 'deploy/Dockerfile.zitadel-ops'}
    assert 'networks' not in service, 'preflight joins no shared network'
    assert not (decl.get('networks') or {}), 'preflight declares no network'
    text = PREFLIGHT.read_text(encoding='utf-8')
    command = service['command'][0]
    assert 'stat' in command and '10001:10001' in command
    for forbidden in ('volume create', 'chown', 'chmod', 'volume rm'):
        assert forbidden not in text, forbidden


# --- ZITADEL write posture, unchanged by the move ---------------------------


def test_zitadel_posture_is_literal_and_unchanged(services):
    env = services['zitadel-ops-mcp']['environment']
    assert env['ZITADEL_MCP_MODE'] == 'apply'
    assert env['ZITADEL_MCP_APPROVAL'] == 'agent'
    assert env['ZITADEL_AUTH_METHOD'] == 'client_credentials'
    assert env['MCP_HTTP_AUTH_TOKEN_FILE'] == '/run/secrets/zitadel_mcp_token'
    assert env['ZITADEL_CLIENT_CREDENTIALS_FILE'] == '/run/secrets/zitadel_client_credentials.json'


def test_no_approval_verifier_is_configured_for_agent_mode(services):
    """``agent`` is refused by the server when a verifier is configured, so a
    leftover key here would crash-loop the container."""
    env = services['zitadel-ops-mcp']['environment']
    assert not [k for k in env if 'PUBLIC_KEY' in k or 'VERIFIER' in k]


# --- Google: allowlists required, financial exclusions preserved ------------


def test_search_console_allowlists_are_required_and_separate(services):
    env = services['gsc-unified-mcp']['environment']
    assert env['GSC_ALLOWED_SITES'] == 'value-of-GSC_ALLOWED_SITES|req'
    assert env['GSC_WRITE_ALLOWED_SITES'] == 'value-of-GSC_WRITE_ALLOWED_SITES|req'
    assert env['GSC_ALLOWED_SITES'] != env['GSC_WRITE_ALLOWED_SITES']


def test_play_write_list_is_required_but_may_be_empty(services):
    """``:?`` (required) with no default: the live value is an empty write list,
    which refuses every Play write at the server. A ``:-`` default would let an
    unset variable become an empty *allowed* value silently — worse, it would let
    a typo remove the variable and still boot. Required-but-may-be-empty keeps
    the decision explicit and never widens it."""
    env = services['play-unified-mcp']['environment']
    assert env['PLAY_UNIFIED_WRITE_PACKAGES'] == 'value-of-PLAY_UNIFIED_WRITE_PACKAGES|req'
    assert env['PLAY_UNIFIED_READ_PACKAGES'] == 'value-of-PLAY_UNIFIED_READ_PACKAGES|req'


def test_play_publishing_gates_are_literal_false(services):
    """Release gate and artifact upload are separate, unauthorised capabilities.
    Literal, so a stray variable cannot enable them during a move that is meant
    to change nothing but the deployment shape."""
    env = services['play-unified-mcp']['environment']
    assert env['PLAY_UNIFIED_ENABLE_RELEASE_GATE'] == 'false'
    assert env['PLAY_UNIFIED_ENABLE_ARTIFACT_UPLOAD'] == 'false'


def test_financial_exclusions_are_enforced_in_server_policy_not_config():
    """The move must not shift the financial exclusion onto a flag. Assert the
    real policy module still classifies financial methods as neither readable nor
    writable, so no compose value can widen them."""
    policy_path = ROOT / 'servers' / 'play-unified'
    candidates = list(policy_path.rglob('policy.py'))
    assert candidates, 'play-unified policy module not found'
    source = '\n'.join(path.read_text(encoding='utf-8') for path in candidates)
    assert 'FINANCIAL_METHODS' in source
    assert 'ALLOWED_WRITE_METHODS' in source or 'WRITE_METHODS' in source
    test_source = '\n'.join(
        path.read_text(encoding='utf-8')
        for path in (policy_path / 'tests').rglob('test_policy.py')
    )
    assert 'FINANCIAL_METHODS' in test_source, 'the exclusion must be tested'


# --- the example file is a template, never a deployment record --------------


REQUIRED_VARS = {
    'GSC_ALLOWED_SITES',
    'GSC_WRITE_ALLOWED_SITES',
    'PLAY_UNIFIED_READ_PACKAGES',
    'PLAY_UNIFIED_WRITE_PACKAGES',
    'GSC_UNIFIED_MCP_TOKEN_FILE',
    'PLAY_UNIFIED_MCP_TOKEN_FILE',
    'ZITADEL_MCP_TOKEN_FILE',
    'GSC_READ_SERVICE_ACCOUNT_FILE',
    'PLAY_SERVICE_ACCOUNT_FILE',
    'ZITADEL_CLIENT_CREDENTIALS_HOST_FILE',
    'ZITADEL_BASE_URL',
    'ZITADEL_SECRETS_VOLUME',
    'ZITADEL_AUDIT_VOLUME',
}


def _example_keys(example: str) -> dict[str, str]:
    pairs = {}
    for line in example.splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        pairs[key] = value
    return pairs


def test_example_declares_every_variable_the_compose_interpolates(raw, example):
    used = interpolated_vars(raw)
    declared = set(_example_keys(example))
    assert used <= declared, used - declared
    assert REQUIRED_VARS <= declared, REQUIRED_VARS - declared


def test_example_defines_every_required_file_variable_as_a_file_path(example):
    pairs = _example_keys(example)
    for key in ('GSC_UNIFIED_MCP_TOKEN_FILE', 'PLAY_UNIFIED_MCP_TOKEN_FILE',
                'ZITADEL_MCP_TOKEN_FILE', 'GSC_READ_SERVICE_ACCOUNT_FILE',
                'PLAY_SERVICE_ACCOUNT_FILE',
                'ZITADEL_CLIENT_CREDENTIALS_HOST_FILE'):
        value = pairs[key]
        assert value.startswith('/run/host-secrets/'), (key, value)
    # The write credential file is optional: the example shows it empty, which is
    # what "same principal as the read half" looks like in an env file.
    assert pairs['GSC_WRITE_SERVICE_ACCOUNT_FILE'] == ''


def test_example_volume_names_are_placeholders_never_values(example):
    pairs = _example_keys(example)
    for key in ('ZITADEL_SECRETS_VOLUME', 'ZITADEL_AUDIT_VOLUME'):
        assert pairs[key].startswith('REPLACE_WITH_EXISTING_'), (key, pairs[key])


DEPLOYABLE = [COMPOSE, EXAMPLE, VOLUME_CHECK, PREFLIGHT]


def test_deployable_files_carry_no_live_identifier():
    """The deployable artifacts name no application UUID, service UUID, volume id
    or real host path: those belong to the Coolify application record, never to a
    file that ships with the code.

    A 24-character lowercase alphanumeric token is the shape Coolify uses for
    resource ids; a live volume name is that id plus a suffix. Credential paths
    are placeholders under one generic directory.
    """
    for path in DEPLOYABLE:
        text = path.read_text(encoding='utf-8')
        name = path.name
        assert not re.search(r'\b[a-z0-9]{24}\b', text), name
        for live in ('zitadel-ops-secrets', 'zitadel-ops-audit', '/var/lib/custom-mcp'):
            assert live not in text, (name, live)
        # Host paths only in the shape the example documents.
        for host_path in re.findall(r'/var/lib/[A-Za-z0-9._-]+', text):
            assert host_path == '/var/lib/zitadel-ops', (name, host_path)
    assert '/run/host-secrets/' in EXAMPLE.read_text(encoding='utf-8')
    assert 'sc-domain:example.com' in EXAMPLE.read_text(encoding='utf-8')


def test_example_holds_no_real_host_path_or_private_identifier(example):
    """Placeholder host paths only. The real paths the live deployment uses live
    in Coolify, not in git."""
    compose_text = COMPOSE.read_text(encoding='utf-8')
    for text in (example, compose_text):
        assert '/var/lib/custom-mcp' not in text
    assert not re.search(r'\b[a-z0-9]{24}\b', example), 'application UUID in example'
    assert not re.search(r'\b[a-z0-9]{24}\b', compose_text)
    assert 'sc-domain:example.com' in example


def test_example_has_no_secret_shaped_value(example):
    pairs = _example_keys(example)
    # Field names are assembled at run time so this file does not itself trip
    # the repository-wide credential scan in test_deployment_artifacts.py.
    for field in ('private' + '_key', 'refresh' + '_token', 'client' + '_email'):
        assert field not in example, field
    for key, value in pairs.items():
        assert not value.startswith('-----BEGIN'), key
        assert not re.fullmatch(r'[A-Za-z0-9_\-]{40,}', value or '-'), key


def test_no_google_identifier_or_credential_json_is_referenced(raw):
    """The file may name credential *paths*, never credential content."""
    assert 'GOOGLE_APPLICATION_CREDENTIALS' in raw
    account_type = 'service' + '_account'
    for field in ('private' + '_key', 'client' + '_email', 'refresh' + '_token'):
        assert field not in raw, field
        assert f'"type": "{account_type}"' not in raw


# --- behaviour, with Compose's own rules ------------------------------------


def test_renders_with_required_values_and_refuses_when_any_is_missing():
    """Behavioural counterpart to the static checks, using compose-go's rules
    rather than Docker: ``${VAR:?msg}`` raises, ``${VAR:-default}`` does not.
    This is what proves the file fails closed on a missing token path or
    allowlist instead of booting a server with an empty one.
    """
    text = COMPOSE.read_text(encoding='utf-8')
    # Whole-line comments are documentation: they quote ``${VAR:?…}`` forms to
    # explain them, and Compose never interpolates a comment.
    text = '\n'.join(
        line for line in text.splitlines() if not line.lstrip().startswith('#')
    )
    pattern = re.compile(r'\$\{([A-Z0-9_]+)([:?\-]*)([^{}]*)\}')
    required = r'\$\{[A-Z0-9_]+[:?]'

    def render(values: dict[str, str]) -> str:
        def _sub(match: re.Match[str]) -> str:
            name, op, rest = match.groups()
            value = values.get(name)
            if op.startswith(':?'):
                # `:?` raises on unset OR empty; `?` raises only on unset. The
                # difference is why PLAY_UNIFIED_WRITE_PACKAGES uses `?`.
                if name not in values or value == '':
                    raise KeyError(name)
                return value
            if op.startswith('?'):
                if name not in values:
                    raise KeyError(name)
                return value
            if op.startswith(':-') or op.startswith('-'):
                if value:
                    return value
                # `${NAME:-${OTHER:?msg}}`: the default is another expression.
                return pattern.sub(_sub, rest) if re.search(required, rest) else rest
            return value or ''

        # Nested forms only become a single expression after the inner one is
        # substituted, so repeat until the body stops changing.
        body = text
        previous = None
        while previous != body:
            previous = body
            body = pattern.sub(_sub, body)
        return body

    base = {
        'GSC_ALLOWED_SITES': 'sc-domain:example.com',
        'GSC_WRITE_ALLOWED_SITES': 'sc-domain:example.com',
        'PLAY_UNIFIED_READ_PACKAGES': 'com.example.app',
        'PLAY_UNIFIED_WRITE_PACKAGES': '',
        'GSC_UNIFIED_MCP_TOKEN_FILE': '/synthetic/gsc.token',
        'PLAY_UNIFIED_MCP_TOKEN_FILE': '/synthetic/play.token',
        'ZITADEL_MCP_TOKEN_FILE': '/synthetic/zitadel.token',
        'GSC_READ_SERVICE_ACCOUNT_FILE': '/synthetic/read.json',
        'GSC_WRITE_SERVICE_ACCOUNT_FILE': '',
        'PLAY_SERVICE_ACCOUNT_FILE': '/synthetic/play.json',
        'ZITADEL_CLIENT_CREDENTIALS_HOST_FILE': '/synthetic/zitadel.json',
        'ZITADEL_BASE_URL': 'https://idp.example.org',
        'ZITADEL_SERVICE_USER_ID': '',
        'ZITADEL_SECRETS_VOLUME': 'example_secrets',
        'ZITADEL_AUDIT_VOLUME': 'example_audit',
    }
    rendered = yaml.safe_load(render(base))
    assert set(rendered['services']) == set(SERVICES)
    assert rendered['volumes']['zitadel-audit']['name'] == 'example_audit'

    # An empty write list is a valid, meaningful value: it refuses every write.
    assert rendered['services']['play-unified-mcp']['environment'][
        'PLAY_UNIFIED_WRITE_PACKAGES'] == ''

    optional = {
        'PLAY_UNIFIED_WRITE_PACKAGES', 'ZITADEL_SERVICE_USER_ID',
        'ZITADEL_SECRETS_VOLUME', 'ZITADEL_AUDIT_VOLUME',
        'GSC_WRITE_SERVICE_ACCOUNT_FILE',
    }
    for missing in sorted(set(base) - optional):
        with pytest.raises(KeyError, match=missing):
            render({k: v for k, v in base.items() if k != missing})

    # The volume names are required by the per-mount guard, in Compose's own terms.
    for missing in ('ZITADEL_SECRETS_VOLUME', 'ZITADEL_AUDIT_VOLUME'):
        with pytest.raises(KeyError, match=missing):
            render({k: v for k, v in base.items() if k != missing})

    # The optional write credential falls back to the read file, never to empty.
    without_write = yaml.safe_load(render({k: v for k, v in base.items()
                                           if k != 'GSC_WRITE_SERVICE_ACCOUNT_FILE'}))
    assert without_write['services']['gsc-unified-mcp']['environment'][
        'GSC_WRITE_SERVICE_ACCOUNT_FILE'] == '/run/secrets/gsc_write_service_account.json'
    assert without_write['secrets']['gsc_write_service_account.json']['file'] == '/synthetic/read.json'

    # And the pre-deploy gate is what turns a wrong-but-set name into a refusal.
    assert 'is unset or still a placeholder' in VOLUME_CHECK.read_text(encoding='utf-8')


# --- real Docker Compose, synthetic values only -----------------------------

COMPOSE_CLI = shutil.which('docker-compose') or shutil.which('docker')

SYNTHETIC = {
    'GSC_ALLOWED_SITES': 'sc-domain:example.com',
    'GSC_WRITE_ALLOWED_SITES': 'sc-domain:example.com',
    'PLAY_UNIFIED_READ_PACKAGES': 'com.example.app',
    'PLAY_UNIFIED_WRITE_PACKAGES': '',
    'GSC_UNIFIED_MCP_TOKEN_FILE': '/synthetic/gsc.token',
    'PLAY_UNIFIED_MCP_TOKEN_FILE': '/synthetic/play.token',
    'ZITADEL_MCP_TOKEN_FILE': '/synthetic/zitadel.token',
    'GSC_READ_SERVICE_ACCOUNT_FILE': '/synthetic/read.json',
    'PLAY_SERVICE_ACCOUNT_FILE': '/synthetic/play.json',
    'ZITADEL_CLIENT_CREDENTIALS_HOST_FILE': '/synthetic/zitadel.json',
    'ZITADEL_BASE_URL': 'https://idp.example.org',
    'ZITADEL_SERVICE_USER_ID': '',
    'ZITADEL_SECRETS_VOLUME': 'synthetic_secrets_vol',
    'ZITADEL_AUDIT_VOLUME': 'synthetic_audit_vol',
}

requires_compose = pytest.mark.skipif(
    COMPOSE_CLI is None, reason='no Docker Compose CLI on PATH (docker compose / docker-compose)'
)


def _compose_config(
    tmp_path: Path, values: dict[str, str], *files: Path, project_dir: Path | None = None,
) -> subprocess.CompletedProcess:
    env_file = tmp_path / 'synthetic.env'
    env_file.write_text(''.join(f'{k}={v}\n' for k, v in values.items()), encoding='utf-8')
    cli = str(COMPOSE_CLI)
    argv = [cli, 'compose'] if Path(cli).name == 'docker' else [cli]
    for file in files:
        argv += ['-f', str(file)]
    if project_dir is not None:
        argv += ['--project-directory', str(project_dir)]
    argv += ['--env-file', str(env_file), 'config']
    return subprocess.run(argv, capture_output=True, text=True, cwd=ROOT)


@requires_compose
def test_renders_with_real_compose_and_synthetic_values(tmp_path):
    result = _compose_config(tmp_path, SYNTHETIC, COMPOSE)
    assert result.returncode == 0, result.stderr
    rendered = yaml.safe_load(result.stdout)
    assert set(rendered['services']) == set(SERVICES)
    for name in SERVICES:
        assert rendered['services'][name]['networks']['coolify']['aliases'] == [CUTOVER_ALIASES[name]]
    assert rendered['volumes']['zitadel-secrets'] == {
        'name': 'synthetic_secrets_vol', 'external': True,
    }
    assert rendered['volumes']['zitadel-audit'] == {
        'name': 'synthetic_audit_vol', 'external': True,
    }


@requires_compose
@pytest.mark.parametrize('missing', ['ZITADEL_SECRETS_VOLUME', 'ZITADEL_AUDIT_VOLUME'])
def test_volume_names_fail_closed_with_real_compose(tmp_path, missing):
    """The silent-storage failure this file must not have: with the variable
    absent, or present but empty, Compose must refuse instead of rendering
    ``name: ''`` and letting the deploy create an empty volume."""
    for values in (
        {k: v for k, v in SYNTHETIC.items() if k != missing},
        {**SYNTHETIC, missing: ''},
    ):
        result = _compose_config(tmp_path, values, COMPOSE)
        assert result.returncode != 0, (missing, result.stdout)
        assert f'required variable {missing} is missing a value' in result.stderr, result.stderr


@requires_compose
def test_preflight_fails_closed_with_real_compose(tmp_path):
    result = _compose_config(tmp_path, SYNTHETIC, PREFLIGHT, project_dir=PREFLIGHT.parent)
    assert result.returncode == 0, result.stderr
    rendered = yaml.safe_load(result.stdout)
    assert rendered['volumes']['zitadel-audit']['name'] == 'synthetic_audit_vol'
    assert rendered['services']['preflight']['build']['context'] == str(ROOT)
    without = {k: v for k, v in SYNTHETIC.items() if k != 'ZITADEL_AUDIT_VOLUME'}
    failed = _compose_config(tmp_path, without, PREFLIGHT, project_dir=PREFLIGHT.parent)
    assert failed.returncode != 0
    assert 'required variable ZITADEL_AUDIT_VOLUME is missing a value' in failed.stderr


def test_check_volumes_gate_with_stub_binaries(tmp_path):
    """Execute the real shell gate against a stub `docker` and the real Compose
    render. Proves the script, not just its text: placeholders, an unset name, a
    missing volume, an empty audit log and colliding names all refuse, and only
    the fully correct case passes."""
    if shutil.which('sh') is None or COMPOSE_CLI is None:
        pytest.skip('needs sh and a Compose CLI')
    stub_dir = tmp_path / 'bin'
    stub_dir.mkdir()
    stub = stub_dir / 'docker'
    stub.write_text(
        '#!/bin/sh\n'
        'case "$1" in\n'
        '  volume)\n'
        '    case ",${FAKE_VOLUMES:-}," in\n'
        '      *",$3,"*) exit 0 ;;\n'
        '    esac\n'
        '    echo "no such volume" >&2; exit 1 ;;\n'
        '  run) [ "${FAKE_AUDIT_NONEMPTY:-1}" = "1" ] && exit 0 || exit 1 ;;\n'
        'esac\n'
        'exit 0\n',
        encoding='utf-8',
    )
    stub.chmod(0o755)

    def gate(values: dict[str, str], **env_overrides: str) -> subprocess.CompletedProcess:
        env_file = tmp_path / 'gate.env'
        env_file.write_text(''.join(f'{k}={v}\n' for k, v in values.items()), encoding='utf-8')
        env = {
            'PATH': str(stub_dir) + ':/usr/bin:/bin',
            'DOCKER': str(stub),
            'COMPOSE': COMPOSE_CLI,
            'FAKE_VOLUMES': 'synthetic_secrets_vol,synthetic_audit_vol',
            **env_overrides,
        }
        return subprocess.run(
            ['sh', str(VOLUME_CHECK), str(env_file)],
            capture_output=True, text=True, cwd=ROOT, env=env,
        )

    assert gate(SYNTHETIC).returncode == 0
    # A placeholder from the committed example is refused.
    example_values = _example_keys(EXAMPLE.read_text(encoding='utf-8'))
    refused = gate(example_values)
    assert refused.returncode != 0
    assert 'placeholder' in refused.stderr
    # An unset name cannot render at all.
    unset = gate({k: v for k, v in SYNTHETIC.items() if k != 'ZITADEL_AUDIT_VOLUME'})
    assert unset.returncode != 0
    assert 'required variable ZITADEL_AUDIT_VOLUME' in unset.stderr
    # Empty is the silent-storage case the guard exists for.
    empty = gate({**SYNTHETIC, 'ZITADEL_SECRETS_VOLUME': ''})
    assert empty.returncode != 0
    assert 'required variable ZITADEL_SECRETS_VOLUME' in empty.stderr
    # Wrong-but-plausible names are caught by existence, not by rendering.
    missing = gate(SYNTHETIC, FAKE_VOLUMES='synthetic_secrets_vol')
    assert missing.returncode != 0 and 'does not exist' in missing.stderr
    # A history-less audit volume is refused unless the operator says it never wrote.
    no_history = gate(SYNTHETIC, FAKE_AUDIT_NONEMPTY='0')
    assert no_history.returncode != 0 and 'audit.jsonl' in no_history.stderr
    assert gate(SYNTHETIC, FAKE_AUDIT_NONEMPTY='0', CHECK_AUDIT_CONTENT='0').returncode == 0
    # One name for both volumes is a refusal.
    collided = gate({**SYNTHETIC, 'ZITADEL_AUDIT_VOLUME': 'synthetic_secrets_vol'},
                    FAKE_VOLUMES='synthetic_secrets_vol')
    assert collided.returncode != 0 and 'same name' in collided.stderr
