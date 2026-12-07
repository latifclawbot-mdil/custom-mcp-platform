"""Deployment invariants for the private ZITADEL MCP service.

The service is agent-directed: ``apply`` + ``agent`` executes writes on the first
call. These checks pin the posture the operator authorised, and pin the parts
that a careless edit could silently break — the private/read-only runtime, the
durable secret sink and audit log actually being writable mounts (the rootfs is
read-only), and every required variable staying required.
"""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'deploy/docker-compose.zitadel.yml'

#: Bash-style interpolation that would otherwise break a plain YAML load.
PLACEHOLDER = re.compile(r'\$\{[^}]*\}')


def _load(text: str | None = None) -> dict:
    """Load the compose file, replacing each ``${VAR}`` with its own name.

    A single shared placeholder would make two different variables compare
    equal, hiding the kind of aliasing this file exists to catch.
    """
    raw = COMPOSE.read_text(encoding='utf-8') if text is None else text

    def _sub(match: re.Match[str]) -> str:
        name = match.group(0)[2:-1].split(':')[0].split('-')[0]
        return f'value-of-{name}'

    return yaml.safe_load(PLACEHOLDER.sub(_sub, raw))


@pytest.fixture(scope='module')
def cfg() -> dict:
    return _load()


@pytest.fixture(scope='module')
def service(cfg) -> dict:
    assert set(cfg['services']) == {'zitadel-ops-mcp'}
    return cfg['services']['zitadel-ops-mcp']


def test_zitadel_compose_is_private_and_read_only(service, cfg):
    env = service['environment']
    assert 'ports' not in service
    assert 'hostname' not in service
    assert service['expose'] == ['8080']
    assert service['read_only'] is True
    assert service['user'] == '10001:10001'
    assert service['cap_drop'] == ['ALL']
    assert 'no-new-privileges:true' in service['security_opt']
    # Required-variable syntax is checked on the raw text; _load() substitutes
    # every ``${...}`` before parsing.
    raw = COMPOSE.read_text(encoding='utf-8')
    assert '${ZITADEL_BASE_URL:?' in raw
    assert '${ZITADEL_SERVICE_USER_ID:-}' in raw
    assert env['MCP_HTTP_AUTH_TOKEN_FILE'] == '/run/secrets/zitadel_mcp_token'
    assert env['ZITADEL_AUTH_METHOD'] == 'client_credentials'
    assert env['ZITADEL_CLIENT_CREDENTIALS_FILE'] == '/run/secrets/zitadel_client_credentials.json'
    assert 'MCP_HTTP_AUTH_TOKEN' not in env
    assert 'ZITADEL_CLIENT_SECRET' not in env
    assert set(service['secrets']) == {'zitadel_mcp_token', 'zitadel_client_credentials.json'}
    assert cfg['networks']['coolify']['external'] is True
    alias = service['networks']['coolify']['aliases'][0]
    assert alias == 'zitadel-ops-mcp'
    assert alias in env['MCP_HTTP_ALLOWED_HOSTS'].split(',')
    assert all(set(x) == {'file'} for x in cfg['secrets'].values())


def test_agent_writes_are_enabled_explicitly_not_by_default(service):
    """The write posture is two literal values, not interpolated variables.

    ``apply`` alone stays ``signed`` in the server, so pinning ``agent`` here
    keeps the decision a reviewed line rather than something an env file can
    flip. ``none`` must never appear: it is a startup error with ``apply``.
    """
    env = service['environment']
    assert env['ZITADEL_MCP_MODE'] == 'apply'
    assert env['ZITADEL_MCP_APPROVAL'] == 'agent'
    for name in ('ZITADEL_MCP_MODE', 'ZITADEL_MCP_APPROVAL'):
        assert '${' not in env[name], f'{name} must be a literal, not interpolated'


def test_no_approval_material_is_configured_for_agent_mode(service, cfg):
    """``agent`` needs no verifier or replay store, and refuses one.

    Leaving a stale ``ZITADEL_MCP_APPROVER_*`` variable or a signed-mode replay
    store in place would make the server refuse to start rather than silently
    ignore it.
    """
    env = service['environment']
    for name in env:
        assert not name.startswith('ZITADEL_MCP_APPROVER_'), name
    assert 'ZITADEL_MCP_APPROVAL_STORE_DIR' not in env
    assert 'ZITADEL_MCP_APPROVAL_SECRET_FILE' not in env
    # No approver key or replay store may be mounted either.
    assert set(service['secrets']) == {'zitadel_mcp_token', 'zitadel_client_credentials.json'}
    assert set(cfg['secrets']) == {'zitadel_mcp_token', 'zitadel_client_credentials.json'}


def test_secret_sink_is_configured_at_an_absolute_path(service):
    """Without this the three secret-returning writes are not advertised at all."""
    env = service['environment']
    sink = env['ZITADEL_MCP_SECRET_SINK_DIR']
    assert sink.startswith('/'), 'the sink check requires an absolute path'
    assert '${' not in sink
    # The server opens the sink with O_DIRECTORY|O_NOFOLLOW and requires mode
    # 0700 owned by uid 10001; a directory under /tmp would be tmpfs and lose
    # every delivered secret on restart, so the sink must be a volume path.
    assert not sink.startswith('/tmp'), 'a tmpfs sink loses secrets on restart'
    assert sink.startswith('/var/lib/zitadel-ops/'), sink


def test_writable_state_lives_on_volumes_not_the_read_only_rootfs(service):
    """``read_only: true`` means only volumes/tmpfs are writable.

    The sink creates files and the audit sink appends; both paths must be a
    volume mount target, otherwise the sink fails its startup check and the
    audit log silently loses every record (AuditSink logs and swallows OSError).
    """
    env = service['environment']
    mounts = {}
    for entry in service['volumes']:
        source, target = entry.split(':', 1)
        mounts[target.rstrip('/')] = source

    for name in ('ZITADEL_MCP_SECRET_SINK_DIR', 'ZITADEL_MCP_AUDIT_LOG'):
        path = env[name]
        target = next(
            (t for t in mounts if path == t or path.startswith(t + '/')),
            None,
        )
        assert target is not None, f'{name}={path} is not on a writable volume'
        assert not mounts[target].startswith(('/tmp', '/dev/shm')), name
        assert mounts[target].split(':')[0] not in ('.', '..'), (
            f'{name} must not use a repository-relative bind mount'
        )

    # The audit volume holds a directory; the sink volume holds the directory
    # itself. Both are named volumes so Docker, not the host, owns them — a host
    # bind mount would arrive with host ownership/mode that the sink refuses.
    assert env['ZITADEL_MCP_SECRET_SINK_DIR'].rstrip('/') in mounts
    audit_dir = env['ZITADEL_MCP_AUDIT_LOG'].rsplit('/', 1)[0]
    assert audit_dir in mounts


def test_volumes_are_named_and_declared_with_stable_names(service, cfg):
    volumes = cfg['volumes']
    assert set(volumes) == {'zitadel-secrets', 'zitadel-audit'}
    for spec in volumes.values():
        # A fixed ``name:`` survives a project rename / compose file move; an
        # anonymous or project-prefixed volume would orphan the sink on recreate.
        assert spec['name'].startswith('zitadel-ops-'), spec
        extra = set(spec) - {'name'}
        assert not extra, f'unexpected volume options {extra}'
    used = {entry.split(':', 1)[0] for entry in service['volumes']}
    assert used == set(volumes)


def test_volume_initialisation_is_documented(service):
    """The image defines neither directory, so the operator must chown them.

    Docker materialises a named volume root:root 0755, which the sink refuses.
    The container cannot fix it (uid 10001, no CAP_CHOWN), so the exact one-time
    commands must be in the file: undocumented, the service fails to start with
    a permission error on first deploy.
    """
    text = COMPOSE.read_text(encoding='utf-8')
    assert 'Volume initialisation' in text
    assert 'chown 10001:10001' in text
    assert 'chmod 0700' in text
    # The commands must name the actual volume names, or an operator following
    # them initialises a directory the service never mounts.
    for volume in (service['volumes']):
        source, target = volume.split(':', 1)
        assert f'{source}:' in text, f'{source} is not named in the init commands'
        assert target in text, f'{target} is not named in the init commands'


def test_required_variables_fail_compose_config_when_unset(cfg):
    """``:?`` is the only interpolation form that aborts ``compose config``.

    A ``:-`` default on the issuer or on either secret file would start the
    service with an empty value or a nonexistent file instead of refusing.
    """
    # Compare against the raw text: _load() has already replaced each ``${...}``.
    raw = COMPOSE.read_text(encoding='utf-8')
    required = ['ZITADEL_BASE_URL', 'ZITADEL_MCP_TOKEN_FILE',
                'ZITADEL_CLIENT_CREDENTIALS_HOST_FILE']
    for var in required:
        assert f'${{{var}:?' in raw, f'{var} must be required (:?), not defaulted'
    # Each required file variable is bound to its secret's ``file:``, so an
    # operator sets one name and both the secret and the mount follow it.
    secrets = cfg['secrets']
    for var, secret in (('ZITADEL_MCP_TOKEN_FILE', 'zitadel_mcp_token'),
                        ('ZITADEL_CLIENT_CREDENTIALS_HOST_FILE',
                         'zitadel_client_credentials.json')):
        assert secrets[secret]['file'].startswith('value-of-' + var), secrets[secret]
        assert f'{secret}:\n    file: "${{{var}:?' in raw, secret

    # And the file must contain exactly those required variables, so a variable
    # added with ``:-`` elsewhere cannot slip in as an unnoticed default.
    declared = re.findall(r'\$\{([A-Z0-9_]+)(:[-?])', raw)
    required_names = {name for name, op in declared if op == ':?'}
    optional_names = {name for name, op in declared if op == ':-'}
    assert required_names == set(required)
    assert optional_names == {'ZITADEL_SERVICE_USER_ID'}, optional_names


def test_required_variables_abort_a_real_config_render(tmp_path):
    """Behavioural counterpart: render the file with each required var missing.

    Uses compose-go's rules rather than Docker, which is not available in CI:
    ``${VAR:?msg}`` raises, ``${VAR:-default}`` does not.
    """
    text = COMPOSE.read_text(encoding='utf-8')
    pattern = re.compile(r'\$\{([A-Z0-9_]+)([:?\-]+)([^}]*)\}')

    def render(values: dict[str, str]) -> str:
        def _sub(match: re.Match[str]) -> str:
            name, op, rest = match.groups()
            value = values.get(name)
            if op.startswith(':?') and not value:
                raise KeyError(name)
            if op.startswith(':-'):
                return value or rest
            return value or ''

        return pattern.sub(_sub, text)

    base = {
        'ZITADEL_BASE_URL': 'https://idp.example.org',
        'ZITADEL_SERVICE_USER_ID': '',
        'ZITADEL_MCP_TOKEN_FILE': '/run/host-secrets/zitadel.token',
        'ZITADEL_CLIENT_CREDENTIALS_HOST_FILE': '/run/host-secrets/zitadel.json',
    }
    rendered = yaml.safe_load(render(base))
    env = rendered['services']['zitadel-ops-mcp']['environment']
    assert env['ZITADEL_BASE_URL'] == 'https://idp.example.org'
    assert env['ZITADEL_MCP_MODE'] == 'apply'
    assert env['ZITADEL_MCP_APPROVAL'] == 'agent'

    for missing in ('ZITADEL_BASE_URL', 'ZITADEL_MCP_TOKEN_FILE',
                    'ZITADEL_CLIENT_CREDENTIALS_HOST_FILE'):
        with pytest.raises(KeyError, match=missing):
            render({k: v for k, v in base.items() if k != missing})

    # The optional user id renders to an empty string, which the server accepts
    # for client_credentials only; it must never be a placeholder value.
    explicit = render({**base, 'ZITADEL_SERVICE_USER_ID': '1234'})
    assert '"1234"' in explicit


def test_compose_declares_a_project_name(cfg):
    """An explicit ``name:`` keeps volume references stable across directories."""
    assert cfg['name'] == 'custom-mcp-zitadel'


def test_no_admin_credential_or_identifier_is_committed(cfg):
    """The five admins' identifiers and per-admin credentials stay out of git.

    A numeric ZITADEL id is 18-19 digits; any long digit run in this file means
    an identity was pasted in instead of being supplied at run time.
    """
    text = COMPOSE.read_text(encoding='utf-8')
    assert not re.search(r'\b\d{9,}\b', text), 'a ZITADEL identifier is committed'
    assert 'ZITADEL_ADMIN' not in text.upper(), 'a per-admin credential is committed'
