"""Deployment invariants for the private ZITADEL MCP read-only pilot."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_zitadel_compose_is_private_read_only_and_file_based():
    cfg = yaml.safe_load((ROOT / 'deploy/docker-compose.zitadel.yml').read_text())
    assert set(cfg['services']) == {'zitadel-ops-mcp'}
    service = cfg['services']['zitadel-ops-mcp']
    env = service['environment']
    assert 'ports' not in service
    assert service['read_only'] is True
    assert service['user'] == '10001:10001'
    assert service['cap_drop'] == ['ALL']
    assert 'no-new-privileges:true' in service['security_opt']
    assert env['ZITADEL_MCP_MODE'] == 'read'
    assert env['ZITADEL_BASE_URL'].startswith('${ZITADEL_BASE_URL:?')
    assert env['ZITADEL_SERVICE_USER_ID'] == '${ZITADEL_SERVICE_USER_ID:-}'
    assert env['MCP_HTTP_AUTH_TOKEN_FILE'] == '/run/secrets/zitadel_mcp_token'
    assert env['ZITADEL_CLIENT_CREDENTIALS_FILE'] == '/run/secrets/zitadel_client_credentials.json'
    assert 'MCP_HTTP_AUTH_TOKEN' not in env
    assert 'ZITADEL_CLIENT_SECRET' not in env
    assert set(service['secrets']) == {'zitadel_mcp_token', 'zitadel_client_credentials.json'}
    assert cfg['networks']['coolify']['external'] is True
    alias = service['networks']['coolify']['aliases'][0]
    assert alias == 'zitadel-ops-mcp'
    assert alias in env['MCP_HTTP_ALLOWED_HOSTS'].split(',')
    assert all(set(x) == {'file'} for x in cfg['secrets'].values())
