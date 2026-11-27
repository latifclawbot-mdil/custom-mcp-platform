# MCP tool permissions — isolated integration experiment

**Observed:** LiteLLM image `ghcr.io/berriai/litellm:v1.111.0`, private disposable PostgreSQL, disposable `gsc-unified` MCP and client in an internal Docker network. All credentials and target properties in the experiment were synthetic. Existing production gateway, database, MCP registrations and provider APIs were not used.

1. Registered an MCP server using API fields `server_name`, `alias`, `transport: http`, `url`, `auth_type: bearer_token`, and `credentials: {auth_value: ...}`. HTTP 201.
2. Created two keys using `object_permission.mcp_servers: [<server UUID>]` and explicit `object_permission.mcp_tool_permissions: {<server UUID>: [<tool names>]}`.
3. `GET /mcp-rest/tools/list?server_id=<uuid>` with the read key returned only `gsc_list_sites`. With the writer key it returned `gsc_list_sites` and `gsc_add_site`.
4. `POST /mcp-rest/tools/call`, key=read, hard-coded name `testgsc-gsc_add_site`: **HTTP 403** with `not allowed for your key/team`.
5. The write key calling that tool against a property outside its server-side write allowlist reached the MCP server and returned HTTP 200 / `isError: true`, `site_not_allowed`. No Google credential was configured and no Google write was issued.
6. A real MCP SDK client connected over `/mcp` using the read key. `tools/list` returned only `testgsc-gsc_list_sites`; a hard-coded `testgsc-gsc_add_site` call returned an MCP error stating the tool is not allowed for that key/team.
7. Test containers and network were removed; production proxy and prior four Google MCP containers were observed running afterward.

This proves the tested per-key policy behavior in isolated **REST and Streamable HTTP MCP** pathways. It is not proof that current production keys, inherited teams/groups, or other API pathways have the same effective grants. Those must be checked on cutover without sending real provider mutations. Explicit key allowlists are required; an omitted or inherited rule must not be assumed read-only.

**Two authentication layers:** a virtual key identifies the client to LiteLLM; a separate private upstream bearer lets LiteLLM reach the MCP server. Use the `x-litellm-api-key` header for the former when client-supplied upstream credentials are in use. If a caller obtains direct upstream access and its bearer, the caller bypasses LiteLLM's per-tool rules.

The exact v1.111.0 tagged source has some error handling that can return an unrestricted tool set for key/JWT auth on unexpected permission-resolution errors. This is a caveat to the tested happy-path behavior, not an assertion that such an error occurred. Source: `litellm/proxy/mcp_server/auth/user_api_key_auth_mcp.py` lines 3225–3284, tag `v1.111.0`.
