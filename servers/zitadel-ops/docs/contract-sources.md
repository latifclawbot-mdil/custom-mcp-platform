# Where the API contracts came from, and how confident each is

Every request shape this server sends was taken from ZITADEL's published
protobuf definitions at the pinned release (**v4.20.5**, tag
`https://github.com/zitadel/zitadel/tree/v4.20.5/proto/zitadel`) or verified
with an unauthenticated request against the target instance. Nothing was
inferred from memory. Confidence is stated per endpoint because the groups are
not equally strong.

## Path liveness, checked unauthenticated against the instance

An unauthenticated request distinguishes "route does not exist" (404, the
router has no handler) from "route exists, needs a token" (401). Measured:

| Request | Status | Meaning |
| --- | --- | --- |
| `POST /v2/projects/_search` | **404** | does not exist |
| `POST /v2/users/1/grants/_search` | **404** | does not exist |
| `POST /zitadel.project.v2.ProjectService/ListProjects` | 401 | exists (Connect) |
| `POST /zitadel.application.v2.ApplicationService/CreateApplication` | 401 | exists (Connect) |
| `POST /zitadel.application.v2.ApplicationService/ListApplications` | 401 | exists (Connect) |
| `POST /zitadel.application.v2.ApplicationService/GetApplication` | 401 | exists (Connect) |
| `POST /zitadel.authorization.v2.AuthorizationService/CreateAuthorization` | 401 | exists (Connect) |
| `POST /zitadel.authorization.v2.AuthorizationService/ListAuthorizations` | 401 | exists (Connect) |
| `POST /v2/users/1/secret` | 401 | exists (REST) |
| `POST /v2/users/1/pats`, `POST /v2/users/pats/search` | 401 | exist (not implemented here) |
| `POST /v2/users/new`, `POST /v2/users`, `GET /v2/users/1` | 401 | exist (REST) |
| `GET /v2/settings`, `POST /v2/organizations/_search` | 401 | exist (REST) |

The two REST routes the previous version of this server used are therefore
**removed from the code**, not kept with a "medium confidence" note: they
returned 404 on the very instance the deployment targets.

## Sources

| Source | Used for |
| --- | --- |
| `proto/zitadel/user/v2/user_service.proto` | `CreateUser`, `GetUserByID`, `ListUsers`, `UpdateUser` (PATCH), `DeactivateUser`, `ReactivateUser`, `DeleteUser`, `AddSecret`, request/response messages and `google.api.http` paths |
| `proto/zitadel/user/v2/query.proto`, `user.proto` | `SearchQuery` oneof, `User`, `HumanUser`, `MachineUser`, `AccessTokenType` |
| `proto/zitadel/object/v2/object.proto` | `ListQuery`, `Details`, `Organization`, `TextQueryMethod` |
| `proto/zitadel/org/v2/org_service.proto` | `ListOrganizations` → `POST /v2/organizations/_search`; `AddOrganization` → `POST /v2/organizations` (`success_code: 201`, body `{name, admins?, organization_id?, org_id?}`, response `{details, organizationId, createdAdmins}`); `UpdateOrganization` → **`post`** `/v2/organizations/{organization_id}` (body `{organization_id (path), name}`, response `{changeDate}`) |
| `proto/zitadel/org/v2/query.proto` | `SearchQuery.id_query` → `OrganizationIDQuery {id}`, used for the by-id read-back (there is no `GetOrganization`) |
| `proto/zitadel/user/v2/user_service.proto` (key/PAT section), `user/v2/key.proto`, `user/v2/pat.proto` | `AddKey` → `POST /v2/users/{user_id}/keys` (body `{user_id, expiration_date (timestamp.required), public_key?}`, response `{creation_date, key_id, key_content}`); `ListKeys` → `POST /v2/users/keys/search` (body `{pagination, sorting_column?, filters?}`, response `{pagination, result: [Key]}`); `AddPersonalAccessToken` → `POST /v2/users/{user_id}/pats` (body `{user_id, expiration_date (timestamp.required)}`, response `{creation_date, token_id, token}`); `ListPersonalAccessTokens` → `POST /v2/users/pats/search`; `KeysSearchFilter.user_id_filter`/`PersonalAccessTokensSearchFilter.user_id_filter` → `{userIdFilter: {id}}` |
| `proto/zitadel/filter/v2/filter.proto` | `PaginationRequest`/`PaginationResponse`, `IDFilter {id}` |
| `proto/zitadel/settings/v2/settings_service.proto` | `GetGeneralSettings` → `GET /v2/settings` |
| `proto/zitadel/project/v2/project_service.proto`, `project/v2/query.proto` | `ListProjects`, `CreateProject`, `UpdateProject`, `GetProject`, `AddProjectRole`, `ListProjectRoles`, their request/response messages, `Project`, `ProjectRole`, `ProjectRoleSearchFilter` (oneof), `ProjectRoleKeyFilter`/`ProjectRoleDisplayNameFilter`, `PrivateLabelingSetting`, `ProjectState` |
| `proto/zitadel/application/v2/application_service.proto`, `application/v2/application.proto`, `application/v2/api.proto`, `application/v2/oidc.proto` | `CreateApplication` (both `api_configuration` and `oidc_configuration` oneofs), `GetApplication`, `GenerateClientSecret`, `Application`, `OIDCConfiguration`, `CreateOIDCApplicationRequest`/`Response`, `OIDCResponseType`/`OIDCGrantType`/`OIDCApplicationType`/`OIDCAuthMethodType`/`OIDCVersion`/`OIDCTokenType` |
| `proto/zitadel/filter/v2/filter.proto` | `PaginationRequest`/`PaginationResponse`, `TextFilterMethod` (the `TEXT_FILTER_METHOD_*` names used by the project-role filters — a different enum from the user API's `TEXT_QUERY_METHOD_*`) |
| `proto/zitadel/authorization/v2/authorization_service.proto`, `authorization/v2/authorization.proto` | `ListAuthorizations`, `CreateAuthorization`, `AuthorizationsSearchFilter.inUserIds`, `Authorization` |
| `proto/zitadel/filter/v2/filter.proto` | `PaginationRequest`/`PaginationResponse`, `InIDsFilter` |
| ZITADEL docs: `zitadel.com/docs/guides/integrate/service-accounts/private-key-jwt`, `…/client-credentials`, `apis/openidoauth/authn-methods`, `apis/openidoauth/endpoints`, `guides/integrate/zitadel-apis/access-zitadel-apis` | The two token grants: JWT-bearer assertion claims, `client_credentials`, the `client_secret_basic` header form, and the reserved `urn:zitadel:iam:org:project:id:zitadel:aud` audience scope required for API access |
| ZITADEL docs: `zitadel.com/docs/apis/v2`, per-operation pages (`…/ProjectService.ListProjects`, `…/ApplicationService.ListApplications`/`CreateApplication`/`GetApplication`, `…/AuthorizationService.ListAuthorizations`/`CreateAuthorization`, `…/UserService.AddSecret`) | Connect path form, the `Connect-Protocol-Version: 1` header, and response field names compared against the published examples |

The test fake (`tests/fake_zitadel.py`) implements the same shapes — including
the Connect paths with the protocol-version check and 404s for the removed REST
routes — so a test failure means the *server* diverges from this document, not
that the fake proves ZITADEL agrees.

## Confidence by endpoint

**High — protobuf path and body both explicit, and the path answered 401
(unauthenticated) on the target instance:**

- `POST /v2/users/new` (`CreateUser`, REST): body
  `{human: {profile, email, password?|hashedPassword?, ...},
  organizationId?, username?, machine?}`. Exactly one of `human`/`machine`.
  `machine` = `{name, description?, accessTokenType?}`. Profile requires
  `givenName` + `familyName`; email requires `email` plus one of
  `sendCode`/`returnCode`/`isVerified`. This server sends `sendCode: {}` or
  `isVerified: true` and never a password. Response `{id, creationDate,
  emailCode?, phoneCode?}`.
- `GET /v2/users/{user_id}` (`GetUserByID`): response `{details, user: {...}}`.
- `POST /v2/users` (`ListUsers`): body `{query: {offset, limit}, queries: [...]}`;
  response `{details: {totalResult}, result: [User]}`.
- `PATCH /v2/users/{user_id}` (`UpdateUser`): body `{human: {profile: {...}}}`.
- `POST /v2/users/{user_id}/deactivate` / `/reactivate`: empty body, `{details}`.
- `DELETE /v2/users/{user_id}` (`DeleteUser`): 200 with `{details}`; 404 when the
  id does not exist.
- `POST /v2/users/{user_id}/secret` (`AddSecret`): empty body; response
  `{creationDate, clientSecret}` — the secret is shown once.
- `POST /v2/organizations/_search`: response `{details, result: [...]}`.
- `GET /v2/settings`: `defaultOrganizationId` (current) and deprecated
  `defaultOrgId`; the server accepts either.

**High for the path (401 measured) and the body (from the v4.20.5 protos, and
matching the published reference pages' response examples), but not exercised
against a live service account:**

- `POST /zitadel.project.v2.ProjectService/ListProjects` (Connect). Body
  `{pagination: {offset, limit}, filters: [{organizationIdFilter:
  {organizationId}}]}`; response `{pagination: {totalResult, appliedLimit},
  projects: [{projectId, organizationId, name, state, grantedOrganizationId}]}`.
- `POST /zitadel.application.v2.ApplicationService/ListApplications` (Connect).
  Body `{pagination, filters: [{projectIdFilter: {projectId}}]}`; response
  `{pagination, applications: [{applicationId, projectId, name, state,
  apiConfiguration: {clientId, authMethodType} |
  oidcConfiguration: {clientId, redirectUris, …} | samlConfiguration: {…}}]}`.
  The three configurations are an exhaustive `oneof`, so exactly one is set; the
  listing projects `clientId` from `apiConfiguration` or `oidcConfiguration` (a
  SAML application has none) and nothing else from either — no secret, no
  redirect URI — so an OIDC client's id is readable after creation.
- `POST /zitadel.application.v2.ApplicationService/CreateApplication` (Connect).
  Body `{projectId, name, apiConfiguration: {authMethodType}}`; response
  `{applicationId, creationDate, apiConfiguration: {clientId, clientSecret?}}`
  (`clientSecret` only with `API_AUTH_METHOD_TYPE_BASIC`).
- `POST /zitadel.application.v2.ApplicationService/GetApplication`.
  Body `{applicationId}`; response `{application: Application}`. Used as the
  read-back after create (project id and name compared); a failed read-back is
  reported as unverified, never as a create failure.
- `POST /zitadel.application.v2.ApplicationService/GenerateClientSecret`.
  Body `{applicationId, projectId}`; response `{clientSecret, creationDate}`.
- `POST /zitadel.authorization.v2.AuthorizationService/ListAuthorizations`.
  Body `{pagination, filters: [{inUserIds: {ids: [userId]}}]}`; response
  `{pagination, authorizations: [{id, project: {id, name}, organization:
  {id, name}, user: {...}, roles: [{key}], state}]}`.
- `POST /zitadel.authorization.v2.AuthorizationService/CreateAuthorization`.
  Body `{userId, projectId, organizationId, roleKeys: [...]}`; response
  `{id, creationDate}`.
- `POST /zitadel.project.v2.ProjectService/CreateProject` (Connect). Body
  `{organizationId, name, projectRoleAssertion?, authorizationRequired?,
  projectAccessRequired?, privateLabelingSetting?}` — `organization_id` and
  `name` are `REQUIRED` (`min_len 1, max_len 200`), the three booleans default
  false, `project_id` is an *optional input* in the proto and deliberately not
  accepted from a caller; response `{projectId, creationDate}`.
- `POST /zitadel.project.v2.ProjectService/UpdateProject` (Connect). Body
  `{projectId, name?, projectRoleAssertion?, authorizationRequired?,
  projectAccessRequired?, privateLabelingSetting?}` — every setting is
  `optional` in v4.20.5, so an omitted one means *unchanged*; response
  `{changeDate}`.
- `POST /zitadel.project.v2.ProjectService/GetProject` (Connect). Body
  `{projectId}`; response `{project: Project}`. Used only as a read-back.
- `POST /zitadel.project.v2.ProjectService/AddProjectRole` (Connect). Body
  `{projectId, roleKey, displayName, group?}` (`role_key` and `display_name`
  `REQUIRED`, `min_len 1, max_len 200`; `group` `max_len 200`); response
  `{creationDate}` — **no role id**, so success is only knowable from a
  `ListProjectRoles` read-back. "The key must be unique within the project."
- `POST /zitadel.project.v2.ProjectService/ListProjectRoles` (Connect). Body
  `{projectId, pagination?, sortingColumn?, filters?:
  [{roleKeyFilter: {key, method}} | {displayNameFilter: {displayName,
  method}}]}` — `ProjectRoleSearchFilter` is a `oneof`; response
  `{pagination, projectRoles: [{projectId, key, displayName, group,
  creationDate, changeDate}]}`. The methods are `TEXT_FILTER_METHOD_*`
  (`filter.v2.TextFilterMethod`), **not** the user API's
  `TEXT_QUERY_METHOD_*`.
- `POST /zitadel.application.v2.ApplicationService/CreateApplication` with
  `oidcConfiguration` (Connect). Body `{projectId, name, oidcConfiguration:
  {redirectUris, responseTypes, grantTypes, applicationType, authMethodType,
  postLogoutRedirectUris?, developmentMode?, accessTokenType?,
  accessTokenRoleAssertion?, idTokenRoleAssertion?}}`; response
  `{applicationId, creationDate, oidcConfiguration: {clientId, clientSecret?,
  nonCompliant, complianceProblems}}`. Contract details relied on:
  `response_types` items may not be `OIDC_RESPONSE_TYPE_UNSPECIFIED`
  (`not_in: [0]`), so the default is `OIDC_RESPONSE_TYPE_CODE`;
  `OIDCGrantType` 0 is `AUTHORIZATION_CODE` (a real value), so an unset list and
  that one value are indistinguishable and the default is that value;
  `OIDCVersion` has exactly one value; `clientSecret` is returned only for
  `OIDC_AUTH_METHOD_TYPE_BASIC`/`_POST`. The v1 `OIDCConfig` field names
  (`devMode`, `applicationType`/`authMethodType` as different enums) are not
  sent. Whether response/grant/application-type *combinations* are allowed is
  enforced by the instance, not re-implemented here — its 4xx is surfaced with
  the status and without the provider text (the body may quote the secret).

**Contract-safe but not liveness-checked by this change** (no new unauthenticated
probe was sent when these tools were added; the evidence is the v4.20.5 protos
plus the in-repo fake that validates the same rules):

- `ProjectService/CreateProject`, `UpdateProject`, `GetProject`,
  `AddProjectRole`, `ListProjectRoles`, and `ApplicationService/CreateApplication`
  with an `oidcConfiguration`. These live on Connect services whose routes are
  generated from the service definition, exactly like the `ListProjects` route
  in the table above that *was* measured 401; a probe is listed as a
  verification obligation below rather than asserted here.

**High for the path (401 measured) and the body (from the v4.20.5 protos, and
matching the published reference pages' response examples), but not exercised
against a live service account:**

- `POST /v2/organizations` (`AddOrganization`). Body `{name}` (the server never
  sends `admins`, `organization_id` or the deprecated `org_id`). Success is
  **201** with `{details: {sequence, creationDate, resourceOwner},
  organizationId, createdAdmins}`. The id is validated as numeric before the
  read-back.
- `POST /v2/organizations/{organization_id}` (`UpdateOrganization`). Body
  `{name}`; response `{changeDate}`. Declared `post:`, not `patch:`. A 404 is
  "no such organization", 409 "name already taken"; neither is reported as a
  successful rename.
- `POST /v2/users/{user_id}/keys` (`AddKey`). Body
  `{userId, expirationDate, publicKey?}` — `expiration_date` is
  `timestamp.required` in the proto, and `publicKey` is `bytes` (base64 in JSON).
  Response `{creationDate, keyId, keyContent}`, where `keyContent` is `bytes`
  (base64 in JSON) holding the service-account key document. The server decodes
  it before writing it to the sink.
- `POST /v2/users/keys/search` (`ListKeys`). Body
  `{pagination: {offset, limit}, filters: [{userIdFilter: {id}}]}`; response
  `{pagination: {totalResult, appliedLimit}, result: [Key]}` with
  `Key {creationDate, changeDate, id, userId, organizationId, expirationDate}`.
  The route is instance-wide: scoping is the body filter, not a path segment.
- `POST /v2/users/{user_id}/pats` (`AddPersonalAccessToken`). Body
  `{userId, expirationDate}`; response `{creationDate, tokenId, token}`.
- `POST /v2/users/pats/search` (`ListPersonalAccessTokens`). Same shape as
  `ListKeys`, `result: [PersonalAccessToken]`; never carries `token`.

**Not verified at all:** whether the live instance's grpc-gateway renders
`key_content` exactly as standard protojson base64 (the server also accepts an
already-decoded document, which cannot be confused with base64 because `{` is
not in the base64 alphabet), and whether `AddKey` with a caller-supplied
`public_key` returns a `keyContent` at all. Neither path returns or stores that
value; both are stated in `docs/limitations.md`.

**Not implemented, deliberately:**

- Audit log / events reads, sessions, user metadata, IdP configuration, project
  grants, authentication factors — version-dependent or out of scope.
- Project delete/deactivate/activate, project grants, project-role update and
  remove, application update/delete/activate/deactivate, SAML application
  creation; key/PAT **revocation** (creation and listing are implemented);
  organization deactivate/activate/delete, domains, metadata and settings;
  passwords, email/phone/MFA/IdP writes; instance settings writes.

## Verification obligations before first real use

0. Unauthenticated `POST` to the five new Connect methods (expect 401, not 404)
   before trusting them on the live instance — the same probe the existing table
   records for the other routes.
1. `zitadel_whoami` and `zitadel_health` against the real instance.
2. `zitadel_list_users` and `zitadel_get_default_organization` (the latter needs
   `policy.read` on the service account).
3. `zitadel_list_projects`, `zitadel_list_applications` and
   `zitadel_list_user_authorizations` — the Connect calls. A 404 here means a
   contract mismatch to fix, not a permission bug; a 401/403 means the service
   account lacks `project.read`/`project.app.read`/`user.grant.read`.
4. The M2M flow in a scratch organization: `create_machine_user` →
   `add_machine_secret` → `create_personal_access_token` (and
   `create_machine_key`) → `create_api_application` → `create_authorization`,
   each step approved, and then authenticate as the new client once with the
   client secret, the PAT and the key. Confirm the destination file holds a key
   document ZITADEL accepts (`type: serviceaccount`) and that the PAT is a
   single bearer string.
   The web-client flow, likewise in a scratch org: `create_project` →
   `add_project_role` → `create_oidc_application` (a `BASIC` web client **and**
   a `NONE` public client, since the latter issues no secret) →
   `create_authorization`, then run one authorization-code login against the
   new client and confirm the token carries the role. Then
   `update_project` with a single setting and confirm via `list_projects` that
   the other settings did not change. A 404 on any of these Connect calls means
   a contract mismatch to fix, not a permission bug; a 403 means the service
   account lacks `project.create`/`project.write`/`project.role.write`/
   `project.app.write` in that organization.
5. One approved human write and one approved `delete_user` in a scratch org,
   observing the read-back result.
6. Organization create and rename in a scratch instance: `create_organization`,
   confirm the read-back is `verified: true`, then `update_organization_name`
   and confirm the default domain/login-suffix change the proto documents.
7. Confirm the service account holds the *minimum* roles: reads want
   `user.read`/`project.read`-class permissions; writes want `user.write`,
   `user.delete`, `project.app.write`, `user.grant.write`, `org.create`,
   `org.write` scoped to the organizations the operator names. The server cannot
   verify its own privilege and does not claim to.
