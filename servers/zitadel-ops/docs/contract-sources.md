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
| `proto/zitadel/org/v2/org_service.proto` | `ListOrganizations` → `POST /v2/organizations/_search` |
| `proto/zitadel/settings/v2/settings_service.proto` | `GetGeneralSettings` → `GET /v2/settings` |
| `proto/zitadel/project/v2/project_service.proto`, `project/v2/query.proto` | `ListProjects` request/response, `ProjectSearchFilter.organizationIdFilter`, `Project` |
| `proto/zitadel/application/v2/application_service.proto`, `application/v2/application.proto`, `application/v2/api.proto` | `CreateApplication`, `ListApplications`, `GenerateClientSecret`, `APIConfiguration`, `APIAuthMethodType` |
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
  apiConfiguration: {clientId, authMethodType}}]}`.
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

**Not implemented, deliberately:**

- Audit log / events reads, sessions, user metadata, IdP configuration, project
  grants, authentication factors — version-dependent or out of scope.
- Any project/application/grant write other than API application creation and
  secret rotation; machine keys and PATs; passwords, email/phone/MFA/IdP writes;
  instance settings writes.

## Verification obligations before first real use

1. `zitadel_whoami` and `zitadel_health` against the real instance.
2. `zitadel_list_users` and `zitadel_get_default_organization` (the latter needs
   `policy.read` on the service account).
3. `zitadel_list_projects`, `zitadel_list_applications` and
   `zitadel_list_user_authorizations` — the Connect calls. A 404 here means a
   contract mismatch to fix, not a permission bug; a 401/403 means the service
   account lacks `project.read`/`project.app.read`/`user.grant.read`.
4. The M2M flow in a scratch organization: `create_machine_user` →
   `add_machine_secret` → `create_api_application` → `create_authorization`,
   each step approved, and then authenticate as the new client once.
5. One approved human write and one approved `delete_user` in a scratch org,
   observing the read-back result.
6. Confirm the service account holds the *minimum* roles: reads want
   `user.read`/`project.read`-class permissions; writes want `user.write`,
   `user.delete`, `project.app.write`, `user.grant.write` scoped to the
   organizations the operator names. The server cannot verify its own privilege
   and does not claim to.
