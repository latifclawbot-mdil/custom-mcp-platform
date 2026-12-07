"""Credential acquisition — two credentials, two scope requests, both lazy.

**What a scope is, and is not.** A scope is a *ceiling requested of the OAuth
token endpoint*: it bounds what the issued access token may be used for. It is
**not** the permission boundary and it does not establish authorisation.
Whether a token can actually read or mutate a given Search Console property is
decided by Google IAM and the property's own user/permission list, which this
process cannot inspect without an extra API call. So the truthful statement is:
this module *requests* ``webmasters.readonly`` for reads and ``webmasters`` for
writes; it does not, and cannot, prove that Google granted either, nor that the
principal is a user of any allowlisted property. A call refused by Google comes
back as ``unauthorized``/``not_found`` from the client, which is where that
truth is observed.

**The two halves stay split by credential object.** The read client's session
carries the read credential; the write client's session carries the write
credential. Neither is shared with the other, and no code path here can attach
the read token to a PUT/DELETE or the write token to a GET. That split is
structural, not a scope check.

**Laziness.** Nothing here runs at import. Each session is built on the first
*validated* call to that half, so a call refused by an allowlist, by argument
validation, or by the scope check below performs no credential lookup at all —
no surprise token refreshes for calls that were never going to be made.

**Declared-scope checking (fail-closed where enforceable).** When the resolved
credential exposes a ``scopes`` attribute, that set is checked and a credential
declaring anything outside its half's expected set is refused rather than used.
Two honest caveats:

* ``scopes`` on a credential object is the set the client *intends to request*
  (and, for user credentials, the set it was scoped with). Google's token
  response is the authoritative record of what was granted; this module never
  sees it.
* Some credential types expose no usable scope set. For those the check cannot
  run, and :func:`check_scopes` returns :data:`SCOPE_UNVERIFIED` — it does not
  pretend to have verified anything. A credential that declares an *empty*
  scope set is refused: it cannot carry the scope the half needs.

**Test seams.** The static-token seams exist only for loopback overrides, and the
write seam additionally *refuses to fall back* to a real service-account file or
ADC when a loopback override is active — a test override pointing at a fake
upstream must never cause an operator's real credential to be loaded. A static
token carries no credential object and therefore no declared scopes; the scope
check does not apply to it, and it is only reachable when every base that half
uses points at loopback.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any, Optional

from . import endpoints
from .errors import CredentialError

logger = logging.getLogger("gsc_unified.auth")

READ_SCOPES: tuple[str, ...] = ("https://www.googleapis.com/auth/webmasters.readonly",)
WRITE_SCOPES: tuple[str, ...] = ("https://www.googleapis.com/auth/webmasters",)

#: Outcomes of :func:`_check_scopes`. ``SCOPE_UNVERIFIED`` is a statement about
#: what this module could *see*, not a claim that scopes are correct.
SCOPE_VERIFIED = "verified"
SCOPE_UNVERIFIED = "unverified"

#: Test-only seams. Each is honoured only when its half's base is loopback.
READ_STATIC_TOKEN_ENV = "GSC_TEST_STATIC_TOKEN"
WRITE_STATIC_TOKEN_ENV = "GSC_WRITE_TEST_STATIC_TOKEN"

#: Write-specific credential source, preferred over ambient ADC so the write
#: half can run as a separate principal from the read half.
SERVICE_ACCOUNT_ENV = "GSC_WRITE_SERVICE_ACCOUNT_FILE"

_read_lock = threading.Lock()
_write_lock = threading.Lock()
_read_session: Optional[Any] = None
_write_session: Optional[Any] = None

#: What :func:`_check_scopes` could actually establish for each half, recorded so
#: an operator (or a test) can see the difference between "verified" and "not
#: verifiable" instead of reading a docstring claim.
_scope_verdicts: dict[str, str] = {}


# -- shared helpers ---------------------------------------------------------


def _build_static_session(token: str) -> Any:
    """A session carrying a fixed bearer token, for offline tests only."""
    try:
        import requests
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise CredentialError("requests is required for the static-token test seam") from exc

    class _StaticAuth(requests.auth.AuthBase):
        def __call__(self, request):
            request.headers["Authorization"] = f"Bearer {token}"
            return request

    session = requests.Session()
    session.auth = _StaticAuth()
    return session


def _check_scopes(credentials: Any, expected: tuple[str, ...], *, half: str) -> str:
    """Check the credential's *declared* scopes against the half's expected set.

    Returns :data:`SCOPE_VERIFIED` when the credential declares a non-empty scope
    set contained in ``expected``, and :data:`SCOPE_UNVERIFIED` when it declares
    none at all — in which case nothing was verified and no claim is made.

    Raises :class:`CredentialError` when the credential declares scopes wider than
    ``expected`` (a ``webmasters`` credential handed to the read half is a wider
    grant than the read tools need, and any other Google scope is a
    misconfiguration) or declares an explicitly empty set (it cannot carry the
    scope the half requires).

    This checks what the credential *says it will request*. It cannot prove what
    Google granted, and it says nothing about IAM or property-level permission.
    """
    declares, granted = _declared_scopes(credentials)
    if not declares:
        # Fail closed is impossible here — there is no declared set to check —
        # so the honest outcome is "unverified", reported rather than assumed.
        logger.warning(
            "the resolved %s credential declares no scope set (%s); its scopes "
            "cannot be verified from the credential object",
            half,
            type(credentials).__name__,
        )
        return SCOPE_UNVERIFIED
    if not granted:
        raise CredentialError(
            f"the resolved credential declares an empty scope set; it cannot "
            f"carry {expected[0]} for {half} access"
        )
    if not granted.issubset(set(expected)):
        raise CredentialError(
            f"the resolved credential carries scopes broader than {expected[0]}; "
            f"refusing to use it for {half} access"
        )
    return SCOPE_VERIFIED


def _declared_scopes(credentials: Any) -> tuple[bool, frozenset[str]]:
    """Return ``(declares_a_scope_set, scopes)`` for a credential object.

    ``None`` and a missing attribute both mean "no declared set" — the check
    cannot run, which is different from a declared *empty* set. A bare string is
    read as one scope rather than iterated into characters.
    """
    try:
        raw = getattr(credentials, "scopes", None)
    except Exception:  # pragma: no cover - exotic credential objects
        return False, frozenset()
    if raw is None:
        return False, frozenset()
    if isinstance(raw, str):
        return True, frozenset({raw})
    try:
        return True, frozenset(str(scope) for scope in raw)
    except TypeError:
        return False, frozenset()


def _wrap_authorized(credentials: Any, *, half: str) -> Any:
    try:
        from google.auth.transport.requests import AuthorizedSession
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise CredentialError(
            f"google-auth's requests transport is required for credentialed {half} calls"
        ) from exc
    return AuthorizedSession(credentials)


# -- read half --------------------------------------------------------------


def build_read_session() -> Any:
    """Build the read session. Called lazily, on the first valid read call.

    With no static token, ADC is resolved with the read-only scope. The provider's
    error message is never surfaced: it can contain a file path or a principal
    email. The type name is enough to debug with.
    """
    static_token = os.environ.get(READ_STATIC_TOKEN_ENV)
    if static_token and endpoints.read_bases_loopback():
        return _build_static_session(static_token)
    try:
        import google.auth
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise CredentialError(
            "google-auth (and its requests extra) is required for credentialed calls"
        ) from exc

    try:
        credentials, _project = google.auth.default(scopes=list(READ_SCOPES))
    except Exception as exc:
        raise CredentialError(
            f"could not obtain Application Default Credentials ({type(exc).__name__}); "
            f"set GOOGLE_APPLICATION_CREDENTIALS or run on a workload with an "
            f"attached service account"
        ) from None

    _scope_verdicts["read"] = _check_scopes(credentials, READ_SCOPES, half="read")
    return _wrap_authorized(credentials, half="read")


def get_read_session(*, force_refresh: bool = False) -> Any:
    """Return the process-wide read session, building it on first use."""
    global _read_session
    if _read_session is not None and not force_refresh:
        return _read_session
    with _read_lock:
        if _read_session is None or force_refresh:
            _read_session = build_read_session()
        return _read_session


def reset_read_session() -> None:
    """Drop the cached read session. Intended for tests."""
    global _read_session
    with _read_lock:
        _read_session = None


# -- write half -------------------------------------------------------------


def _build_write_static_session(token: str) -> Any:
    if not token.strip():
        raise CredentialError(
            f"{WRITE_STATIC_TOKEN_ENV} is set but empty; a loopback test credential "
            f"must be a non-empty token"
        )
    return _build_static_session(token)


def _load_service_account(path: str) -> Any:
    """Load a service-account credential from ``path`` with the write scope."""
    try:
        from google.oauth2 import service_account
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise CredentialError(
            "google-auth's service_account module is required for "
            f"{SERVICE_ACCOUNT_ENV}"
        ) from exc
    try:
        return service_account.Credentials.from_service_account_file(
            path, scopes=list(WRITE_SCOPES)
        )
    except Exception as exc:
        # The path is operator-supplied configuration, not a secret; the file's
        # contents are never read by this code. Report the failure type only.
        raise CredentialError(
            f"could not load the service-account credential named by "
            f"{SERVICE_ACCOUNT_ENV} ({type(exc).__name__})"
        ) from None


def _load_write_adc() -> Any:
    try:
        import google.auth
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise CredentialError("google-auth is required for credentialed writes") from exc
    try:
        credentials, _project = google.auth.default(scopes=list(WRITE_SCOPES))
    except Exception as exc:
        raise CredentialError(
            f"could not obtain Application Default Credentials ({type(exc).__name__}); "
            f"set {SERVICE_ACCOUNT_ENV} or GOOGLE_APPLICATION_CREDENTIALS, or run on "
            f"a workload with an attached service account"
        ) from None
    return credentials


def build_write_session() -> Any:
    """Build the write session. Called lazily, on the first valid write call.

    When the write API base has been overridden to loopback (the test seam), the
    static test token is the *only* credential this function will use. With no
    test token the call fails closed instead of silently authenticating with a
    production credential.
    """
    static_token = os.environ.get(WRITE_STATIC_TOKEN_ENV)
    if endpoints.write_base_loopback():
        if not static_token:
            raise CredentialError(
                "the write API base has been overridden to a loopback host, but no "
                f"test credential is configured; set {WRITE_STATIC_TOKEN_ENV} to a "
                "non-empty test token. A loopback override never falls back to "
                f"{SERVICE_ACCOUNT_ENV} or Application Default Credentials"
            )
        return _build_write_static_session(static_token)

    sa_path = os.environ.get(SERVICE_ACCOUNT_ENV)
    if sa_path:
        credentials = _load_service_account(sa_path)
    else:
        credentials = _load_write_adc()
    _scope_verdicts["write"] = _check_scopes(credentials, WRITE_SCOPES, half="write")
    return _wrap_authorized(credentials, half="write")


def get_write_session(*, force_refresh: bool = False) -> Any:
    """Return the process-wide write session, building it on first use."""
    global _write_session
    with _write_lock:
        if _write_session is None or force_refresh:
            _write_session = build_write_session()
        return _write_session


def reset_write_session() -> None:
    """Drop the cached write session. Intended for tests."""
    global _write_session
    with _write_lock:
        _write_session = None


def reset_sessions() -> None:
    """Drop both cached sessions and the recorded scope verdicts."""
    reset_read_session()
    reset_write_session()
    _scope_verdicts.clear()


def scope_verdict(half: str) -> str | None:
    """What was established about ``half``'s declared scopes by the last build.

    ``None`` when no credential has been built for that half yet. Never a claim
    about what Google granted.
    """
    return _scope_verdicts.get(half)


# -- client factories -------------------------------------------------------


def build_read_client(*, allowlist: Any, timeout: float) -> Any:
    """Construct a read :class:`GscReadClient` backed by the read credential."""
    from .read_client import GscReadClient

    return GscReadClient(allowlist=allowlist, session=get_read_session(), timeout=timeout)


def build_write_client(*, allowlist: Any, timeout: float) -> Any:
    """Construct a write :class:`GscWriteClient` backed by the write credential."""
    from .write_client import GscWriteClient

    return GscWriteClient(allowlist=allowlist, session=get_write_session(), timeout=timeout)


__all__ = [
    "READ_SCOPES",
    "READ_STATIC_TOKEN_ENV",
    "SCOPE_UNVERIFIED",
    "SCOPE_VERIFIED",
    "SERVICE_ACCOUNT_ENV",
    "WRITE_SCOPES",
    "WRITE_STATIC_TOKEN_ENV",
    "build_read_client",
    "build_read_session",
    "build_write_client",
    "build_write_session",
    "get_read_session",
    "get_write_session",
    "reset_read_session",
    "reset_sessions",
    "reset_write_session",
    "scope_verdict",
]
