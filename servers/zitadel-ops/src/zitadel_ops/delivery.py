"""The one place a tool resolves "where does this secret go?".

Two mechanisms can hold a delivered secret, and a tool must not care which:

* a **named destination** (:mod:`zitadel_ops.secret_delivery`) — an operator-
  declared absolute file path, chosen by name, written atomically with
  no-replace-by-default and content idempotency;
* the **legacy sink** (``ZITADEL_MCP_SECRET_SINK_DIR``) — a private directory
  this server owns, where every issuance gets a new uniquely named file. It
  predates named destinations and stays supported so an existing deployment
  keeps its behaviour and its files.

Resolution order for a call with no ``destination`` argument: the explicitly
configured default destination, then the only configured destination, then the
legacy sink. Anything ambiguous is refused: a call that cannot name where the
secret goes must not guess, because guessing wrong writes a live credential to
the wrong consumer's file. A deployment with several destinations and no
configured default therefore requires every call to name one.

Nothing here returns, logs or renders the secret value.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from .errors import DeliveryConfigError, SecretDeliveryError
from .secret_delivery import (
    ENV_SECRET_DEFAULT_DESTINATION,
    ENV_SECRET_DESTINATIONS,
    SecretDeliverySeam,
    read_destination_bytes,
    recovery_witness,
)
from .secret_sink import SecretSink, SecretSinkError

__all__ = [
    "ENV_SECRET_DEFAULT_DESTINATION",
    "DeliveryConfigError",
    "DeliveryTarget",
    "resolve_target",
]


@dataclass(frozen=True)
class DeliveryTarget:
    """A resolved place to put one secret, plus the metadata its tool returns."""

    name: str
    kind: str  # "destination" | "sink"
    seam: SecretDeliverySeam | None = None
    spec: Any = None
    sink: SecretSink | None = None

    def describe(self) -> dict[str, Any]:
        if self.kind == "destination":
            spec = self.spec
            return {
                "name": self.name,
                "kind": "named-file",
                "path": spec.path,
                "replaceRequiresOption": True,
            }
        assert self.sink is not None
        return {"name": self.name, "kind": "sink-directory", "path": self.sink.describe()}

    def describe_preflight(self) -> dict[str, Any]:
        """The target's non-secret description, in the shape ``preflight`` returns."""
        return {"target": self.describe(), "wouldWrite": True}

    def preflight(self, *, replace: bool) -> dict[str, Any]:
        """Check the target before the provider is asked to issue anything.

        For a named destination this reads the current target file: a collision
        is refused here, not after ZITADEL has invalidated the previous secret.
        The legacy sink cannot collide (unique names), so it only refuses an
        unsupported ``replace``.
        """
        if self.kind == "sink":
            if replace:
                raise DeliveryConfigError(
                    "replace_not_supported",
                    "the legacy secret sink writes a new uniquely named file per "
                    "delivery, so replace has no meaning here; use a named destination "
                    f"({ENV_SECRET_DESTINATIONS}) for a fixed path",
                    destination=self.name,
                )
            return {"target": self.describe(), "wouldWrite": True}
        spec = self.spec
        # Prove the crash witness by identity first: a target carrying one extra
        # link that *is* this destination's own stale temp is the completed
        # half of an interrupted delivery, not an unsafe file, so the read
        # below must not refuse it as a stray hard link.
        witness = self.recovery_witness()
        try:
            current = read_destination_bytes(spec)
        except SecretDeliveryError as exc:
            raise DeliveryConfigError(
                "destination_unavailable", str(exc), destination=self.name
            ) from None
        if current is None:
            return {"target": self.describe(), "wouldWrite": True, "existing": False}
        if not replace:
            # An occupied destination is refused *before* the provider is asked.
            # This server cannot know whether asking again would return the same
            # value or rotate (invalidate) the one on disk, so it never asks:
            # the only safe rule is "no issuance into an occupied destination
            # without an explicit replace".
            #
            # A crash witness is *evidence*, not permission. When the file is
            # still hard-linked to a temp name from an interrupted delivery
            # (:meth:`recovery_witness` proves that by inode), the refusal can
            # say the file very likely already holds the credential that
            # delivery wrote — but it still refuses. Whether that value is the
            # one the provider currently honours is for the consumer to check.
            witness_note = (
                f" It is still hard-linked to the temporary name {witness!r} from an "
                "interrupted delivery, so it very likely already holds the credential "
                "that delivery wrote; verify it with the consumer before deciding "
                "anything."
                if witness is not None
                else ""
            )
            raise DeliveryConfigError(
                "destination_exists",
                f"destination {self.name!r} already holds a file ({spec.path!r}); "
                "nothing was sent to ZITADEL and no credential was issued. That file "
                f"may already hold the credential the consumer is using.{witness_note} "
                "This server cannot ask ZITADEL whether re-issuing would repeat the "
                "same value or invalidate the current one, so it will not ask. "
                "Recover by reading the file and using it if it works (no call "
                "needed), or re-run with replace=true to rotate it deliberately — "
                "that does invalidate the current credential.",
                destination=self.name,
            )
        return {"target": self.describe(), "wouldWrite": True, "existing": True}

    def recovery_witness(self) -> str | None:
        """The temp name that proves the target is the completed half of a crash.

        ``SIGKILL`` can land in two places:

        * between the atomic put and the temp unlink — the file **and** a stale
          ``.<basename>-<32 hex>.secret.tmp`` are both present, and the temp
          name is a hard link to **the very inode the target holds** (the crash
          witness). The file very likely holds the credential that delivery
          wrote.
        * between the temp unlink and the directory fsync — the file is present
          and no witness is left. Indistinguishable from a consumer's
          pre-existing credential.

        This is **evidence, not permission**. It never authorises an issuance:
        an occupied destination is refused without ``replace: true`` either
        way (:meth:`preflight`). It is used for three things only — a more
        honest refusal message, the read that must not reject the target's own
        leftover link as an unknown hard link, and the reap that removes the
        stale link (which then leaves a readable, single-link file).

        The witness must be *identity*, not name shape
        (:func:`zitadel_ops.secret_delivery.recovery_witness`): the target has
        ``nlink >= 2`` and a temp name stats to the same ``(st_dev, st_ino)``
        and is not held by a live writer. A temp name that merely exists — a
        stray from a crash before the put, a file whose unlink failed, anything
        planted — is *not* a witness.
        """
        if self.kind != "destination":
            return None
        return recovery_witness(self.spec)

    def store(self, *, label: str, value: str, replace: bool) -> dict[str, Any]:
        """Write the value; raise :class:`SecretDeliveryError` with its verdict.

        A :class:`SecretDeliveryError` raised by the seam is re-raised as-is: it
        carries the real step (``committed`` for a post-put failure, dry, so the
        caller's result can say the destination holds the secret) and its text
        is about the destination, not the secret.
        """
        if self.kind == "sink":
            assert self.sink is not None
            try:
                return {
                    **self.sink.deliver(label=label, value=value),
                    "destination": "sink",
                    "deliveryOutcome": "delivered",
                    "consumerAcknowledged": False,
                }
            except SecretSinkError as exc:
                raise SecretDeliveryError(
                    str(exc), effect_possible=exc.effect_possible
                ) from None
        assert self.seam is not None
        try:
            return self.seam.deliver(destination=self.name, value=value, replace=replace)
        except SecretDeliveryError:
            raise
        except Exception as exc:  # noqa: BLE001 - never leak a value or a traceback
            # The step is not known: a bare exception from inside the seam could
            # have been raised before or after the atomic put. Say exactly that
            # (a copy *may* exist, and where to look), name only the exception
            # type, and never carry the value or a traceback.
            raise SecretDeliveryError(
                f"destination {self.name!r}: the delivery failed unexpectedly "
                f"({type(exc).__name__}). The new secret may or may not be at "
                f"{self.spec.path!r}: check that file before issuing another credential.",
                effect_possible=True,
            ) from None


def _sink_inside_conflict(
    destinations: SecretDeliverySeam | None, sink: SecretSink | None
) -> str | None:
    """A named destination that lives in the sink directory, if there is one.

    The sink directory is the server's private spool: every file in it is a
    once-only credential the server wrote, named ``<label>-<ns>-<token>.secret``.
    A named destination placed inside it would make the server (a) write a fixed
    name that the "move files out of the spool" workflow does not know about and
    (b) *overwrite* a spool file of the same name on the next delivery with
    ``replace: true``. Two mechanisms writing one private directory is a
    configuration error, not a feature, so it is refused rather than assigned
    surprising semantics. The reverse (a sink inside a destination's parent
    directory) is harmless: the destination is one named file and the sink only
    ever adds uniquely named ones beside it.
    """
    if destinations is None or sink is None:
        return None
    sink_dir = os.path.realpath(sink.describe())
    for spec in destinations.destinations.values():
        if os.path.realpath(spec.directory) == sink_dir:
            return spec.name
    return None


def resolve_target(settings: Any, requested: str | None) -> DeliveryTarget:
    """Pick the target for a call, or refuse rather than guess."""
    destinations: SecretDeliverySeam | None = getattr(settings, "secret_destinations", None)
    sink: SecretSink | None = getattr(settings, "secret_sink", None)
    default: str | None = getattr(settings, "secret_default_destination", None)

    conflicting = _sink_inside_conflict(destinations, sink)
    if conflicting is not None:
        raise DeliveryConfigError(
            "destination_inside_sink",
            f"destination {conflicting!r} is a file inside the legacy secret sink "
            f"directory ({sink.describe() if sink else '?'}). The sink directory is the "
            "server's private spool of uniquely named one-shot files; put named "
            "destinations in a separate directory the consumer owns, and leave the "
            "sink to the spool workflow.",
            destination=conflicting,
        )

    if requested is not None:
        if not isinstance(requested, str) or not requested.strip():
            raise DeliveryConfigError(
                "destination_unavailable",
                "destination must be a non-empty destination name",
            )
        name = requested.strip()
        if destinations is None or name not in destinations.destinations:
            configured = ", ".join(destinations.names()) if destinations else "none"
            raise DeliveryConfigError(
                "destination_not_configured",
                f"destination {name!r} is not configured on this server. Configured "
                f"destinations: {configured}. A destination is an operator setting "
                f"({ENV_SECRET_DESTINATIONS}); a call cannot add one, and this server "
                "will not write a secret to a path a caller chose.",
                destination=name,
            )
        return DeliveryTarget(
            name=name,
            kind="destination",
            seam=destinations,
            spec=destinations.destinations[name],
        )

    if default is not None:
        if destinations is None or default not in destinations.destinations:
            raise DeliveryConfigError(  # pragma: no cover - settings validates this
                "destination_not_configured",
                f"the configured default destination {default!r} is not present",
                destination=default,
            )
        return DeliveryTarget(
            name=default,
            kind="destination",
            seam=destinations,
            spec=destinations.destinations[default],
        )
    if destinations is not None and len(destinations.destinations) == 1:
        only = next(iter(destinations.destinations))
        return DeliveryTarget(
            name=only,
            kind="destination",
            seam=destinations,
            spec=destinations.destinations[only],
        )
    if destinations is not None and len(destinations.destinations) > 1:
        raise DeliveryConfigError(
            "destination_required",
            "this server has several configured destinations ("
            + ", ".join(destinations.names())
            + "), so the call must name one with `destination`",
        )
    if sink is None:
        raise DeliveryConfigError(
            "destination_not_configured",
            "this deployment has no secret destination, so the provider-created secret "
            "would have to enter the MCP response. Configure "
            f"{ENV_SECRET_DESTINATIONS} (or the legacy "
            "ZITADEL_MCP_SECRET_SINK_DIR) and issue a new secret.",
        )
    return DeliveryTarget(name="sink", kind="sink", sink=sink)
