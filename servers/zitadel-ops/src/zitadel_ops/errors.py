"""The server's error taxonomy, in one place so every layer raises the same types.

These three types answer three different questions and a caller must be able to
tell them apart:

* :class:`OperationError` — the call is well formed but the operation refuses it
  (a bad id, a human user asked for a machine secret, an argument the provider
  contract does not allow). **Nothing was sent to the provider.**
* :class:`DeliveryConfigError` — the call is fine but the deployment cannot say
  where the resulting secret would go, or that place is unsafe/occupied. It is
  an :class:`OperationError` (nothing was sent, fix the configuration) with a
  stable ``code`` the MCP client can branch on.
* :class:`SecretDeliveryError` — the provider **already issued** the credential
  and the delivery failed. Not retryable as-is; the old credential may be dead.

They live in their own module because both the provider-tool layer and the
provider-neutral delivery seam need them, and neither may import the other.
"""

from __future__ import annotations

__all__ = [
    "DeliveryConfigError",
    "OperationError",
    "SecretDeliveryError",
]


class OperationError(RuntimeError):
    """A well-formed request the operation itself refuses. Message is safe to show.

    ``field`` names the refused argument when the refusal is about one value
    (set by the argument validator), so the server can report *which* argument
    is invalid without echoing it.
    """

    def __init__(self, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.field = field


class DeliveryConfigError(OperationError):
    """The secret's destination cannot be resolved, or is not safe to write.

    Raised **before** the provider is called, so nothing was issued. ``code`` is
    a bounded identifier: ``destination_not_configured``,
    ``destination_required``, ``destination_exists``,
    ``destination_unavailable``, ``destination_inside_sink`` or
    ``replace_not_supported``.
    """

    def __init__(
        self, code: str, message: str, *, destination: str | None = None
    ) -> None:
        super().__init__(message, field="destination" if destination else None)
        self.code = code
        self.destination = destination


class SecretDeliveryError(RuntimeError):
    """A provider-created secret could not be stored at its destination.

    The provider write already happened (and, for a rotation, already
    invalidated the old credential), so the caller must not read this as
    "nothing happened, retry the same way". The message never contains the
    secret.

    Three outcomes are distinguishable by the two flags, and the tool result
    reports exactly one of them:

    ``committed`` (``effect_possible=True`` on a post-commit failure)
        The destination **now holds the new secret**; only its durability
        across a crash is unconfirmed (a directory fsync failed after the
        atomic put). The credential is usable where it landed: do not issue
        another one.

    ``effect_possible`` (``True`` — a delivery that may have taken effect)
        A failure whose step is not known to be before the commit (an
        unexpected error inside the seam). A copy of the secret may or may not
        be at the destination; the operator must look before deciding.

    ``False`` (nothing reached the destination name)
        Failure before the commit: the destination file is untouched (no bytes
        wrote to it), and a stale temporary file may remain beside it.
    """

    def __init__(
        self,
        message: str,
        *,
        effect_possible: bool = False,
        committed: bool = False,
    ) -> None:
        super().__init__(message)
        # A committed delivery definitely reached storage, so it implies
        # ``effect_possible``; the reverse does not hold.
        self.effect_possible = effect_possible or committed
        #: True only when the destination name provably holds the new content.
        self.committed = committed

    @classmethod
    def after_provider_write(cls, message: str, cause: "SecretDeliveryError") -> "SecretDeliveryError":
        """Re-wrap a delivery error with the operation's context, keeping its verdict.

        Every secret-returning handler wraps the delivery failure with a
        sentence about what the provider did and what the caller must do next.
        The two flags are facts about the destination, not about the sentence, so
        they must survive that wrap — a re-wrap that silently dropped
        ``committed`` would tell the caller a credential was lost when the
        destination provably holds it.
        """
        return cls(
            message,
            effect_possible=cause.effect_possible,
            committed=cause.committed,
        )
