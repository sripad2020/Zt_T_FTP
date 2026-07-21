"""
Recovery Manager — Zero Trust Peer-to-Peer SFTP Platform

Handles:
  - Session revocation (triggered by heartbeat failures or policy violations)
  - Automatic re-authentication after transient failures
  - In-flight transfer suspension and cleanup
  - Audit logging of all recovery events
"""
import asyncio
import logging
from typing import Optional, Callable, Awaitable
from enum import Enum

from ztsftp.monitoring.logging import AuditEngine

logger = logging.getLogger("ztsftp.recovery")


class RevocationReason(str, Enum):
    HEARTBEAT_FAILURE    = "heartbeat_failure"
    CERT_EXPIRED         = "cert_expired"
    NTS_VIOLATION        = "nts_violation"
    DEVICE_TRUST_FAILURE = "device_trust_failure"
    POLICY_VIOLATION     = "policy_violation"
    MANUAL_REVOCATION    = "manual_revocation"
    TRANSFER_INTEGRITY   = "transfer_integrity_failure"


class RecoveryManager:
    """
    Manages session lifecycle events.
    On revocation: suspend transfers, log the event, optionally re-authenticate.
    """

    def __init__(
        self,
        audit: AuditEngine,
        on_revoke: Optional[Callable[[str], Awaitable[None]]] = None,
        on_reauth: Optional[Callable[[], Awaitable[bool]]] = None,
    ):
        self.audit = audit
        self.on_revoke = on_revoke  # callback to tear down active session
        self.on_reauth = on_reauth  # callback to attempt re-authentication
        self._active_session_id: Optional[str] = None
        self._revoked = False
        self._max_reauth_attempts = 3

    def set_session(self, session_id: str):
        self._active_session_id = session_id
        self._revoked = False

    async def revoke_session(self, reason: RevocationReason, details: str = ""):
        """
        Immediately revoke the current session.
        Suspends all in-flight operations and logs the security event.
        """
        self._revoked = True
        logger.error(
            f"SESSION REVOKED — reason={reason.value} session={self._active_session_id} {details}"
        )
        self.audit.log_event(
            "session_revoked",
            {
                "reason": reason.value,
                "session_id": self._active_session_id,
                "details": details,
            },
            session_id=self._active_session_id,
        )

        if self.on_revoke:
            try:
                await self.on_revoke(reason.value)
            except Exception as e:
                logger.error(f"Error in revoke callback: {e}")

    async def attempt_recovery(self) -> bool:
        """
        Try to recover the session by re-authenticating.
        Returns True if recovery succeeded.
        """
        if not self.on_reauth:
            logger.warning("No re-auth callback configured — recovery not possible")
            return False

        for attempt in range(1, self._max_reauth_attempts + 1):
            logger.info(f"Recovery attempt {attempt}/{self._max_reauth_attempts}")
            self.audit.log_event(
                "recovery_attempt",
                {"attempt": attempt, "session_id": self._active_session_id},
            )
            try:
                success = await self.on_reauth()
                if success:
                    self._revoked = False
                    logger.info("Session recovered successfully")
                    self.audit.log_event(
                        "recovery_success",
                        {"attempt": attempt, "session_id": self._active_session_id},
                    )
                    return True
            except Exception as e:
                logger.warning(f"Re-auth attempt {attempt} failed: {e}")

            await asyncio.sleep(2 ** attempt)  # Exponential backoff

        logger.error("All recovery attempts failed — session permanently revoked")
        self.audit.log_event(
            "recovery_failed",
            {"session_id": self._active_session_id},
        )
        return False

    @property
    def is_revoked(self) -> bool:
        return self._revoked
