import secrets
from datetime import datetime, timedelta, timezone
from logging import Logger, getLogger
from uuid import UUID

from fastapi import HTTPException, status

from app.config import settings
from app.database import DbSession
from app.models import RefreshToken
from app.repositories.refresh_token_repository import refresh_token_repository
from app.schemas.auth import TokenResponse, TokenType
from app.services.sdk_token_service import create_sdk_user_token
from app.utils.security import create_access_token

# A just-rotated refresh token stays acceptable for this many seconds so that
# near-simultaneous LEGITIMATE concurrent refreshes (e.g. background sync +
# "Sync Now" firing at once) converge on the same successor instead of racing
# to a hard 401. Reuse OUTSIDE this window is treated as replay/theft. Keep short.
GRACE_WINDOW_SECONDS = 10


class RefreshTokenService:
    """Service for managing refresh tokens."""

    def __init__(self, log: Logger) -> None:
        self.logger = log
        self.repo = refresh_token_repository

    @staticmethod
    def _generate_refresh_token_id() -> str:
        """Generate an opaque refresh token ID with rt- prefix."""
        return f"rt-{secrets.token_hex(16)}"

    def create_sdk_refresh_token(self, db_session: DbSession, user_id: UUID, app_id: str) -> str:
        """Create a refresh token for an SDK token.

        Args:
            db_session: Database session
            user_id: The OpenWearables User ID
            app_id: The application ID that created the token

        Returns:
            The refresh token string (rt-{hex})
        """
        token_id = self._generate_refresh_token_id()
        token = RefreshToken(
            id=token_id,
            token_type=TokenType.SDK,
            user_id=user_id,
            app_id=app_id,
            developer_id=None,
            created_at=datetime.now(timezone.utc),
            last_used_at=None,
            revoked_at=None,
        )
        self.repo.create(db_session, token)
        self.logger.debug(f"Created SDK refresh token for user {user_id}, app {app_id}")
        return token_id

    def create_developer_refresh_token(self, db_session: DbSession, developer_id: UUID) -> str:
        """Create a refresh token for a developer token.

        Args:
            db_session: Database session
            developer_id: The developer ID

        Returns:
            The refresh token string (rt-{hex})
        """
        token_id = self._generate_refresh_token_id()
        token = RefreshToken(
            id=token_id,
            token_type=TokenType.DEVELOPER,
            user_id=None,
            app_id=None,
            developer_id=developer_id,
            created_at=datetime.now(timezone.utc),
            last_used_at=None,
            revoked_at=None,
        )
        self.repo.create(db_session, token)
        self.logger.debug(f"Created developer refresh token for developer {developer_id}")
        return token_id

    def refresh_token(self, db_session: DbSession, refresh_token_str: str) -> TokenResponse:
        """Exchange a refresh token for a new access token (race-safe rotation).

        Row-locks the presented token. The first concurrent request rotates it
        atomically (revoke + set replaced_by + insert successor in ONE commit);
        others within GRACE_WINDOW_SECONDS converge on the same successor; reuse
        after the grace window triggers family revocation (replay defense).

        Args:
            db_session: Database session
            refresh_token_str: The refresh token string

        Returns:
            TokenResponse with new access token and new refresh token

        Raises:
            HTTPException: If the refresh token is invalid, revoked, or replayed
        """
        token = self.repo.get_token_for_update(db_session, refresh_token_str)
        if token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked refresh token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # ---- Winner: token is still active -> rotate atomically ----
        if token.revoked_at is None:
            now = datetime.now(timezone.utc)
            new_token_id = self._generate_refresh_token_id()
            # Insert the successor FIRST and flush, so the replaced_by FK target
            # exists before we point the old row at it (the FK is checked
            # per-statement, not deferred to commit). Same transaction throughout.
            db_session.add(self._build_successor(token, new_token_id, now))
            db_session.flush()
            token.revoked_at = now
            token.replaced_by = new_token_id
            access_token = self._mint_access_token(token)
            db_session.commit()  # atomic: successor insert + revoke + replaced_by
            self.logger.debug(f"Rotated refresh token (winner) -> {new_token_id}")
            return self._token_response(access_token, new_token_id)

        # ---- Token already revoked: grace vs reuse vs plain-invalid ----
        age = datetime.now(timezone.utc) - token.revoked_at
        within_grace = age <= timedelta(seconds=GRACE_WINDOW_SECONDS)

        if token.replaced_by is not None and within_grace:
            # Concurrent request already rotated this moments ago: converge on the
            # SAME successor; do NOT rotate again (prevents chain-reaction sprawl).
            successor = self.repo.get_by_id(db_session, token.replaced_by)
            db_session.commit()  # release the row lock (no writes)
            if successor is None or successor.revoked_at is not None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or revoked refresh token",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            access_token = self._mint_access_token(successor)
            self.logger.info("Refresh within grace window; returned existing successor token")
            return self._token_response(access_token, successor.id)

        if token.replaced_by is not None and not within_grace:
            # Reuse of an already-rotated token long after rotation = likely replay.
            self._revoke_family(db_session, token)  # commits
            self.logger.warning(
                "Refresh token REUSE detected outside grace window (possible theft); "
                f"revoked all tokens for subject={token.user_id or token.developer_id}, "
                f"token={refresh_token_str[:10]}..."
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token reuse detected; please re-authenticate",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # revoked with no successor -> revoked by logout/admin/breach, not rotation.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    def _mint_access_token(self, token: RefreshToken) -> str:
        """Mint a fresh stateless access token for the token's subject."""
        if token.token_type == TokenType.SDK:
            return create_sdk_user_token(
                app_id=token.app_id,  # ty:ignore[invalid-argument-type]
                user_id=str(token.user_id),
            )
        if token.token_type == TokenType.DEVELOPER:
            return create_access_token(subject=str(token.developer_id))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown token type: {token.token_type}",
        )

    def _build_successor(self, token: RefreshToken, new_id: str, now: datetime) -> RefreshToken:
        """Build (but do not commit) the successor token row for a rotation."""
        return RefreshToken(
            id=new_id,
            token_type=token.token_type,
            user_id=token.user_id,
            app_id=token.app_id,
            developer_id=token.developer_id,
            created_at=now,
            last_used_at=None,
            revoked_at=None,
        )

    def _revoke_family(self, db_session: DbSession, token: RefreshToken) -> None:
        """Revoke all of the subject's active refresh tokens (replay response)."""
        if token.token_type == TokenType.SDK and token.user_id is not None:
            self.repo.revoke_all_for_user(db_session, token.user_id)
        elif token.token_type == TokenType.DEVELOPER and token.developer_id is not None:
            self.repo.revoke_all_for_developer(db_session, token.developer_id)

    def _token_response(self, access_token: str, refresh_token_id: str) -> TokenResponse:
        return TokenResponse(
            access_token=access_token,
            token_type="bearer",
            refresh_token=refresh_token_id,
            expires_in=settings.access_token_expire_minutes * 60,
        )

    def revoke_token(self, db_session: DbSession, refresh_token_str: str) -> bool:
        """Revoke a refresh token.

        Args:
            db_session: Database session
            refresh_token_str: The refresh token string

        Returns:
            True if the token was revoked, False if not found

        Raises:
            HTTPException: If the refresh token is not found
        """
        token = self.repo.get_valid_token(db_session, refresh_token_str)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Refresh token not found",
            )

        self.repo.revoke_token(db_session, token)
        self.logger.debug(f"Revoked refresh token {refresh_token_str[:10]}...")
        return True


refresh_token_service = RefreshTokenService(log=getLogger(__name__))
