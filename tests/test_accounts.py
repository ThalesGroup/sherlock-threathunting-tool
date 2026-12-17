"""Local accounts: hashing, signed sessions. Access is granted, not requested."""

import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from api.accounts import (
    AccountRepository,
    SessionManager,
    hash_password,
    verify_password,
)
from api.auth import Principal
from storage.models import RevokedSessionRow, UserRow
from storage.repository import Database


class TestPasswordHashing:
    def test_roundtrip(self):
        encoded = hash_password("correct horse battery staple")
        assert verify_password("correct horse battery staple", encoded)
        assert not verify_password("something else", encoded)

    def test_hash_is_salted(self):
        assert hash_password("same password") != hash_password("same password")

    def test_malformed_hash_never_verifies(self):
        assert not verify_password("x", "not-a-hash")
        assert not verify_password("x", "")


class TestSessionManager:
    def _principal(self):
        return Principal(
            subject="j.doe", name="j.doe", roles=frozenset({"analyst", "admin"}),
            credential="test-credential-fingerprint"
        )

    def test_issue_and_read(self):
        sessions = SessionManager("test-signing-key")
        token = sessions.issue(self._principal())
        principal = sessions.read(token)

        assert principal is not None
        assert principal.name == "j.doe"
        assert principal.roles == frozenset({"analyst", "admin"})

    def test_tampered_or_foreign_token_is_rejected(self):
        sessions = SessionManager("test-signing-key")
        token = sessions.issue(self._principal())

        assert sessions.read(token + "a") is None
        assert SessionManager("other-key").read(token) is None
        assert sessions.read("whatever") is None

    def test_expired_token_is_rejected(self):
        sessions = SessionManager("test-signing-key", ttl_hours=-1)
        token = sessions.issue(self._principal())
        assert sessions.read(token) is None


class TestAccountRepository:
    @pytest.fixture
    async def accounts(self, tmp_path):
        database = Database(f"sqlite+aiosqlite:///{tmp_path}/users.db")
        await database.create_all()
        yield AccountRepository(database, fingerprint_key="test-fingerprint-key")
        await database.dispose()

    async def test_credential_fingerprint_is_keyed(self, tmp_path):
        database = Database(f"sqlite+aiosqlite:///{tmp_path}/fp.db")
        await database.create_all()
        first = AccountRepository(database, fingerprint_key="key-1")
        second = AccountRepository(database, fingerprint_key="key-2")
        await first.create(
            username="f", password="a long passphrase", roles=["reader"], created_by="s"
        )
        principal = await first.authenticate("f", "a long passphrase")
        assert principal is not None and principal.credential
        async with database.session() as session:
            stored = (await session.get(UserRow, "f")).password_hash
        # Not a simple public hash of the stored hash: the server key is part of the calculation.
        assert principal.credential != hashlib.sha256(stored.encode()).hexdigest()
        assert second._credential(stored) != principal.credential
        await database.dispose()

    async def test_revoked_session_is_refused_and_others_stay_valid(self, accounts):
        await accounts.create(
            username="s.user", password="a long passphrase", roles=["analyst"], created_by="s"
        )
        later = datetime.now(UTC) + timedelta(hours=1)
        assert await accounts.current_session("s.user", "sess-a") is not None
        await accounts.revoke_session(session_id="sess-a", username="s.user", expires_at=later)
        # Idempotent.
        await accounts.revoke_session(session_id="sess-a", username="s.user", expires_at=later)
        assert await accounts.current_session("s.user", "sess-a") is None
        assert await accounts.current_session("s.user", "sess-b") is not None

    async def test_expired_revocations_are_pruned(self, accounts):
        await accounts.create(
            username="p.user", password="a long passphrase", roles=["reader"], created_by="s"
        )
        past = datetime.now(UTC) - timedelta(minutes=1)
        await accounts.revoke_session(session_id="old-one", username="p.user", expires_at=past)
        await accounts.revoke_session(
            session_id="recent",
            username="p.user",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        database = accounts._database
        async with database.session() as session:
            ids = {
                row.session_id
                for row in (await session.execute(select(RevokedSessionRow))).scalars()
            }
        assert ids == {"recent"}

    async def test_create_and_authenticate(self, accounts):
        await accounts.create(
            username="j.doe",
            password="a long passphrase",
            roles=["analyst", "admin"],
            created_by="script",
        )
        principal = await accounts.authenticate("j.doe", "a long passphrase")
        assert principal is not None
        assert principal.roles == frozenset({"analyst", "admin"})
        assert await accounts.authenticate("j.doe", "wrong") is None
        assert await accounts.authenticate("unknown", "whatever") is None

    async def test_duplicate_username_is_refused(self, accounts):
        await accounts.create(
            username="a", password="long password", roles=["reader"], created_by="s"
        )
        with pytest.raises(ValueError):
            await accounts.create(
                username="a", password="another password", roles=["reader"], created_by="s"
            )

    async def test_listing_exposes_no_hash(self, accounts):
        await accounts.create(
            username="a", password="long password", roles=["reader"], created_by="s"
        )
        listing = await accounts.list_accounts()
        assert "password_hash" not in str(listing)
        assert "pbkdf2" not in str(listing)

    async def test_count_admins(self, accounts):
        await accounts.create(
            username="a", password="long password", roles=["analyst"], created_by="s"
        )
        await accounts.create(
            username="b", password="long password", roles=["analyst", "admin"], created_by="s"
        )
        assert await accounts.count_admins() == 1
