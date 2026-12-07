from __future__ import annotations

import asyncio
import logging
import os
import secrets
import sqlite3
import sys
import time
from time import perf_counter
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Callable, Iterator, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response, HTTPException, Depends
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .db import connect, initialize
from .channel_reactions import (
    ChannelReactionWorker, channel_subscription_for_accounts, enroll_channel_account,
    get_channel_reaction_settings, has_unresolved_reactions, list_channel_reaction_reviews,
    reconcile_channel_reaction, recover_channel_reactions, save_channel_reaction_settings,
    set_channel_reactions_run,
)
from .security import digest_token as _digest_token, new_invite_token, new_token, password_matches
from .crypto import SecretBox
from .message_pool import replace_message_pool
from .onboarding import (
    CLOUD_PASSWORD_LOCKED, CloudPasswordLocked, WebAuthProviders, attach_group_on_first_account,
    join_group_and_confirm_membership, member_proof, normalize_russian_phone,
    password_lock_retry_after, prepare_account, record_cloud_password_failure,
)
from .max_adapter import PyMaxAdapter
from .egress import assign_ip, assigned_ip, bootstrap_ips, enable_ip, host_addresses, refresh_ips, allowed_address
from .session_vault import EncryptedSessionFile
from .scheduling import SCHEDULE_TZ, SEND_DAY_PAIRS, in_send_window, monday_of
from .workers import GroupWorkerManager, _dispatch_block
from .sender import DispatchPaused, recover_in_flight
from .send_proxies import assigned_or_allocate_proxy, normalize_proxy_url
from .session_lock import AccountSessionLocks
from .lifecycle import phone_fingerprint
from .session_vault import SessionDeletionError, SessionSnapshotUnavailable


logger = logging.getLogger(__name__)
project_logger = logging.getLogger("maxbot_v2")
project_logger.setLevel(os.getenv("APP_LOG_LEVEL", "INFO").upper())
diagnostic_handler = logging.StreamHandler(sys.__stderr__ or sys.stderr)
diagnostic_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
project_logger.addHandler(diagnostic_handler)
project_logger.propagate = False
SEND_PROXY_BATCH_SIZE = 30
SEND_PROXY_HEALTH_POLL_SECONDS = 300
ROUTE_CHECK_INTERVAL = timedelta(days=1)


def _log_timestamp_key(value: object) -> datetime:
    """Parse SQLite UTC timestamps and ISO timestamps into comparable UTC values."""
    if not isinstance(value, str):
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class GroupBody(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    invite_link: str = Field(min_length=1, max_length=1000)


class GroupUpdateBody(GroupBody):
    pass


class RunBody(BaseModel):
    enabled: bool


class ChannelReactionSettingsBody(RunBody):
    channel_url: str
    reactions: list[str]


class ChannelReactionResolutionBody(BaseModel):
    outcome: Literal["confirmed", "not_applied"]


class TextsBody(BaseModel):
    texts: list[str] = Field(min_length=1, max_length=5000)


class IPStateBody(BaseModel):
    enabled: bool


class IPAssignmentBody(BaseModel):
    ip_id: int = Field(gt=0)


class ProxyPoolBody(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=SEND_PROXY_BATCH_SIZE)
    enabled: Literal[False] = False


class ProxyCheckBody(BaseModel):
    proxy_ids: list[Annotated[int, Field(gt=0, le=2**63 - 1)]] = Field(min_length=1, max_length=SEND_PROXY_BATCH_SIZE)


class ProxyAssignmentBody(BaseModel):
    proxy_id: int = Field(gt=0)


class OperationResolutionBody(BaseModel):
    outcome: str = Field(pattern="^(accepted|confirmed_not_sent)$")
    provider_message_id: str | None = Field(default=None, max_length=200)


def _valid_max_invite_link(link: str) -> bool:
    try:
        parsed = urlsplit(link.strip())
        return (
            parsed.scheme == "https"
            and parsed.hostname in {"max.ru", "max.im"}
            and parsed.port is None
            and parsed.path.startswith("/join/")
            and len(parsed.path) > len("/join/")
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False


def create_app(
    *,
    db_path: str | Path | None = None,
    data_dir: str | Path | None = None,
    owner_username: str = "edifier8989",
    owner_password_hash: str | None = None,
    secret_key: str | None = None,
    secure_cookies: bool | None = None,
) -> FastAPI:
    database = Path(db_path or os.getenv("DATABASE_PATH", "/data/maxbot.sqlite3"))
    data = Path(data_dir or os.getenv("DATA_DIR", "/data"))
    database.parent.mkdir(parents=True, exist_ok=True)
    data.mkdir(parents=True, exist_ok=True)
    secret = secret_key or os.getenv("APP_SECRET_KEY", "")
    password_hash = owner_password_hash if owner_password_hash is not None else os.getenv("OWNER_PASSWORD_HASH", "")
    cookie_secure = secure_cookies if secure_cookies is not None else os.getenv("COOKIE_SECURE", "1") == "1"

    def digest_token(value: str) -> str:
        return _digest_token(value, secret)

    def unique_invite_token(connection: sqlite3.Connection) -> str:
        for _ in range(10):
            token = new_invite_token()
            exists = connection.execute(
                "SELECT 1 FROM onboarding_invites WHERE token_hash=?", (digest_token(token),)
            ).fetchone()
            if exists is None:
                return token
        raise RuntimeError("invite_token_unavailable")

    @contextmanager
    def db() -> Iterator[sqlite3.Connection]:
        connection = connect(database)
        try:
            yield connection
        finally:
            connection.close()

    def mark_reauth_required(account_id: int) -> None:
        with db() as connection:
            connection.execute("UPDATE accounts SET auth_state='reauth_required' WHERE id=?", (account_id,))

    with db() as connection:
        initialize(connection)

    runtime_dir = Path(os.getenv("SESSION_RUNTIME_DIR", "/run/maxbot-sessions"))
    sessions_dir = data / "sessions"
    account_session_locks = AccountSessionLocks()
    ip_refresh_lock = asyncio.Lock()
    send_proxy_check_lock = asyncio.Lock()
    manual_proxy_check_lock = asyncio.Lock()
    terminal_onboarding_states = ("completed", "failed", "expired", "cancelled")

    def session_vault_for(account_id: int) -> EncryptedSessionFile:
        with db() as connection:
            row = connection.execute("SELECT session_generation FROM accounts WHERE id=?", (account_id,)).fetchone()
        if row is None:
            raise ValueError("account_not_found")
        return EncryptedSessionFile(account_id, generation=row["session_generation"], durable_dir=sessions_dir, runtime_dir=runtime_dir)

    def record_onboarding_event(
        *, attempt_id: str, group_id: int, account_id: int, ip_id: int | None,
        stage: str, result: str, duration_ms: int | None = None,
        response_received: bool = False, error_class: str | None = None, error_code: str | None = None,
    ) -> None:
        """Persist safe diagnostics only; never include provider data or user inputs."""
        try:
            with db() as connection:
                connection.execute(
                    "INSERT INTO onboarding_events(created_at,attempt_id,group_id,account_id,ip_id,stage,result,"
                    "duration_ms,response_received,error_class,error_code) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (datetime.now(timezone.utc).isoformat(), attempt_id, group_id, account_id, ip_id,
                     stage[:48], result[:48], duration_ms, int(response_received),
                     error_class[:80] if error_class else None, error_code),
                )
        except Exception as exc:
            logger.warning("onboarding_event_persist_failed account_id=%s error_class=%s", account_id, type(exc).__name__)

    def fingerprint_for(phone: str) -> str:
        return phone_fingerprint(normalize_russian_phone(phone), os.getenv("DATA_ENCRYPTION_KEY", ""))

    def mark_deletion_pending(account_id: int, reason: str) -> None:
        stamp = datetime.now(timezone.utc).isoformat()
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            account = connection.execute("SELECT phone,phone_fingerprint,lifecycle FROM accounts WHERE id=?", (account_id,)).fetchone()
            if account is None or account["lifecycle"] != "active":
                connection.commit()
                return
            fingerprint = account["phone_fingerprint"] or fingerprint_for(account["phone"])
            connection.execute(
                "UPDATE accounts SET lifecycle='delete_pending',deletion_reason=?,phone_fingerprint=? WHERE id=?",
                (reason, fingerprint, account_id),
            )
            connection.execute("DELETE FROM ip_assignments WHERE account_id=?", (account_id,))
            connection.execute(
                "UPDATE weekly_slots SET status='blocked',error_code='account_deleted',updated_at=? "
                "WHERE account_id=? AND status='queued'",
                (stamp, account_id),
            )
            connection.commit()

    def finish_deletion(account_id: int, *, reason: str) -> bool:
        """Delete every generation, then scrub the account while preserving linked history."""
        with db() as connection:
            account = connection.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
            if account is None or account["lifecycle"] == "deleted":
                return True
            if account["lifecycle"] != "delete_pending":
                raise ValueError("account_deletion_not_pending")
            unresolved = connection.execute(
                "SELECT 1 FROM operations WHERE account_id=? AND status IN ('in_flight','unknown') LIMIT 1",
                (account_id,),
            ).fetchone()
            if unresolved or has_unresolved_reactions(connection, account_id):
                return False
            group_id = int(account["group_id"])
            ip_id = connection.execute("SELECT ip_id FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone()
            if ip_id is None:
                ip_id = connection.execute(
                    "SELECT ip_id FROM onboarding_events WHERE account_id=? AND ip_id IS NOT NULL "
                    "ORDER BY id DESC LIMIT 1",
                    (account_id,),
                ).fetchone()
        cleanup_started = perf_counter()
        try:
            session_vault_for(account_id).delete_all_generations()
        except (SessionDeletionError, OSError):
            record_onboarding_event(
                attempt_id=f"account-{account_id}", group_id=group_id, account_id=account_id,
                ip_id=int(ip_id[0]) if ip_id else None, stage="session_cleanup", result="failed",
                duration_ms=int((perf_counter() - cleanup_started) * 1000),
                error_class="SessionDeletionError",
            )
            return False
        stamp = datetime.now(timezone.utc).isoformat()
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            account = connection.execute("SELECT lifecycle,phone_fingerprint FROM accounts WHERE id=?", (account_id,)).fetchone()
            if account is None or account["lifecycle"] == "deleted":
                connection.commit()
                return True
            unresolved = connection.execute(
                "SELECT 1 FROM operations WHERE account_id=? AND status IN ('in_flight','unknown') LIMIT 1",
                (account_id,),
            ).fetchone()
            if unresolved or has_unresolved_reactions(connection, account_id):
                connection.rollback()
                return False
            connection.execute("DELETE FROM ip_assignments WHERE account_id=?", (account_id,))
            connection.execute(
                "UPDATE onboarding_sessions SET phone=NULL,full_name=NULL WHERE account_id=?",
                (account_id,),
            )
            connection.execute(
                "UPDATE accounts SET lifecycle='deleted',deletion_reason=?,phone=?,full_name='',max_user_id=NULL,"
                "auth_state='unverified',status='pending' WHERE id=?",
                (reason, f"deleted:{account_id}", account_id),
            )
            connection.execute(
                "INSERT INTO audit_log(created_at,kind,group_id,account_id,detail) VALUES(?,?,?,?, '{}')",
                (stamp, "account_deleted", group_id, account_id),
            )
            connection.commit()
        record_onboarding_event(
            attempt_id=f"account-{account_id}", group_id=group_id, account_id=account_id,
            ip_id=int(ip_id[0]) if ip_id else None, stage="session_cleanup", result="deleted",
            duration_ms=int((perf_counter() - cleanup_started) * 1000),
        )
        return True

    def prepare_unverified_account_cleanup(attempt_id: str, account_id: int) -> bool:
        with db() as connection:
            account = connection.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
            tracked_attempt = connection.execute(
                "SELECT 1 FROM onboarding_events WHERE attempt_id=? AND stage='attempt' AND result='started' LIMIT 1",
                (attempt_id,),
            ).fetchone()
        # Do not turn this lifecycle change into a bulk cleanup of legacy records.
        if tracked_attempt is None:
            return False
        if account is None or account["lifecycle"] != "active":
            return False
        if account["ever_authenticated"] or account["auth_state"] in {"authenticated", "reauth_required"}:
            return False
        with db() as connection:
            attempt_ip = connection.execute(
                "SELECT ip_id FROM onboarding_sessions WHERE id=?", (attempt_id,),
            ).fetchone()
        ip_id = int(attempt_ip[0]) if attempt_ip is not None and attempt_ip[0] is not None else None
        try:
            has_token = session_vault_for(account_id).has_saved_session_token_any_generation()
        except SessionSnapshotUnavailable:
            record_onboarding_event(
                attempt_id=attempt_id, group_id=int(account["group_id"]), account_id=account_id,
                ip_id=ip_id, stage="session_cleanup", result="deferred", error_class="SessionSnapshotUnavailable",
            )
            return False
        if has_token:
            record_onboarding_event(
                attempt_id=attempt_id, group_id=int(account["group_id"]), account_id=account_id,
                ip_id=ip_id, stage="session_cleanup", result="deferred", error_class="TokenBackedUnverifiedSession",
            )
            return False
        mark_deletion_pending(account_id, "failed_attempt")
        return True

    def delete_unverified_after_terminal_attempt(attempt_id: str, account_id: int) -> None:
        with db() as connection:
            account = connection.execute("SELECT lifecycle,deletion_reason FROM accounts WHERE id=?", (account_id,)).fetchone()
        if account is None:
            return
        if account["lifecycle"] == "delete_pending" and account["deletion_reason"] == "failed_attempt":
            if not finish_deletion(account_id, reason="failed_attempt"):
                logger.warning("onboarding_cleanup_incomplete attempt_id=%s account_id=%s", attempt_id, account_id)
            return
        if not prepare_unverified_account_cleanup(attempt_id, account_id):
            return
        if not finish_deletion(account_id, reason="failed_attempt"):
            logger.warning("onboarding_cleanup_incomplete attempt_id=%s account_id=%s", attempt_id, account_id)

    async def clean_previous_unverified_attempt(phone: str, group_id: int) -> None:
        """Finish an old failed/expired attempt before the same phone can start again."""
        now = datetime.now(timezone.utc).isoformat()
        account_id: int | None = None
        attempt_ids: list[str] = []
        deferred_error: str | None = None
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            matches = []
            for candidate in connection.execute(
                "SELECT id,phone,lifecycle,deletion_reason,ever_authenticated,auth_state,status,session_generation,phone_fingerprint "
                "FROM accounts WHERE group_id=? AND lifecycle<>'deleted'",
                (group_id,),
            ):
                old_phone = str(candidate["phone"] or "")
                try:
                    canonical = normalize_russian_phone(old_phone.removeprefix("+8") if old_phone.startswith("+8") else old_phone)
                except ValueError:
                    continue
                if canonical == phone:
                    matches.append(candidate)
            if len(matches) != 1:
                connection.commit()
                return
            account = matches[0]
            account_id = int(account["id"])
            if account["lifecycle"] == "delete_pending" and account["deletion_reason"] == "failed_attempt":
                attempt_ids = [str(row[0]) for row in connection.execute(
                    "SELECT s.id FROM onboarding_sessions s JOIN onboarding_events e ON e.attempt_id=s.id "
                    "WHERE s.account_id=? AND e.stage='attempt' AND e.result='started'",
                    (account_id,),
                )]
            elif (account["lifecycle"] != "active" or account["ever_authenticated"]
                    or account["auth_state"] in {"authenticated", "reauth_required"}):
                connection.commit()
                return
            else:
                terminal = connection.execute(
                    "SELECT s.id,s.state FROM onboarding_sessions s JOIN onboarding_events e ON e.attempt_id=s.id "
                    "WHERE s.account_id=? AND e.stage='attempt' AND e.result='started' "
                    "AND (s.state IN ('failed','expired','cancelled') OR "
                    "(s.state NOT IN ('completed','waiting_membership') AND s.expires_at<=?)) ORDER BY s.id",
                    (account_id, now),
                ).fetchall()
                if not terminal:
                    connection.commit()
                    return
                attempt_ids = [str(item["id"]) for item in terminal]
                try:
                    has_token = session_vault_for(account_id).has_saved_session_token_any_generation()
                except SessionSnapshotUnavailable:
                    has_token = True
                    deferred_error = "SessionSnapshotUnavailable"
                if has_token:
                    connection.commit()
                    deferred_error = deferred_error or "TokenBackedUnverifiedSession"
                else:
                    expired_ids = [str(item["id"]) for item in terminal if item["state"] not in terminal_onboarding_states]
                    if expired_ids:
                        connection.execute(
                            "UPDATE onboarding_sessions SET state='expired',error_code='onboarding_attempt_expired',updated_at=?,phone=NULL,full_name=NULL "
                            "WHERE id IN (" + ",".join("?" for _ in expired_ids) + ")",
                            (now, *expired_ids),
                        )
                    fingerprint = account["phone_fingerprint"] or fingerprint_for(phone)
                    connection.execute(
                        "UPDATE accounts SET lifecycle='delete_pending',deletion_reason='failed_attempt',phone_fingerprint=? "
                        "WHERE id=? AND lifecycle='active'",
                        (fingerprint, account_id),
                    )
                    connection.execute("DELETE FROM ip_assignments WHERE account_id=?", (account_id,))
                    connection.execute(
                        "UPDATE weekly_slots SET status='blocked',error_code='account_deleted',updated_at=? "
                        "WHERE account_id=? AND status='queued'",
                        (now, account_id),
                    )
                    connection.commit()
        if deferred_error:
            with db() as connection:
                deferred_ip = connection.execute(
                    "SELECT ip_id FROM ip_assignments WHERE account_id=?", (account_id,),
                ).fetchone()
                if deferred_ip is None:
                    deferred_ip = connection.execute(
                        "SELECT ip_id FROM onboarding_events WHERE account_id=? AND ip_id IS NOT NULL ORDER BY id DESC LIMIT 1",
                        (account_id,),
                    ).fetchone()
            record_onboarding_event(
                attempt_id=attempt_ids[-1] if attempt_ids else f"account-{account_id}",
                group_id=group_id, account_id=int(account_id), ip_id=int(deferred_ip[0]) if deferred_ip else None,
                stage="session_cleanup", result="deferred", error_class=deferred_error,
            )
            raise HTTPException(409, "account_session_review_required")
        if account_id is None or not attempt_ids:
            return
        cancel_onboarding_tasks(attempt_ids)
        lock = account_session_locks.for_account(account_id)
        await lock.acquire()
        lock.release()
        if not finish_deletion(account_id, reason="failed_attempt"):
            raise HTTPException(409, "account_deletion_incomplete")

    class LockedAdapter:
        def __init__(self, adapter, lock: asyncio.Lock, ip_id: int, address: str):
            self._adapter = adapter
            self._lock = lock
            self.ip_id = ip_id
            self.address = address
            self._closed = False

        def __getattr__(self, name):
            return getattr(self._adapter, name)

        async def close(self):
            if self._closed:
                return
            self._closed = True
            try:
                await self._adapter.close()
            finally:
                self._lock.release()

    async def scheduled_provider(slot):
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT a.phone,a.auth_state,a.lifecycle,p.id AS ip_id,p.address FROM accounts a JOIN ip_assignments ia ON ia.account_id=a.id "
                "JOIN server_ips p ON p.id=ia.ip_id WHERE a.id=? AND p.enabled=1 AND p.available=1",
                (slot["account_id"],),
            ).fetchone()
            if row is not None and (row["auth_state"] != "authenticated" or row["lifecycle"] != "active"):
                raise DispatchPaused("account_reauthentication_required", blocked=True)
            if row is None or not allowed_address(row["address"]):
                raise DispatchPaused("ip_assignment_unavailable", blocked=True)
            proxy = assigned_or_allocate_proxy(connection, slot["account_id"], row["ip_id"])
            if proxy is None:
                raise DispatchPaused("send_proxy_required", blocked=True)
            if not proxy["enabled"] or proxy["manual_disabled"] or proxy["check_status"] != "ok":
                raise DispatchPaused("send_proxy_unavailable", blocked=True)
            connection.commit()
        if row["address"] not in host_addresses():
            raise DispatchPaused("ip_assignment_unavailable", blocked=True)
        try:
            proxy_url = SecretBox().decrypt(proxy["url_ciphertext"])
        except ValueError:
            raise DispatchPaused("send_proxy_config_invalid", blocked=True) from None
        vault = session_vault_for(slot["account_id"])
        lock = account_session_locks.for_account(slot["account_id"])
        await lock.acquire()
        adapter = None
        try:
            def require_same_route() -> None:
                available_hosts = host_addresses()
                if row["address"] not in available_hosts:
                    raise DispatchPaused("ip_assignment_changed")
                with db() as connection:
                    current = connection.execute(
                        "SELECT ia.ip_id,p.address,p.enabled,p.available,a.lifecycle,a.auth_state,"
                        "sa.proxy_id,sr.enabled AS proxy_enabled,sr.manual_disabled,sr.check_status AS proxy_check_status "
                        "FROM ip_assignments ia "
                        "JOIN server_ips p ON p.id=ia.ip_id JOIN accounts a ON a.id=ia.account_id "
                        "LEFT JOIN send_proxy_pool_assignments sa ON sa.account_id=a.id "
                        "LEFT JOIN send_proxy_routes sr ON sr.proxy_id=sa.proxy_id AND sr.ip_id=ia.ip_id "
                        "WHERE ia.account_id=?",
                        (slot["account_id"],),
                    ).fetchone()
                    if (current is None or current["lifecycle"] != "active" or not current["enabled"] or not current["available"]
                            or int(current["ip_id"]) != int(row["ip_id"]) or current["address"] != row["address"]):
                        raise DispatchPaused("ip_assignment_changed")
                    if current["auth_state"] != "authenticated":
                        raise DispatchPaused("account_reauthentication_required", blocked=True)
                    if current["proxy_id"] != proxy["id"]:
                        raise DispatchPaused("send_proxy_changed")
                    if not current["proxy_enabled"] or current["manual_disabled"] or current["proxy_check_status"] != "ok":
                        raise DispatchPaused("send_proxy_unavailable", blocked=True)
                    paused = _dispatch_block(
                        connection, slot, expected_ip_id=row["ip_id"], expected_address=row["address"], available_hosts=available_hosts,
                    )
                    if paused is not None:
                        raise paused

            require_same_route()
            adapter = PyMaxAdapter.create(
                phone=row["phone"], source_ip=row["address"], session_vault=vault,
                send_proxy_url=proxy_url, before_network_action=require_same_route,
            )
            await adapter.connect()
            require_same_route()
            return LockedAdapter(adapter, lock, int(row["ip_id"]), row["address"])
        except BaseException as exc:
            if isinstance(exc, Exception) and PyMaxAdapter.is_invalid_saved_session_error(exc):
                mark_reauth_required(slot["account_id"])
            try:
                if adapter is not None:
                    try:
                        await adapter.close()
                    except Exception as exc:
                        logger.warning("session_close_failed account_id=%s ip_id=%s error_class=%s", slot["account_id"], row["ip_id"], type(exc).__name__)
            finally:
                lock.release()
            raise

    async def open_channel_adapter(account_id: int, *, use_proxy: bool, before_network_action: Callable[[], None]):
        lock = account_session_locks.for_account(account_id)
        await lock.acquire()
        adapter = None

        def read_route(connection: sqlite3.Connection) -> sqlite3.Row:
            row = connection.execute(
                "SELECT a.phone,a.status,a.auth_state,a.lifecycle,a.session_generation,p.id AS ip_id,p.address,"
                "p.enabled AS ip_enabled,p.available,sa.proxy_id,"
                "sr.enabled AS proxy_enabled,sr.manual_disabled,sr.check_status,sp.url_ciphertext "
                "FROM accounts a LEFT JOIN ip_assignments ia ON ia.account_id=a.id "
                "LEFT JOIN server_ips p ON p.id=ia.ip_id "
                "LEFT JOIN send_proxy_pool_assignments sa ON sa.account_id=a.id "
                "LEFT JOIN send_proxy_pool sp ON sp.id=sa.proxy_id "
                "LEFT JOIN send_proxy_routes sr ON sr.proxy_id=sa.proxy_id AND sr.ip_id=ia.ip_id WHERE a.id=?",
                (account_id,),
            ).fetchone()
            if row is None or row["status"] != "active" or row["lifecycle"] != "active":
                raise DispatchPaused("account_not_active", blocked=True)
            if row["auth_state"] != "authenticated":
                raise DispatchPaused("account_reauthentication_required", blocked=True)
            if not row["ip_enabled"] or not row["available"] or not allowed_address(row["address"]):
                raise DispatchPaused("ip_assignment_unavailable", blocked=True)
            return row

        def validate_proxy(row: sqlite3.Row) -> None:
            if row["proxy_id"] is None:
                raise DispatchPaused("send_proxy_required", blocked=True)
            if not row["proxy_enabled"] or row["manual_disabled"] or row["check_status"] != "ok":
                raise DispatchPaused("send_proxy_unavailable", blocked=True)

        def require_same_route() -> None:
            before_network_action()
            with db() as connection:
                current = read_route(connection)
            if (
                current["ip_id"] != route["ip_id"] or current["address"] != route["address"]
                or current["address"] not in host_addresses()
            ):
                raise DispatchPaused("ip_assignment_changed", blocked=True)
            if current["session_generation"] != route["session_generation"]:
                raise DispatchPaused("account_session_changed", blocked=True)
            if use_proxy:
                if current["proxy_id"] != route["proxy_id"]:
                    raise DispatchPaused("send_proxy_changed", blocked=True)
                validate_proxy(current)

        try:
            before_network_action()
            with db() as connection:
                connection.execute("BEGIN IMMEDIATE")
                route = read_route(connection)
                if use_proxy and route["proxy_id"] is None:
                    assigned_or_allocate_proxy(connection, account_id, route["ip_id"])
                    route = read_route(connection)
                if use_proxy:
                    validate_proxy(route)
                connection.commit()
            proxy_url = None
            if use_proxy:
                try:
                    proxy_url = SecretBox().decrypt(route["url_ciphertext"])
                except ValueError:
                    raise DispatchPaused("send_proxy_config_invalid", blocked=True) from None
            require_same_route()
            adapter = PyMaxAdapter.create(
                phone=route["phone"], source_ip=route["address"], session_vault=session_vault_for(account_id),
                send_proxy_url=proxy_url, before_network_action=require_same_route,
            )
            await adapter.connect()
            require_same_route()
            return LockedAdapter(adapter, lock, int(route["ip_id"]), route["address"])
        except BaseException as exc:
            try:
                if adapter is not None:
                    try:
                        await adapter.close()
                    except Exception as close_error:
                        logger.warning("channel_session_close_failed account_id=%s error_class=%s", account_id, type(close_error).__name__)
                if isinstance(exc, Exception) and PyMaxAdapter.is_invalid_saved_session_error(exc):
                    mark_reauth_required(account_id)
            finally:
                lock.release()
            raise

    worker_manager = GroupWorkerManager(database, scheduled_provider)
    channel_reaction_worker = ChannelReactionWorker(database, open_channel_adapter)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        with db() as connection:
            bootstrap_ips(connection)
            recover_in_flight(connection)
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                recover_channel_reactions(connection)
                connection.execute("UPDATE settings SET value='1' WHERE key='global_stop'")
            connection.execute("UPDATE onboarding_sessions SET state='failed',error_code='process_interrupted',updated_at=?,phone=NULL,full_name=NULL WHERE state NOT IN ('completed','failed','expired','cancelled','waiting_membership')", (datetime.now(timezone.utc).isoformat(),))
            pending_deletions = [(int(row[0]), row[1] or "owner_requested") for row in connection.execute("SELECT id,deletion_reason FROM accounts WHERE lifecycle='delete_pending'")]
            interrupted_attempts = [
                (str(row[0]), int(row[1])) for row in connection.execute(
                    "SELECT DISTINCT s.id,s.account_id FROM onboarding_sessions s JOIN onboarding_events e ON e.attempt_id=s.id "
                    "WHERE s.state IN ('failed','expired','cancelled') AND e.stage='attempt' AND e.result='started'"
                )
            ]
        for account_id, deletion_reason in pending_deletions:
            finish_deletion(account_id, reason=deletion_reason)
        for attempt_id, account_id in interrupted_attempts:
            delete_unverified_after_terminal_attempt(attempt_id, account_id)
        await worker_manager.start()
        proxy_health = asyncio.create_task(check_send_proxies_forever(), name="send-proxy-health")
        channel_task = asyncio.create_task(channel_reaction_worker.run_forever(), name="channel-reactions")
        try:
            yield
        finally:
            proxy_health.cancel()
            channel_task.cancel()
            await asyncio.gather(proxy_health, channel_task, return_exceptions=True)
            await worker_manager.stop()
            tasks = list(app.state.onboarding_tasks.items())
            with db() as connection:
                connection.execute(
                    "UPDATE onboarding_sessions SET state='failed',error_code='process_interrupted',updated_at=?,phone=NULL,full_name=NULL "
                    "WHERE state NOT IN ('completed','failed','expired','cancelled','waiting_membership')",
                    (datetime.now(timezone.utc).isoformat(),),
                )
            for _session_id, task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*(task for _session_id, task in tasks), return_exceptions=True)
            app.state.onboarding_flows.clear()

    app = FastAPI(title="MAXBOT v2", docs_url=None, redoc_url=None, lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def safe_validation_error(_request: Request, _error: RequestValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": "invalid_request"})
    app.state.database = database
    app.state.data_dir = data
    app.state.owner_username = owner_username
    app.state.owner_password_hash = password_hash
    app.state.secret_key = secret
    app.state.cookie_secure = cookie_secure
    app.state.db_context = db
    app.state.onboarding_flows = {}
    app.state.onboarding_tasks = {}
    app.state.worker_manager = worker_manager
    app.state.channel_reaction_worker = channel_reaction_worker
    app.state.account_session_locks = account_session_locks

    def cancel_onboarding_tasks(session_ids: list[str]) -> None:
        for session_id in session_ids:
            task = app.state.onboarding_tasks.get(session_id)
            if task is not None and not task.done():
                task.get_loop().call_soon_threadsafe(task.cancel)

    def cancel_group_onboarding(connection: sqlite3.Connection, group_id: int, reason: str) -> list[str]:
        ids = [row[0] for row in connection.execute(
            "SELECT s.id FROM onboarding_sessions s JOIN accounts a ON a.id=s.account_id "
            "WHERE a.group_id=? AND s.state NOT IN ('completed','failed','expired','cancelled')",
            (group_id,),
        ).fetchall()]
        if ids:
            stamp = datetime.now(timezone.utc).isoformat()
            connection.execute(
                "UPDATE onboarding_sessions SET state='cancelled',error_code=?,updated_at=? "
                ",phone=NULL,full_name=NULL "
                "WHERE state NOT IN ('completed','failed','expired','cancelled') AND id IN (" + ",".join("?" for _ in ids) + ")",
                (reason, stamp, *ids),
            )
        return ids

    def guest_onboarding_session(token: str, session_id: str) -> dict[str, object]:
        with db() as connection:
            row = connection.execute(
                "SELECT s.*,i.active AS invite_active,i.expires_at AS invite_expires_at,i.token_hash AS current_invite_hash,"
                "a.phone_fingerprint AS account_fingerprint FROM onboarding_sessions s "
                "JOIN onboarding_invites i ON i.id=s.invite_id LEFT JOIN accounts a ON a.id=s.account_id WHERE s.id=?",
                (session_id,),
            ).fetchone()
            if row is None or row["token_hash"] != digest_token(token):
                raise HTTPException(404, "onboarding_session_unavailable")
            state = row["state"]
            if state not in terminal_onboarding_states:
                now = datetime.now(timezone.utc).isoformat()
                invite_valid = bool(row["invite_active"] and row["current_invite_hash"] == row["token_hash"] and row["invite_expires_at"] > now)
                if state == "waiting_membership":
                    if not invite_valid:
                        state, error = "cancelled", "invite_unavailable"
                    else:
                        error = row["error_code"]
                        if row["expires_at"] != row["invite_expires_at"]:
                            connection.execute("UPDATE onboarding_sessions SET expires_at=?,updated_at=? WHERE id=?", (row["invite_expires_at"], now, session_id))
                elif row["expires_at"] <= now:
                    state, error = "expired", "onboarding_attempt_expired"
                elif not invite_valid:
                    state, error = "cancelled", "invite_unavailable"
                else:
                    error = None
                if error:
                    connection.execute(
                        "UPDATE onboarding_sessions SET state=?,error_code=?,updated_at=?,phone=CASE WHEN ? IN ('failed','expired','cancelled') THEN NULL ELSE phone END,"
                        "full_name=CASE WHEN ? IN ('failed','expired','cancelled') THEN NULL ELSE full_name END WHERE id=?",
                        (state, error, now, state, state, session_id),
                    )
            else:
                error = row["error_code"]
            result = dict(row)
            result["state"] = state
            result["error_code"] = error
            retry_after = None
            if error == CLOUD_PASSWORD_LOCKED and row["account_fingerprint"]:
                retry_after = password_lock_retry_after(connection, row["account_fingerprint"], time.time())
            result["retry_after_seconds"] = retry_after
            if row["state"] == "waiting_membership" and state == "waiting_membership":
                result["expires_at"] = row["invite_expires_at"]
            active_invite = bool(row["invite_active"] and row["current_invite_hash"] == row["token_hash"] and row["invite_expires_at"] > datetime.now(timezone.utc).isoformat())
        if state in {"expired", "cancelled"}:
            cancel_onboarding_tasks([session_id])
            app.state.onboarding_flows.pop(session_id, None)
        with db() as connection:
            capacity = connection.execute(
                "SELECT i.max_uses,(SELECT COUNT(*) FROM onboarding_sessions other WHERE other.invite_id=i.id "
                "AND other.token_hash=i.token_hash AND other.state NOT IN ('failed','expired','cancelled')) AS uses_count "
                "FROM onboarding_invites i WHERE i.id=?",
                (row["invite_id"],),
            ).fetchone()
        has_capacity = bool(capacity and (capacity["max_uses"] is None or capacity["uses_count"] < capacity["max_uses"]))
        result["retryable"] = bool(state in {"failed", "expired", "cancelled"} and active_invite and has_capacity and retry_after is None)
        return result

    def cancel_onboarding(session_id: str, state: str, reason: str) -> None:
        stamp = datetime.now(timezone.utc).isoformat()
        with db() as connection:
            connection.execute(
                "UPDATE onboarding_sessions SET state=?,error_code=?,updated_at=?,phone=NULL,full_name=NULL WHERE id=? "
                "AND state NOT IN ('completed','failed','expired','cancelled')",
                (state, reason, stamp, session_id),
            )
        cancel_onboarding_tasks([session_id])
        app.state.onboarding_flows.pop(session_id, None)

    def current_session(request: Request) -> sqlite3.Row:
        raw = request.cookies.get("owner_session", "")
        if not raw:
            raise HTTPException(401, "authentication_required")
        with db() as connection:
            row = connection.execute(
                "SELECT token_hash, csrf_hash, expires_at FROM owner_sessions WHERE token_hash=?",
                (digest_token(raw),),
            ).fetchone()
        if row is None or row["expires_at"] <= datetime.now(timezone.utc).isoformat():
            raise HTTPException(401, "authentication_required")
        return row

    def require_csrf(request: Request, session: sqlite3.Row = Depends(current_session)) -> sqlite3.Row:
        _require_same_origin(request)
        token = request.headers.get("x-csrf-token", "")
        if not secrets.compare_digest(digest_token(token), session["csrf_hash"]):
            raise HTTPException(403, "csrf_required")
        return session

    def rate_limited(key: str, limit: int, seconds: int) -> bool:
        now = int(time.time())
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM auth_attempts WHERE window_start<?", (now - 86400,))
            row = connection.execute("SELECT count, window_start FROM auth_attempts WHERE attempt_key=?", (key,)).fetchone()
            if row is None or now - int(row["window_start"]) >= seconds:
                connection.execute(
                    "INSERT INTO auth_attempts(attempt_key,count,window_start) VALUES(?,?,?) "
                    "ON CONFLICT(attempt_key) DO UPDATE SET count=1,window_start=excluded.window_start",
                    (key, 1, now),
                )
                connection.commit()
                return False
            count = int(row["count"])
            connection.execute("UPDATE auth_attempts SET count=count+1 WHERE attempt_key=?", (key,))
            connection.commit()
            return count >= limit

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "revision": os.getenv("BUILD_REVISION", os.getenv("GIT_SHA", "unknown"))}

    @app.post("/api/auth/login")
    def login(body: LoginBody, request: Request, response: Response) -> dict[str, str]:
        _require_same_origin(request)
        remote = request.client.host if request.client else "unknown"
        key = f"login:{digest_token(remote)}"
        if rate_limited(key, 5, 900):
            raise HTTPException(429, "login_rate_limited")
        if not secret or len(secret) < 32 or not password_hash:
            raise HTTPException(503, "owner_credentials_not_configured")
        if body.username != owner_username or not password_matches(body.password, password_hash):
            raise HTTPException(401, "invalid_credentials")
        session_token, csrf_token = new_token(), new_token(24)
        now = datetime.now(timezone.utc)
        with db() as connection:
            connection.execute(
                "INSERT INTO owner_sessions(token_hash,csrf_hash,created_at,expires_at) VALUES(?,?,?,?)",
                (digest_token(session_token), digest_token(csrf_token), now.isoformat(), (now + timedelta(days=7)).isoformat()),
            )
        response.set_cookie(
            "owner_session", session_token, httponly=True, secure=cookie_secure,
            samesite="strict", path="/", max_age=7 * 24 * 3600,
        )
        response.set_cookie(
            "owner_csrf", csrf_token, httponly=False, secure=cookie_secure,
            samesite="strict", path="/", max_age=7 * 24 * 3600,
        )
        return {"ok": "true", "csrf_token": csrf_token}

    @app.post("/api/auth/logout")
    def logout(response: Response, request: Request, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, str]:
        raw = request.cookies.get("owner_session", "")
        with db() as connection:
            connection.execute("DELETE FROM owner_sessions WHERE token_hash=?", (digest_token(raw),))
        response.delete_cookie("owner_session", path="/", secure=cookie_secure, httponly=True, samesite="strict")
        response.delete_cookie("owner_csrf", path="/", secure=cookie_secure, httponly=False, samesite="strict")
        return {"ok": "true"}

    @app.get("/api/auth/me")
    def me(_session: sqlite3.Row = Depends(current_session)) -> dict[str, str]:
        return {"username": owner_username}

    def channel_reaction_configuration(connection: sqlite3.Connection) -> dict[str, object]:
        return {**get_channel_reaction_settings(connection), "reviews": list_channel_reaction_reviews(connection)}

    @app.get("/api/channel-reactions")
    def channel_reaction_settings(_session: sqlite3.Row = Depends(current_session)) -> dict[str, object]:
        with db() as connection, connection:
            connection.execute("BEGIN")
            return channel_reaction_configuration(connection)

    @app.put("/api/channel-reactions")
    def update_channel_reaction_settings(
        body: ChannelReactionSettingsBody, _session: sqlite3.Row = Depends(require_csrf),
    ) -> dict[str, object]:
        with db() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                save_channel_reaction_settings(connection, enabled=body.enabled, channel_url=body.channel_url, reactions=body.reactions)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from None
            return channel_reaction_configuration(connection)

    @app.post("/api/channel-reactions/operations/{operation_id}/reconcile")
    def resolve_channel_reaction(
        operation_id: int, body: ChannelReactionResolutionBody, _session: sqlite3.Row = Depends(require_csrf),
    ) -> dict[str, bool]:
        with db() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            if not reconcile_channel_reaction(connection, operation_id, outcome=body.outcome):
                raise HTTPException(409, "channel_reaction_not_pending")
        return {"resolved": True}

    @app.get("/api/overview")
    def overview(_session: sqlite3.Row = Depends(current_session)) -> dict[str, object]:
        now = datetime.now(timezone.utc)
        with db() as connection:
            counts = {
                "groups": connection.execute("SELECT COUNT(*) FROM groups").fetchone()[0],
                "accounts": connection.execute("SELECT COUNT(*) FROM accounts WHERE lifecycle='active' AND ever_authenticated=1").fetchone()[0],
                "weekly_slots": connection.execute("SELECT COUNT(*) FROM weekly_slots").fetchone()[0],
                "onboarding_attempts": connection.execute(
                    "SELECT COUNT(*) FROM onboarding_sessions s JOIN accounts a ON a.id=s.account_id "
                    "WHERE a.lifecycle='active' AND s.state IN ('starting','requesting_code','waiting_code','verifying_code',"
                    "'waiting_password','verifying_password','joining_group') AND s.expires_at>?", (now.isoformat(),),
                ).fetchone()[0],
            }
            stopped = connection.execute("SELECT value FROM settings WHERE key='global_stop'").fetchone()[0] == "1"
            active_groups = connection.execute("SELECT COUNT(*) FROM groups WHERE active=1").fetchone()[0]
            readiness = connection.execute(
                "SELECT COUNT(*) AS ready_accounts,COUNT(CASE WHEN EXISTS (SELECT 1 FROM send_proxy_routes sr "
                "WHERE sr.ip_id=i.ip_id AND sr.enabled=1 AND sr.manual_disabled=0 AND sr.check_status='ok' "
                "AND (sa.proxy_id IS NULL OR sr.proxy_id=sa.proxy_id)) "
                "THEN 1 END) AS routed_accounts FROM accounts a JOIN groups g ON g.id=a.group_id "
                "JOIN ip_assignments i ON i.account_id=a.id JOIN server_ips p ON p.id=i.ip_id "
                "LEFT JOIN send_proxy_pool_assignments sa ON sa.account_id=a.id "
                "WHERE a.lifecycle='active' AND a.status='active' AND a.auth_state='authenticated' AND g.active=1 AND g.chat_id IS NOT NULL AND p.enabled=1 AND p.available=1"
            ).fetchone()
        if stopped:
            wait_reason = "Работа сейчас остановлена. Запустите её кнопкой вверху панели."
        elif not active_groups:
            wait_reason = "Нет включённых групп. Запуск не отправит сообщения, пока группу не включат."
        elif not readiness["ready_accounts"]:
            wait_reason = "Нет подключённых аккаунтов с проверенной группой и доступным IP VDS."
        elif not readiness["routed_accounts"]:
            wait_reason = "У подключённых аккаунтов нет проверенных и включённых SOCKS5 для отправки."
        elif now.astimezone(SCHEDULE_TZ).weekday() == 6:
            wait_reason = "Работа включена. В воскресенье отправок нет."
        elif not in_send_window(now):
            wait_reason = "Работа включена. Сообщения в группы отправляются с 08:00 до 20:00 по Москве в назначенные дни."
        else:
            wait_reason = "Работа включена. Отправки выполняются в назначенные дни по московскому времени."
        return {
            "counts": counts,
            "stopped": stopped,
            "run_wait_reason": wait_reason,
        }

    @app.get("/api/groups")
    def groups(_session: sqlite3.Row = Depends(current_session)) -> list[dict[str, object]]:
        now = datetime.now(timezone.utc).isoformat()
        with db() as connection:
            rows = connection.execute(
                "SELECT g.id,g.name,g.invite_link,g.chat_id,g.active,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.ever_authenticated=1 THEN a.id END) account_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.status='active' AND a.auth_state='authenticated' THEN a.id END) connected_account_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.auth_state='authenticated' THEN a.id END) authenticated_account_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND EXISTS (SELECT 1 FROM onboarding_sessions s "
                "WHERE s.account_id=a.id AND s.state IN ('starting','requesting_code','waiting_code','verifying_code',"
                "'waiting_password','verifying_password','joining_group') AND s.expires_at>?) THEN a.id END) attempt_account_count,"
                "(SELECT COUNT(*) FROM onboarding_sessions os JOIN accounts oa ON oa.id=os.account_id WHERE oa.group_id=g.id "
                "AND oa.lifecycle='active' AND os.state IN ('starting','requesting_code','waiting_code','verifying_code',"
                "'waiting_password','verifying_password','joining_group') AND os.expires_at>?) onboarding_attempt_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.auth_state<>'authenticated' AND EXISTS (SELECT 1 FROM onboarding_sessions s "
                "WHERE s.account_id=a.id AND s.state IN ('starting','requesting_code','waiting_code','verifying_code',"
                "'waiting_password','verifying_password','joining_group') AND s.expires_at>?) THEN a.id END) in_progress_account_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.auth_state<>'authenticated' AND NOT EXISTS (SELECT 1 FROM onboarding_sessions s "
                "WHERE s.account_id=a.id AND s.state IN ('starting','requesting_code','waiting_code','verifying_code',"
                "'waiting_password','verifying_password','joining_group') AND s.expires_at>?) THEN a.id END) unconfirmed_account_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.auth_state='authenticated' AND a.status IN ('active','needs_membership') AND EXISTS ("
                "SELECT 1 FROM ip_assignments ia JOIN server_ips assigned_ip ON assigned_ip.id=ia.ip_id "
                "WHERE ia.account_id=a.id AND assigned_ip.enabled=1 AND assigned_ip.available=1) THEN a.id END) verifiable_account_count "
                "FROM groups g LEFT JOIN accounts a ON a.group_id=g.id AND a.lifecycle<>'deleted' "
                "GROUP BY g.id ORDER BY g.id",
                (now, now, now, now),
            ).fetchall()
        return [dict(row) for row in rows]

    @app.get("/api/groups/{group_id}/onboarding-link")
    def get_onboarding_link(group_id: int, request: Request, response: Response, _session: sqlite3.Row = Depends(current_session)) -> dict[str, object]:
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["Vary"] = "Cookie"
        with db() as connection:
            row = connection.execute(
                "SELECT i.id,i.token_hash,i.token_ciphertext,i.expires_at,i.max_uses,i.active,"
                "(SELECT COUNT(*) FROM onboarding_sessions s WHERE s.invite_id=i.id AND s.token_hash=i.token_hash "
                "AND s.state NOT IN ('failed','expired','cancelled')) AS active_uses "
                "FROM onboarding_invites i WHERE i.group_id=?",
                (group_id,),
            ).fetchone()
            group = connection.execute("SELECT 1 FROM groups WHERE id=?", (group_id,)).fetchone()
        if group is None:
            raise HTTPException(404, "group_not_found")
        if row is None:
            return {"url": None, "expires_at": None, "max_uses": None, "status": "missing"}
        now = datetime.now(timezone.utc).isoformat()
        if not row["active"]:
            status = "revoked"
        elif row["expires_at"] <= now:
            status = "expired"
        elif row["max_uses"] is not None and row["active_uses"] >= row["max_uses"]:
            status = "exhausted"
        else:
            status = "active"
        token = SecretBox().decrypt(row["token_ciphertext"]) if status == "active" else None
        base = str(request.base_url).rstrip("/")
        path = "j" if token and len(token) in {8, 22} else "join"
        return {"url": f"{base}/{path}/{token}" if token else None, "expires_at": row["expires_at"], "max_uses": row["max_uses"], "status": status}

    @app.post("/api/groups/{group_id}/onboarding-link")
    def issue_onboarding_link(group_id: int, request: Request, response: Response, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, object]:
        response.headers["Cache-Control"] = "no-store, private"
        body = request.query_params
        rotate = body.get("rotate") == "1"
        try:
            lifetime_days = int(body.get("days", "7"))
            max_uses = int(body["max_uses"]) if body.get("max_uses") else None
        except ValueError as exc:
            raise HTTPException(422, "invalid_invite_limits") from exc
        if not 1 <= lifetime_days <= 30 or (max_uses is not None and not 1 <= max_uses <= 1000):
            raise HTTPException(422, "invalid_invite_limits")
        now = datetime.now(timezone.utc)
        box = SecretBox()
        cancelled_sessions: list[str] = []
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            group = connection.execute("SELECT id FROM groups WHERE id=?", (group_id,)).fetchone()
            if group is None:
                raise HTTPException(404, "group_not_found")
            current = connection.execute(
                "SELECT token_ciphertext,expires_at,max_uses,active FROM onboarding_invites WHERE group_id=?",
                (group_id,),
            ).fetchone()
            if current is not None and current["active"] and current["expires_at"] > now.isoformat() and not rotate:
                token = box.decrypt(current["token_ciphertext"])
                expires_at = current["expires_at"]
                max_uses = current["max_uses"]
            else:
                cancelled_sessions = cancel_group_onboarding(connection, group_id, "invite_unavailable")
                token = unique_invite_token(connection)
                expires_at = (now + timedelta(days=lifetime_days)).isoformat()
                connection.execute(
                    "INSERT INTO onboarding_invites(group_id,token_hash,token_ciphertext,created_at,expires_at,max_uses,uses_count,active) "
                    "VALUES(?,?,?,?,?,?,0,1) ON CONFLICT(group_id) DO UPDATE SET "
                    "token_hash=excluded.token_hash,token_ciphertext=excluded.token_ciphertext,created_at=excluded.created_at,"
                    "expires_at=excluded.expires_at,max_uses=excluded.max_uses,uses_count=0,active=1",
                    (group_id, digest_token(token), box.encrypt(token), now.isoformat(), expires_at, max_uses),
                )
            connection.commit()
        cancel_onboarding_tasks(cancelled_sessions)
        base = str(request.base_url).rstrip("/")
        path = "j" if len(token) in {8, 22} else "join"
        return {"url": f"{base}/{path}/{token}", "expires_at": expires_at, "max_uses": max_uses}

    @app.delete("/api/groups/{group_id}/onboarding-link")
    def revoke_onboarding_link(group_id: int, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, bool]:
        with db() as connection:
            connection.execute("UPDATE onboarding_invites SET active=0 WHERE group_id=?", (group_id,))
            cancelled_sessions = cancel_group_onboarding(connection, group_id, "invite_unavailable")
        cancel_onboarding_tasks(cancelled_sessions)
        return {"revoked": True}

    @app.get("/api/ips")
    def list_ips(_session: sqlite3.Row = Depends(current_session)) -> list[dict[str, object]]:
        now = datetime.now(timezone.utc).isoformat()
        with db() as connection:
            rows = connection.execute(
                "SELECT p.id,p.address,p.enabled,p.manual_disabled,p.available,p.last_checked_at,COUNT(DISTINCT a.id) AS assigned_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.auth_state='authenticated' THEN a.id END) AS authenticated_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.auth_state<>'authenticated' AND EXISTS ("
                "SELECT 1 FROM onboarding_sessions s WHERE s.account_id=a.id AND s.state IN "
                "('starting','requesting_code','waiting_code','verifying_code','waiting_password','verifying_password','joining_group') "
                "AND s.expires_at>?) THEN a.id END) AS in_progress_count,"
                "COUNT(DISTINCT CASE WHEN a.lifecycle='active' AND a.auth_state<>'authenticated' AND NOT EXISTS ("
                "SELECT 1 FROM onboarding_sessions s WHERE s.account_id=a.id AND s.state IN "
                "('starting','requesting_code','waiting_code','verifying_code','waiting_password','verifying_password','joining_group') "
                "AND s.expires_at>?) THEN a.id END) AS unconfirmed_count "
                "FROM server_ips p LEFT JOIN ip_assignments ia ON ia.ip_id=p.id "
                "LEFT JOIN accounts a ON a.id=ia.account_id AND a.lifecycle<>'deleted' GROUP BY p.id ORDER BY p.id",
                (now, now),
            ).fetchall()
        return [dict(row) for row in rows]

    async def refresh_ip_pool() -> list[dict[str, object]]:
        def refresh() -> list[dict[str, object]]:
            with db() as connection:
                return refresh_ips(connection)

        async with ip_refresh_lock:
            task = asyncio.create_task(asyncio.to_thread(refresh))
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError:
                # The thread can still publish its result after the coroutine is cancelled.
                await asyncio.gather(task, return_exceptions=True)
                raise

    @app.post("/api/ips/refresh")
    async def refresh_server_ips(_session: sqlite3.Row = Depends(require_csrf)) -> list[dict[str, object]]:
        return await refresh_ip_pool()

    @app.get("/api/send-proxies")
    def list_send_proxy_pool(_session: sqlite3.Row = Depends(current_session)) -> list[dict[str, object]]:
        with db() as connection:
            rows = connection.execute(
                "SELECT p.id,COUNT(a.id) AS assigned_count FROM send_proxy_pool p "
                "LEFT JOIN send_proxy_pool_assignments s ON s.proxy_id=p.id "
                "LEFT JOIN accounts a ON a.id=s.account_id AND a.lifecycle='active' "
                "GROUP BY p.id ORDER BY p.id",
            ).fetchall()
        return [dict(row) for row in rows]

    @app.get("/api/ips/{ip_id}/send-proxies")
    def list_send_proxy_routes(ip_id: int, _session: sqlite3.Row = Depends(current_session)) -> list[dict[str, object]]:
        with db() as connection:
            if connection.execute("SELECT 1 FROM server_ips WHERE id=?", (ip_id,)).fetchone() is None:
                raise HTTPException(404, "ip_not_found")
            rows = connection.execute(
                "SELECT p.id,COALESCE(r.enabled,0) AS enabled,COALESCE(r.manual_disabled,0) AS manual_disabled,"
                "COALESCE(r.check_status,'unchecked') AS check_status,"
                "r.last_checked_at,COUNT(a.id) AS assigned_count FROM send_proxy_pool p "
                "LEFT JOIN send_proxy_routes r ON r.proxy_id=p.id AND r.ip_id=? "
                "LEFT JOIN send_proxy_pool_assignments s ON s.proxy_id=p.id "
                "LEFT JOIN accounts a ON a.id=s.account_id AND a.lifecycle='active' "
                "GROUP BY p.id ORDER BY p.id", (ip_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def import_send_proxies(raw_urls: list[str]) -> dict[str, int | list[int]]:
        try:
            urls = [normalize_proxy_url(url) for url in raw_urls]
        except ValueError:
            raise HTTPException(422, "invalid_send_proxy") from None
        box = SecretBox()
        fingerprints = [digest_token(f"send-proxy:{url}") for url in urls]
        placeholders = ",".join("?" for _ in fingerprints)
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            added = connection.executemany(
                "INSERT INTO send_proxy_pool(url_ciphertext,url_fingerprint) VALUES(?,?) "
                "ON CONFLICT(url_fingerprint) DO NOTHING",
                [(box.encrypt(url), fingerprint) for url, fingerprint in zip(urls, fingerprints, strict=True)],
            ).rowcount
            ids = dict(connection.execute(
                f"SELECT url_fingerprint,id FROM send_proxy_pool WHERE url_fingerprint IN ({placeholders})", fingerprints,
            ).fetchall())
            connection.commit()
        return {"added": added, "duplicates": len(urls) - added, "proxy_ids": [ids[fingerprint] for fingerprint in fingerprints]}

    @app.post("/api/send-proxies", status_code=201)
    def add_send_proxies(body: ProxyPoolBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, int | list[int]]:
        return import_send_proxies(body.urls)

    @app.post("/api/ips/{ip_id}/send-proxies", status_code=201)
    def add_send_proxies_for_ip(ip_id: int, body: ProxyPoolBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, int | list[int]]:
        with db() as connection:
            ip = connection.execute("SELECT address FROM server_ips WHERE id=?", (ip_id,)).fetchone()
        if ip is None or not allowed_address(ip["address"]):
            raise HTTPException(404, "ip_not_found")
        return import_send_proxies(body.urls)

    async def check_proxy_routes(ip_id: int, proxy_ids: list[int]) -> list[dict[str, object]]:
        """Run a batch while the caller holds the shared proxy check lock."""
        placeholders = ",".join("?" for _ in proxy_ids)
        with db() as connection:
            ip = connection.execute("SELECT address,enabled,available FROM server_ips WHERE id=?", (ip_id,)).fetchone()
            proxies = dict(connection.execute(
                f"SELECT id,url_ciphertext FROM send_proxy_pool WHERE id IN ({placeholders})", proxy_ids,
            ).fetchall())
        if ip is None:
            raise HTTPException(404, "ip_not_found")
        if len(proxies) != len(proxy_ids):
            raise HTTPException(404, "send_proxy_not_found")
        source_ip = ip["address"]
        if not ip["enabled"] or not ip["available"] or not allowed_address(source_ip):
            raise HTTPException(409, "ip_unavailable")
        if source_ip not in await asyncio.to_thread(host_addresses):
            raise HTTPException(409, "ip_unavailable")

        permits = asyncio.Semaphore(6)

        async def probe(proxy_id: int) -> dict[str, object] | None:
            async with permits:
                with db() as connection:
                    current_ip = connection.execute(
                        "SELECT 1 FROM server_ips WHERE id=? AND address=? AND enabled=1 AND available=1", (ip_id, source_ip),
                    ).fetchone()
                if current_ip is None:
                    return None
                try:
                    url = SecretBox().decrypt(proxies[proxy_id])
                except ValueError:
                    status = "config_invalid"
                else:
                    status = await PyMaxAdapter.check_send_proxy(source_ip=source_ip, url=url)
                result = {"id": proxy_id, "check_status": status, "last_checked_at": datetime.now(timezone.utc).isoformat()}
                # Dispatch uses this status before sending. Save it as soon as this route finishes.
                with db() as connection:
                    updated = connection.execute(
                        "INSERT INTO send_proxy_routes(ip_id,proxy_id,enabled,check_status,last_checked_at) "
                        "SELECT id,:id,(:check_status='ok'),:check_status,:last_checked_at FROM server_ips "
                        "WHERE id=:ip_id AND address=:source_ip AND enabled=1 AND available=1 "
                        "ON CONFLICT(ip_id,proxy_id) DO UPDATE SET "
                        "check_status=excluded.check_status,last_checked_at=excluded.last_checked_at,"
                        "enabled=(send_proxy_routes.manual_disabled=0 AND excluded.check_status='ok')",
                        {**result, "ip_id": ip_id, "source_ip": source_ip},
                    ).rowcount
                return result if updated else None

        async with asyncio.TaskGroup() as batch:
            checks = [batch.create_task(probe(proxy_id)) for proxy_id in proxy_ids]
        results = []
        for task in checks:
            result = task.result()
            if result is None:
                raise HTTPException(409, "ip_unavailable")
            results.append(result)
        return results

    async def check_due_send_proxies() -> None:
        cutoff = (datetime.now(timezone.utc) - ROUTE_CHECK_INTERVAL).isoformat()
        with db() as connection:
            ip_ids = [row[0] for row in connection.execute(
                "SELECT id FROM server_ips WHERE enabled=1 AND available=1 ORDER BY id",
            )]
        for ip_id in ip_ids:
            while True:
                async with send_proxy_check_lock:
                    # A manual check may have finished while the background task waited.
                    with db() as connection:
                        proxy_ids = [row[0] for row in connection.execute(
                            "SELECT p.id FROM send_proxy_pool p "
                            "LEFT JOIN send_proxy_routes r ON r.proxy_id=p.id AND r.ip_id=? "
                            "WHERE COALESCE(r.manual_disabled,0)=0 AND (julianday(r.last_checked_at) IS NULL "
                            "OR julianday(r.last_checked_at)<=julianday(?) OR (r.enabled=0 AND r.check_status='ok')) "
                            "ORDER BY p.id LIMIT ?", (ip_id, cutoff, SEND_PROXY_BATCH_SIZE),
                        )]
                    if not proxy_ids:
                        break
                    try:
                        await check_proxy_routes(ip_id, proxy_ids)
                    except HTTPException as exc:
                        if exc.detail not in {"ip_not_found", "ip_unavailable"}:
                            raise
                        break

    async def check_send_proxies_forever() -> None:
        loop = asyncio.get_running_loop()
        interval = ROUTE_CHECK_INTERVAL.total_seconds()
        next_ip_refresh = loop.time() + interval
        while True:
            if loop.time() >= next_ip_refresh:
                try:
                    await refresh_ip_pool()
                except Exception as exc:
                    logger.warning("daily_ip_refresh_failed error_class=%s", type(exc).__name__)
                else:
                    next_ip_refresh = loop.time() + interval
            try:
                await check_due_send_proxies()
            except Exception as exc:
                logger.warning("send_proxy_daily_check_failed error_class=%s", type(exc).__name__)
            await asyncio.sleep(SEND_PROXY_HEALTH_POLL_SECONDS)

    @app.post("/api/ips/{ip_id}/send-proxies/check")
    async def check_send_proxies(ip_id: int, body: ProxyCheckBody, _session: sqlite3.Row = Depends(require_csrf)) -> list[dict[str, object]]:
        if manual_proxy_check_lock.locked():
            raise HTTPException(409, "send_proxy_check_in_progress")
        async with manual_proxy_check_lock, send_proxy_check_lock:
            return await check_proxy_routes(ip_id, list(dict.fromkeys(body.proxy_ids)))

    @app.patch("/api/ips/{ip_id}/send-proxies/{proxy_id}")
    async def set_send_proxy_state(ip_id: int, proxy_id: int, body: IPStateBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, bool]:
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT r.check_status FROM send_proxy_pool p CROSS JOIN server_ips i "
                "LEFT JOIN send_proxy_routes r ON r.proxy_id=p.id AND r.ip_id=i.id "
                "WHERE p.id=? AND i.id=?", (proxy_id, ip_id),
            ).fetchone()
            if row is None:
                raise HTTPException(404, "send_proxy_not_found")
            if body.enabled and row["check_status"] != "ok":
                raise HTTPException(409, "send_proxy_check_required")
            connection.execute(
                "INSERT INTO send_proxy_routes(ip_id,proxy_id,enabled,manual_disabled) VALUES(?,?,?,?) "
                "ON CONFLICT(ip_id,proxy_id) DO UPDATE SET "
                "enabled=excluded.enabled,manual_disabled=excluded.manual_disabled",
                (ip_id, proxy_id, int(body.enabled), int(not body.enabled)),
            )
            connection.commit()
        return {"enabled": body.enabled}

    @app.patch("/api/ips/{ip_id}")
    def set_ip_state(ip_id: int, body: IPStateBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, object]:
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                enable_ip(connection, ip_id, body.enabled)
            except ValueError as exc:
                connection.rollback()
                raise HTTPException(409, str(exc)) from exc
            if not body.enabled:
                connection.execute(
                    "UPDATE weekly_slots SET status='blocked',error_code='ip_assignment_unavailable',updated_at=? "
                    "WHERE account_id IN (SELECT account_id FROM ip_assignments WHERE ip_id=?) AND status='queued'",
                    (datetime.now(timezone.utc).isoformat(), ip_id),
                )
            else:
                today = datetime.now(SCHEDULE_TZ).date().isoformat()
                connection.execute(
                    "UPDATE weekly_slots SET status=CASE WHEN scheduled_date>=? THEN 'queued' ELSE 'missed' END,"
                    "error_code=NULL,updated_at=? WHERE account_id IN "
                    "(SELECT account_id FROM ip_assignments WHERE ip_id=?) AND status='blocked' "
                    "AND error_code='ip_assignment_unavailable'",
                    (today, datetime.now(timezone.utc).isoformat(), ip_id),
                )
            connection.commit()
        return {"id": ip_id, "enabled": body.enabled}

    @app.get("/api/messages")
    def messages(_session: sqlite3.Row = Depends(current_session)) -> dict[str, object]:
        with db() as connection:
            version = connection.execute("SELECT id,created_at FROM message_versions ORDER BY id DESC LIMIT 1").fetchone()
            rows = connection.execute("SELECT text FROM messages WHERE version_id=? ORDER BY ordinal", (version["id"],)).fetchall() if version else []
        return {"version": version["id"] if version else None, "created_at": version["created_at"] if version else None, "texts": [r["text"] for r in rows]}

    @app.put("/api/messages")
    def update_messages(body: TextsBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, int]:
        with db() as connection:
            try:
                version = replace_message_pool(connection, body.texts)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from exc
        return {"version": version, "count": len(body.texts)}

    @app.get("/api/log")
    def log(response: Response, _session: sqlite3.Row = Depends(current_session)) -> list[dict[str, object]]:
        response.headers["Cache-Control"] = "no-store, private"
        with db() as connection:
            audit = connection.execute(
                "SELECT created_at,kind,group_id,account_id,detail FROM audit_log ORDER BY id DESC LIMIT 200"
            ).fetchall()
            operations = connection.execute(
                "SELECT COALESCE(o.finished_at,o.started_at) AS created_at,o.status AS kind,o.operation_id,o.group_id,o.account_id,"
                "COALESCE(o.error_code,'') AS detail FROM operations o ORDER BY o.id DESC LIMIT 200"
            ).fetchall()
            onboarding = connection.execute(
                "SELECT e.created_at,e.stage AS kind,e.attempt_id,e.group_id,e.account_id,e.ip_id,"
                "e.result || CASE WHEN e.error_class IS NULL THEN '' ELSE ':' || e.error_class END AS detail,"
                "e.duration_ms,e.response_received,e.error_class,e.error_code,c.phone_ciphertext,"
                "COALESCE(s.phone,a.phone) AS legacy_phone FROM onboarding_events e "
                "LEFT JOIN onboarding_log_context c ON c.attempt_id=e.attempt_id "
                "LEFT JOIN onboarding_sessions s ON s.id=e.attempt_id LEFT JOIN accounts a ON a.id=e.account_id "
                "ORDER BY e.id DESC LIMIT 200"
            ).fetchall()
            rejected_starts = connection.execute(
                "SELECT created_at,'attempt' AS kind,attempt_id,group_id,'rejected' AS detail,"
                "rejection_code AS error_code,phone_ciphertext FROM onboarding_log_context "
                "WHERE rejection_code IS NOT NULL ORDER BY created_at DESC LIMIT 200"
            ).fetchall()
            interrupted = connection.execute(
                "SELECT s.updated_at AS created_at,'attempt' AS kind,s.id AS attempt_id,i.group_id,s.account_id,s.ip_id,"
                "s.state AS detail,s.error_code,c.phone_ciphertext,COALESCE(s.phone,a.phone) AS legacy_phone "
                "FROM onboarding_sessions s JOIN onboarding_invites i ON i.id=s.invite_id "
                "LEFT JOIN onboarding_log_context c ON c.attempt_id=s.id LEFT JOIN accounts a ON a.id=s.account_id "
                "WHERE s.state IN ('failed','expired','cancelled') "
                "AND s.error_code IN ('process_interrupted','onboarding_attempt_expired','cancelled_by_guest',"
                "'reauthentication_started','invite_unavailable','session_save_failed') "
                "AND NOT EXISTS (SELECT 1 FROM onboarding_events e WHERE e.attempt_id=s.id AND e.error_code=s.error_code) "
                "ORDER BY s.updated_at DESC LIMIT 200"
            ).fetchall()
        rows = sorted(
            [dict(row) for row in [*audit, *operations, *onboarding, *rejected_starts, *interrupted]],
            key=lambda row: _log_timestamp_key(row["created_at"]),
            reverse=True,
        )[:200]
        numbers: dict[str, str | None] = {}
        for row in rows:
            ciphertext = row.pop("phone_ciphertext", None)
            legacy_phone = row.pop("legacy_phone", None)
            attempt_id = row.get("attempt_id")
            if not attempt_id:
                continue
            if attempt_id not in numbers:
                numbers[attempt_id] = None
                try:
                    phone = SecretBox().decrypt(ciphertext) if ciphertext else legacy_phone
                    if phone:
                        numbers[attempt_id] = normalize_russian_phone(phone if ciphertext else phone.removeprefix("+8"))
                except ValueError:
                    pass
            row["phone"] = numbers[attempt_id]
        return rows

    @app.post("/api/operations/{operation_id}/resolve")
    def resolve_operation(operation_id: str, body: OperationResolutionBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, str]:
        if body.outcome == "accepted" and not (body.provider_message_id or "").strip():
            raise HTTPException(422, "provider_message_id_required")
        now = datetime.now(timezone.utc).isoformat()
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            operation = connection.execute(
                "SELECT o.*,s.text,s.scheduled_date FROM operations o JOIN weekly_slots s ON s.slot_id=o.slot_id WHERE o.operation_id=?",
                (operation_id,),
            ).fetchone()
            if operation is None:
                connection.rollback()
                raise HTTPException(404, "operation_not_found")
            if operation["status"] != "unknown":
                connection.rollback()
                raise HTTPException(409, "operation_not_unknown")
            if body.outcome == "accepted":
                message_id = (body.provider_message_id or "").strip()
                try:
                    connection.execute("INSERT INTO send_log(account_id,group_id,slot_id,sent_at,provider_message_id,text) VALUES(?,?,?,?,?,?)", (operation["account_id"], operation["group_id"], operation["slot_id"], now, message_id, operation["text"]))
                except sqlite3.IntegrityError as exc:
                    connection.rollback()
                    raise HTTPException(409, "slot_already_counted") from exc
                connection.execute("UPDATE operations SET status='accepted',finished_at=?,provider_message_id=?,error_code='manually_verified' WHERE operation_id=?", (now, message_id, operation_id))
                connection.execute("UPDATE weekly_slots SET status='accepted',error_code=NULL,updated_at=? WHERE slot_id=?", (now, operation["slot_id"]))
            else:
                today = datetime.now(SCHEDULE_TZ).date().isoformat()
                next_status = "queued" if operation["scheduled_date"] >= today else "missed"
                connection.execute("UPDATE operations SET status='rejected',finished_at=?,error_code='manually_confirmed_not_sent' WHERE operation_id=?", (now, operation_id))
                connection.execute("UPDATE weekly_slots SET status=?,error_code='manually_confirmed_not_sent',updated_at=? WHERE slot_id=?", (next_status, now, operation["slot_id"]))
            connection.execute("INSERT INTO audit_log(created_at,kind,group_id,account_id,detail) VALUES(?,?,?,?,?)", (now, "operation_manually_resolved", operation["group_id"], operation["account_id"], '{"resolution":"' + body.outcome + '"}'))
            connection.commit()
        return {"status": "accepted" if body.outcome == "accepted" else "queued_or_missed"}

    @app.get("/join/{token}")
    @app.get("/j/{token}")
    def guest_join(token: str) -> Response:
        if len(token) == 8 and token != token.upper():
            return RedirectResponse(f"/j/{token.upper()}", status_code=307)
        with db() as connection:
            row = connection.execute("SELECT 1 FROM onboarding_invites WHERE token_hash=? AND active=1", (digest_token(token),)).fetchone()
        if row is None:
            raise HTTPException(404, "invite_unavailable")
        return FileResponse(static_dir / "join.html")

    def invite_row(connection, token: str, *, require_capacity: bool = True):
        with db() as connection:
            row = connection.execute(
                "SELECT i.id,i.group_id,i.expires_at,i.max_uses,"
                "(SELECT COUNT(*) FROM onboarding_sessions s WHERE s.invite_id=i.id AND s.token_hash=i.token_hash "
                "AND s.state NOT IN ('failed','expired','cancelled')) AS uses_count,g.name,g.invite_link,g.chat_id "
                "FROM onboarding_invites i JOIN groups g ON g.id=i.group_id WHERE i.token_hash=? AND i.active=1",
                (digest_token(token),),
            ).fetchone()
        if row is None or row["expires_at"] <= datetime.now(timezone.utc).isoformat() or (
            require_capacity and row["max_uses"] is not None and row["uses_count"] >= row["max_uses"]
        ):
            raise HTTPException(404, "invite_unavailable")
        return row

    @app.get("/join-info/{token}")
    def join_info(token: str) -> dict[str, str]:
        row = invite_row(None, token, require_capacity=False)
        return {"group": row["name"], "invite_link": row["invite_link"]}

    def require_unlocked_number(connection: sqlite3.Connection, fingerprint: str) -> None:
        retry_after = password_lock_retry_after(connection, fingerprint, time.time())
        if retry_after is not None:
            raise HTTPException(429, CLOUD_PASSWORD_LOCKED, headers={"Retry-After": str(retry_after)})

    @app.post("/api/public/onboarding/{token}/start")
    async def onboarding_start(token: str, request: Request) -> dict[str, str]:
        _require_same_origin(request)
        remote = request.client.host if request.client else "unknown"
        if rate_limited(f"guest-start:{digest_token(remote)}:{digest_token(token)}", 5, 900):
            raise HTTPException(429, "onboarding_rate_limited")
        payload = await request.json()
        full_name = str(payload.get("full_name", "")).strip()[:120]
        if not full_name:
            raise HTTPException(422, "invalid_name_or_phone")
        try:
            phone = normalize_russian_phone(str(payload.get("phone", "")))
        except ValueError as exc:
            raise HTTPException(422, "invalid_russian_phone") from exc
        row = invite_row(None, token, require_capacity=False)
        fingerprint = fingerprint_for(phone)
        phone_ciphertext = SecretBox().encrypt(phone)
        session_id = new_token(16)
        expired_session_ids: list[str] = []

        def record_start_rejection(reason: str) -> None:
            try:
                with db() as connection:
                    connection.execute(
                        "INSERT INTO onboarding_log_context(attempt_id,created_at,group_id,phone_ciphertext,rejection_code) "
                        "VALUES(?,?,?,?,?)",
                        (session_id, datetime.now(timezone.utc).isoformat(), row["group_id"], phone_ciphertext, reason),
                    )
            except sqlite3.Error as exc:
                logger.warning("onboarding_rejection_persist_failed group_id=%s error_class=%s", row["group_id"], type(exc).__name__)

        try:
            with db() as connection:
                require_unlocked_number(connection, fingerprint)
            await clean_previous_unverified_attempt(phone, int(row["group_id"]))
            now = datetime.now(timezone.utc).isoformat()
            with db() as connection:
                connection.execute("BEGIN IMMEDIATE")
                current_invite = connection.execute(
                    "SELECT active,token_hash,expires_at,max_uses FROM onboarding_invites WHERE id=?",
                    (row["id"],),
                ).fetchone()
                if (current_invite is None or not current_invite["active"]
                        or current_invite["token_hash"] != digest_token(token) or current_invite["expires_at"] <= now):
                    connection.rollback()
                    raise HTTPException(404, "invite_unavailable")
                require_unlocked_number(connection, fingerprint)
                expired_session_ids = [old[0] for old in connection.execute(
                    "SELECT id FROM onboarding_sessions WHERE state NOT IN ('completed','failed','expired','cancelled','waiting_membership') AND expires_at<=?",
                    (now,),
                ).fetchall()]
                connection.execute(
                    "UPDATE onboarding_sessions SET state='expired',error_code='onboarding_attempt_expired',updated_at=?,phone=NULL,full_name=NULL "
                    "WHERE state NOT IN ('completed','failed','expired','cancelled','waiting_membership') AND expires_at<=?",
                    (now, now),
                )
                active_uses = connection.execute(
                    "SELECT COUNT(*) FROM onboarding_sessions WHERE invite_id=? AND token_hash=? "
                    "AND state NOT IN ('failed','expired','cancelled')",
                    (row["id"], digest_token(token)),
                ).fetchone()[0]
                if connection.execute("SELECT 1 FROM server_ips WHERE enabled=1 AND available=1 LIMIT 1").fetchone() is None:
                    connection.rollback()
                    raise HTTPException(409, "ip_assignment_required")
                matches = []
                for candidate in connection.execute("SELECT id,group_id,status,phone,auth_state,session_generation,lifecycle FROM accounts"):
                    old_phone = str(candidate["phone"] or "")
                    try:
                        canonical = normalize_russian_phone(old_phone.removeprefix("+8") if old_phone.startswith("+8") else old_phone)
                    except ValueError:
                        continue
                    if canonical == phone:
                        matches.append(candidate)
                if len(matches) > 1:
                    connection.rollback()
                    raise HTTPException(409, "phone_already_exists")
                existing = matches[0] if matches else None
                reusable_membership_uses = 0
                if existing is None:
                    account_id, ip_id = prepare_account(connection, group_id=row["group_id"], phone=phone, full_name=full_name)
                    connection.execute("UPDATE accounts SET phone_fingerprint=? WHERE id=?", (fingerprint, account_id))
                else:
                    if existing["lifecycle"] != "active":
                        connection.rollback()
                        raise HTTPException(409, "account_deletion_incomplete")
                    reauth_required = existing["auth_state"] == "reauth_required"
                    allowed_statuses = {"pending", "active", "needs_membership"} if reauth_required else {"pending"}
                    if existing["group_id"] != row["group_id"] or existing["status"] not in allowed_statuses:
                        connection.rollback()
                        raise HTTPException(409, "phone_already_exists")
                    in_progress = connection.execute(
                        "SELECT 1 FROM onboarding_sessions WHERE account_id=? AND state NOT IN ('failed','completed','expired','cancelled') "
                        + ("AND state<>'waiting_membership' " if reauth_required else "") + "LIMIT 1",
                        (existing["id"],),
                    ).fetchone()
                    if in_progress is not None:
                        connection.rollback()
                        raise HTTPException(409, "onboarding_in_progress")
                    if reauth_required:
                        reusable_membership_uses = connection.execute(
                            "SELECT COUNT(*) FROM onboarding_sessions WHERE account_id=? AND invite_id=? AND token_hash=? AND state='waiting_membership'",
                            (existing["id"], row["id"], digest_token(token)),
                        ).fetchone()[0]
                    try:
                        address = assign_ip(connection, existing["id"])
                    except ValueError as exc:
                        connection.rollback()
                        raise HTTPException(409, "ip_assignment_unavailable") from exc
                    account_id = existing["id"]
                    ip_id = connection.execute("SELECT id FROM server_ips WHERE address=?", (address,)).fetchone()["id"]
                    if reauth_required:
                        connection.execute(
                            "UPDATE onboarding_sessions SET state='cancelled',error_code='reauthentication_started',updated_at=?,phone=NULL,full_name=NULL "
                            "WHERE account_id=? AND state='waiting_membership'",
                            (now, existing["id"]),
                        )
                        connection.execute(
                            "UPDATE accounts SET full_name=?,phone=?,session_generation=?,auth_state='unverified',status='pending',phone_fingerprint=? WHERE id=?",
                            (full_name, phone, int(existing["session_generation"]) + 1, fingerprint, account_id),
                        )
                    else:
                        connection.execute("UPDATE accounts SET full_name=?,phone=?,phone_fingerprint=COALESCE(phone_fingerprint,?) WHERE id=?", (full_name, phone, fingerprint, account_id))
                invite_use_count = max(0, active_uses - reusable_membership_uses) + 1
                if current_invite["max_uses"] is not None and invite_use_count > current_invite["max_uses"]:
                    connection.rollback()
                    raise HTTPException(404, "invite_unavailable")
                ip_row = connection.execute("SELECT address FROM server_ips WHERE id=? AND enabled=1 AND available=1", (ip_id,)).fetchone()
                if ip_row is None or not allowed_address(ip_row["address"]) or ip_row["address"] not in host_addresses():
                    connection.rollback()
                    raise HTTPException(409, "ip_assignment_unavailable")
                source_ip = ip_row["address"]
                connection.execute(
                    "INSERT INTO onboarding_sessions(id,invite_id,token_hash,csrf_hash,phone,full_name,state,account_id,ip_id,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?, ?,?,?,?,?)",
                    (session_id, row["id"], digest_token(token), digest_token(new_token()), phone, full_name, "starting", account_id, ip_id, (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(), now, now),
                )
                connection.execute(
                    "INSERT INTO onboarding_events(created_at,attempt_id,group_id,account_id,ip_id,stage,result) VALUES(?,?,?,?,?,'attempt','started')",
                    (now, session_id, row["group_id"], account_id, ip_id),
                )
                connection.execute(
                    "INSERT INTO onboarding_log_context(attempt_id,created_at,group_id,phone_ciphertext) VALUES(?,?,?,?)",
                    (session_id, now, row["group_id"], phone_ciphertext),
                )
                connection.execute("UPDATE onboarding_invites SET uses_count=? WHERE id=?", (invite_use_count, row["id"]))
                connection.commit()
        except HTTPException as exc:
            record_start_rejection(exc.detail)
            raise
        except sqlite3.IntegrityError as exc:
            record_start_rejection("phone_already_exists")
            raise HTTPException(409, "phone_already_exists") from exc
        cancel_onboarding_tasks(expired_session_ids)

        def validate_onboarding_ip() -> None:
            with db() as connection:
                current = assigned_ip(connection, account_id)
            if current != (ip_id, source_ip) or source_ip not in host_addresses():
                raise RuntimeError("ip_assignment_changed")

        flow = WebAuthProviders(
            lambda state, hint: set_onboarding_state(session_id, state, hint),
            account_id=account_id, ip_id=ip_id, session_id=session_id,
        )
        app.state.onboarding_flows[session_id] = {"flow": flow, "account_id": account_id, "ip_id": ip_id, "group_id": row["group_id"], "phone": phone, "phone_fingerprint": fingerprint, "source_ip": source_ip, "validate_ip": validate_onboarding_ip}
        task = asyncio.create_task(run_onboarding_auth(session_id, row["invite_link"]))
        if task is not None:
            app.state.onboarding_tasks[session_id] = task
            task.add_done_callback(lambda done, sid=session_id: app.state.onboarding_tasks.pop(sid, None))
        return {"session_id": session_id, "state": "starting", "group": row["name"]}

    def set_onboarding_state(session_id: str, state: str, hint: str = "") -> None:
        with db() as connection:
            connection.execute(
                "UPDATE onboarding_sessions SET state=?,error_code=?,updated_at=?,"
                "phone=CASE WHEN ? IN ('completed','failed','expired','cancelled') THEN NULL ELSE phone END,"
                "full_name=CASE WHEN ? IN ('completed','failed','expired','cancelled') THEN NULL ELSE full_name END WHERE id=? "
                "AND state NOT IN ('completed','failed','expired','cancelled')",
                (state, hint[:120], datetime.now(timezone.utc).isoformat(), state, state, session_id),
            )

    async def run_onboarding_auth(session_id: str, invite_link: str) -> None:
        runtime = app.state.onboarding_flows.get(session_id)
        if runtime is None:
            return
        vault = session_vault_for(runtime["account_id"])
        adapter = None
        lock = account_session_locks.for_account(runtime["account_id"])
        stage = "session_open"
        stage_started = perf_counter()
        lock_acquired = False
        last_diagnostic_stage: str | None = None

        def diagnostic_callback(event_stage: str, result: str, duration_ms: int, response: bool, error_class: str | None) -> None:
            nonlocal last_diagnostic_stage
            last_diagnostic_stage = event_stage
            record_onboarding_event(
                attempt_id=session_id, group_id=runtime["group_id"], account_id=runtime["account_id"],
                ip_id=runtime["ip_id"], stage=event_stage, result=result,
                duration_ms=duration_ms, response_received=response, error_class=error_class,
            )

        def on_cloud_password_result(accepted: bool) -> None:
            fingerprint = runtime["phone_fingerprint"]
            with db() as connection:
                if accepted:
                    connection.execute(
                        "DELETE FROM cloud_password_failures WHERE phone_fingerprint=? AND (locked_until IS NULL OR locked_until<=?)",
                        (fingerprint, time.time()),
                    )
                elif record_cloud_password_failure(connection, fingerprint, time.time()):
                    raise CloudPasswordLocked()

        def validate_target(expected_chat_id: str | None = None) -> None:
            runtime["validate_ip"]()
            with db() as connection:
                current = connection.execute(
                    "SELECT s.state,s.expires_at,s.token_hash AS session_token_hash,i.active,i.expires_at AS invite_expires_at,"
                    "i.token_hash AS invite_token_hash,a.status AS account_status,a.lifecycle AS account_lifecycle,g.invite_link,g.chat_id "
                    "FROM onboarding_sessions s JOIN onboarding_invites i ON i.id=s.invite_id "
                    "JOIN accounts a ON a.id=s.account_id JOIN groups g ON g.id=a.group_id WHERE s.id=?",
                    (session_id,),
                ).fetchone()
            now = datetime.now(timezone.utc).isoformat()
            if (current is None or current["state"] in terminal_onboarding_states or current["expires_at"] <= now
                    or not current["active"] or current["session_token_hash"] != current["invite_token_hash"]
                    or current["invite_expires_at"] <= now or current["account_status"] != "pending" or current["account_lifecycle"] != "active"
                    or current["invite_link"] != invite_link):
                raise RuntimeError("invite_unavailable")
            if current["chat_id"] and expected_chat_id and str(current["chat_id"]) != str(expected_chat_id):
                raise ValueError("group_destination_mismatch")

        try:
            await lock.acquire()
            lock_acquired = True
            validate_target()
            logger.info("onboarding_stage session_id=%s account_id=%s ip_id=%s stage=%s", session_id, runtime["account_id"], runtime["ip_id"], stage)
            adapter = PyMaxAdapter.create(
                phone=runtime["phone"], source_ip=runtime["source_ip"],
                code_provider=runtime["flow"], password_provider=runtime["flow"],
                session_vault=vault, before_network_action=validate_target,
                diagnostic_callback=diagnostic_callback,
                cloud_password_result=on_cloud_password_result,
            )
            logger.info("onboarding_stage session_id=%s account_id=%s ip_id=%s stage=%s duration_ms=%d", session_id, runtime["account_id"], runtime["ip_id"], stage, int((perf_counter() - stage_started) * 1000))
            stage = "connect"
            stage_started = perf_counter()
            await adapter.connect()
            logger.info("onboarding_stage session_id=%s account_id=%s ip_id=%s stage=%s duration_ms=%d", session_id, runtime["account_id"], runtime["ip_id"], stage, int((perf_counter() - stage_started) * 1000))
            stage = "profile"
            stage_started = perf_counter()
            validate_target()
            profile = getattr(adapter.client, "me", None)
            contact = getattr(profile, "contact", None)
            max_user_id = str(getattr(contact, "id", "") or getattr(profile, "id", ""))
            if not max_user_id:
                raise RuntimeError("max_user_id_missing")
            validate_target()
            stage = "persist_authenticated_session"
            stage_started = perf_counter()
            if not adapter.persist_session_snapshot():
                raise RuntimeError("auth_session_not_saved")
            with db() as connection:
                connection.execute("BEGIN IMMEDIATE")
                enroll_channel_account(connection, runtime["account_id"])
                saved = connection.execute(
                    "UPDATE accounts SET auth_state='authenticated',ever_authenticated=1,max_user_id=? WHERE id=? AND status='pending' AND lifecycle='active'",
                    (max_user_id, runtime["account_id"]),
                )
                if saved.rowcount != 1:
                    raise RuntimeError("account_deletion_incomplete")
                if assigned_ip(connection, runtime["account_id"]) == (runtime["ip_id"], runtime["source_ip"]):
                    assigned_or_allocate_proxy(connection, runtime["account_id"], runtime["ip_id"])
                connection.commit()
            record_onboarding_event(
                attempt_id=session_id, group_id=runtime["group_id"], account_id=runtime["account_id"],
                ip_id=runtime["ip_id"], stage="authentication", result="authenticated",
                duration_ms=int((perf_counter() - stage_started) * 1000), response_received=True,
            )
            logger.info("onboarding_stage session_id=%s account_id=%s ip_id=%s stage=%s duration_ms=%d", session_id, runtime["account_id"], runtime["ip_id"], stage, int((perf_counter() - stage_started) * 1000))
            try:
                stage = "resolve_group"
                stage_started = perf_counter()
                resolved = await adapter.resolve_group_by_link(invite_link)
                chat_id = str(getattr(resolved, "id", "") or getattr(resolved, "chat_id", ""))
                resolve_error = None
            except Exception as resolve_exception:
                resolve_error = type(resolve_exception).__name__
                chat_id = ""
            if not chat_id and resolve_error is None:
                resolve_error = "GroupResolutionError"
            logger.info("onboarding_stage session_id=%s account_id=%s ip_id=%s stage=%s duration_ms=%d resolved=%s", session_id, runtime["account_id"], runtime["ip_id"], stage, int((perf_counter() - stage_started) * 1000), bool(chat_id))
            record_onboarding_event(
                attempt_id=session_id, group_id=runtime["group_id"], account_id=runtime["account_id"],
                ip_id=runtime["ip_id"], stage="resolve_group", result="resolved" if chat_id else "failed",
                duration_ms=int((perf_counter() - stage_started) * 1000), response_received=bool(chat_id),
                error_class=resolve_error if not chat_id else None,
            )
            if chat_id:
                validate_target(chat_id)
                set_onboarding_state(session_id, "joining_group")
                stage = "join_group"
                stage_started = perf_counter()
                joined, join_error = await join_group_and_confirm_membership(
                    adapter, invite_link, chat_id, before_action=lambda: validate_target(chat_id),
                )
            else:
                joined, join_error = False, "group_resolution_failed"
            record_onboarding_event(
                attempt_id=session_id, group_id=runtime["group_id"], account_id=runtime["account_id"],
                ip_id=runtime["ip_id"], stage="membership", result="confirmed" if joined else (join_error or "not_confirmed"),
                duration_ms=int((perf_counter() - stage_started) * 1000), response_received=bool(chat_id) and join_error != "membership_check_unavailable",
                error_class=None if joined else ("MembershipCheckError" if join_error == "membership_check_unavailable" else "MembershipNotConfirmed"),
            )
            logger.info(
                "onboarding_stage session_id=%s account_id=%s ip_id=%s stage=%s duration_ms=%d membership_confirmed=%s",
                session_id, runtime["account_id"], runtime["ip_id"], stage,
                int((perf_counter() - stage_started) * 1000), joined,
            )
            validate_target(chat_id)
            stage = "session_close_seal"
            await adapter.close()
            adapter = None
            with db() as connection:
                connection.execute("BEGIN IMMEDIATE")
                current = connection.execute(
                    "SELECT s.state,s.expires_at,s.token_hash AS session_token_hash,i.active,i.expires_at AS invite_expires_at,"
                    "i.token_hash AS invite_token_hash,a.status AS account_status,g.invite_link,g.chat_id,"
                    "ia.ip_id AS assigned_ip_id,p.enabled AS assigned_ip_enabled,p.available AS assigned_ip_available,p.address "
                    "FROM onboarding_sessions s JOIN onboarding_invites i ON i.id=s.invite_id "
                    "JOIN accounts a ON a.id=s.account_id JOIN groups g ON g.id=a.group_id "
                    "LEFT JOIN ip_assignments ia ON ia.account_id=a.id "
                    "LEFT JOIN server_ips p ON p.id=ia.ip_id WHERE s.id=?",
                    (session_id,),
                ).fetchone()
                now = datetime.now(timezone.utc).isoformat()
                if (current is None or current["state"] in terminal_onboarding_states or current["expires_at"] <= now
                        or not current["active"] or current["session_token_hash"] != current["invite_token_hash"]
                        or current["invite_expires_at"] <= now or current["account_status"] != "pending"
                        or current["invite_link"] != invite_link
                        or current["assigned_ip_id"] != runtime["ip_id"] or current["assigned_ip_enabled"] != 1
                        or current["assigned_ip_available"] != 1 or current["address"] != runtime["source_ip"]):
                    connection.rollback()
                    if current is not None and (current["assigned_ip_id"] != runtime["ip_id"] or current["assigned_ip_enabled"] != 1):
                        raise RuntimeError("ip_assignment_changed")
                    raise RuntimeError("invite_unavailable")
                runtime["validate_ip"]()
                if current["chat_id"] and chat_id and str(current["chat_id"]) != chat_id:
                    connection.rollback()
                    raise ValueError("group_destination_mismatch")
                if chat_id:
                    attach_group_on_first_account(connection, runtime["group_id"], chat_id)
                connection.execute("UPDATE accounts SET max_user_id=?,auth_state='authenticated',ever_authenticated=1,status=? WHERE id=? AND lifecycle='active'", (max_user_id, "active" if joined else "needs_membership", runtime["account_id"]))
                final_state = "completed" if joined else "waiting_membership"
                connection.execute(
                    "UPDATE onboarding_sessions SET state=?,error_code=?,max_user_id=?,expires_at=?,updated_at=?,"
                    "phone=CASE WHEN ?='completed' THEN NULL ELSE phone END,"
                    "full_name=CASE WHEN ?='completed' THEN NULL ELSE full_name END WHERE id=?",
                    (final_state, join_error, max_user_id, current["invite_expires_at"], now,
                     final_state, final_state, session_id),
                )
                connection.commit()
        except Exception as exc:
            waiting_for = getattr(runtime["flow"], "waiting_for", None)
            auth_stage = getattr(runtime["flow"], "current_stage", None)
            password_locked = isinstance(exc, CloudPasswordLocked)
            if stage == "connect":
                if auth_stage and auth_stage != "request_code":
                    stage = auth_stage
                elif last_diagnostic_stage:
                    stage = last_diagnostic_stage
            if isinstance(exc, TimeoutError):
                safe = f"{waiting_for}_entry_timeout" if waiting_for else "network_timeout"
            elif password_locked:
                safe = CLOUD_PASSWORD_LOCKED
            elif type(exc).__name__ == "ApiError" and getattr(exc, "error", None) == "error.profile.active.session.no2fa":
                safe = "max_password_required_on_active_session"
            elif type(exc).__name__ == "ApiError" and auth_stage == "send_code":
                safe = "code_rejected"
            elif type(exc).__name__ == "ApiError" and auth_stage == "check_password":
                safe = "password_rejected"
            elif type(exc).__name__ == "ApiError" and auth_stage == "request_code":
                safe = "max_auth_request_failed"
            elif str(exc) == "RegistrationConfig is required to register a new account":
                safe = "account_registration_required"
            elif type(exc).__name__ == "PasswordAttemptsExceededError":
                safe = "password_rejected"
            elif str(exc) == "Authentication failed: no token received":
                safe = "auth_token_missing"
            elif str(exc) in {"group_destination_mismatch", "max_user_id_missing", "group_resolution_failed", "account_registration_required", "cloud_password_rejected", "invite_unavailable", "ip_assignment_changed", "auth_session_not_saved"}:
                safe = str(exc)
            else:
                safe = type(exc).__name__.lower()
            if PyMaxAdapter.is_invalid_saved_session_error(exc):
                mark_reauth_required(runtime["account_id"])
                safe = "saved_session_rejected"
            if isinstance(exc, TimeoutError):
                if auth_stage == "wait_code_input":
                    safe = "code_entry_timeout"
                elif auth_stage == "wait_password_input":
                    safe = "password_entry_timeout"
                else:
                    safe = "network_timeout"
            event_result = "rejected" if password_locked else "failed"
            if isinstance(exc, TimeoutError) and auth_stage in {"wait_code_input", "wait_password_input"}:
                event_result = "input_timeout"
            record_onboarding_event(
                attempt_id=session_id, group_id=runtime["group_id"], account_id=runtime["account_id"],
                ip_id=runtime["ip_id"], stage=stage, result=event_result,
                duration_ms=int((perf_counter() - stage_started) * 1000),
                response_received=password_locked or type(exc).__name__ == "ApiError",
                error_class=type(exc).__name__, error_code=safe,
            )
            logger.warning("onboarding_failed session_id=%s account_id=%s ip_id=%s stage=%s duration_ms=%d error_class=%s", session_id, runtime["account_id"], runtime["ip_id"], stage, int((perf_counter() - stage_started) * 1000), type(exc).__name__)
            try:
                prepare_unverified_account_cleanup(session_id, int(runtime["account_id"]))
            except Exception as cleanup_error:
                logger.warning("onboarding_cleanup_incomplete attempt_id=%s account_id=%s error_class=%s", session_id, runtime["account_id"], type(cleanup_error).__name__)
            set_onboarding_state(session_id, "failed", safe)
        finally:
            try:
                if adapter is not None:
                    try:
                        stage = "session_close_seal"
                        stage_started = perf_counter()
                        await adapter.close()
                        logger.info("onboarding_stage session_id=%s account_id=%s ip_id=%s stage=%s duration_ms=%d", session_id, runtime["account_id"], runtime["ip_id"], stage, int((perf_counter() - stage_started) * 1000))
                    except Exception:
                        logger.warning("onboarding_failed session_id=%s account_id=%s ip_id=%s stage=session_close_seal error_class=SessionSaveError", session_id, runtime["account_id"], runtime["ip_id"])
                        record_onboarding_event(
                            attempt_id=session_id, group_id=runtime["group_id"], account_id=runtime["account_id"],
                            ip_id=runtime["ip_id"], stage=stage, result="failed",
                            duration_ms=int((perf_counter() - stage_started) * 1000),
                            error_class="SessionSaveError", error_code="session_save_failed",
                        )
                        set_onboarding_state(session_id, "failed", "session_save_failed")
            finally:
                try:
                    with db() as connection:
                        terminal = connection.execute(
                            "SELECT s.state,s.account_id FROM onboarding_sessions s WHERE s.id=?", (session_id,),
                        ).fetchone()
                    if terminal is not None and terminal["state"] in terminal_onboarding_states:
                        delete_unverified_after_terminal_attempt(session_id, int(terminal["account_id"]))
                except Exception as cleanup_error:
                    logger.warning("onboarding_cleanup_incomplete attempt_id=%s account_id=%s error_class=%s", session_id, runtime["account_id"], type(cleanup_error).__name__)
                if lock_acquired:
                    lock.release()
                app.state.onboarding_flows.pop(session_id, None)

    @app.post("/api/public/onboarding/{token}/{session_id}/code")
    async def onboarding_code(token: str, session_id: str, request: Request) -> dict[str, str]:
        _require_same_origin(request)
        remote = request.client.host if request.client else "unknown"
        if rate_limited(f"guest-code:{digest_token(remote)}:{digest_token(session_id)}", 8, 900):
            raise HTTPException(429, "code_rate_limited")
        payload = await request.json()
        code = str(payload.get("code", "")).strip()
        attempt = guest_onboarding_session(token, session_id)
        runtime = app.state.onboarding_flows.get(session_id)
        if attempt["state"] in {"expired", "cancelled"}:
            raise HTTPException(410, str(attempt["error_code"] or "onboarding_session_unavailable"))
        if runtime is None or attempt["state"] != "waiting_code":
            raise HTTPException(409, "onboarding_session_not_waiting_for_code")
        if not code.isdigit() or not 4 <= len(code) <= 8:
            raise HTTPException(422, "invalid_code")
        if runtime["flow"].codes.full():
            raise HTTPException(409, "onboarding_session_not_waiting_for_code")
        set_onboarding_state(session_id, "verifying_code")
        runtime["flow"].codes.put_nowait(code)
        return {"state": "verifying_code"}

    @app.post("/api/public/onboarding/{token}/{session_id}/password")
    async def onboarding_password(token: str, session_id: str, request: Request) -> dict[str, str]:
        _require_same_origin(request)
        remote = request.client.host if request.client else "unknown"
        if rate_limited(f"guest-password:{digest_token(remote)}:{digest_token(session_id)}", 8, 900):
            raise HTTPException(429, "password_rate_limited")
        payload = await request.json()
        password = payload.get("password") if isinstance(payload, dict) else None
        attempt = guest_onboarding_session(token, session_id)
        if attempt["retry_after_seconds"] is not None:
            raise HTTPException(429, CLOUD_PASSWORD_LOCKED, headers={"Retry-After": str(attempt["retry_after_seconds"])})
        runtime = app.state.onboarding_flows.get(session_id)
        if attempt["state"] in {"expired", "cancelled"}:
            raise HTTPException(410, str(attempt["error_code"] or "onboarding_session_unavailable"))
        if runtime is None or attempt["state"] != "waiting_password":
            raise HTTPException(409, "onboarding_session_not_waiting_for_password")
        if not isinstance(password, str) or not password or len(password) > 256:
            raise HTTPException(422, "invalid_password")
        if runtime["flow"].passwords.full():
            raise HTTPException(409, "onboarding_session_not_waiting_for_password")
        set_onboarding_state(session_id, "verifying_password")
        runtime["flow"].passwords.put_nowait(password)
        return {"state": "verifying_password"}

    @app.get("/api/public/onboarding/{token}/{session_id}")
    def onboarding_status(token: str, session_id: str) -> dict[str, object]:
        row = guest_onboarding_session(token, session_id)
        flow = app.state.onboarding_flows.get(session_id, {}).get("flow")
        return {
            "state": row["state"],
            "hint": "" if row["error_code"] == CLOUD_PASSWORD_LOCKED else flow_hint(flow),
            "error": row["error_code"] or "",
            "expires_at": row["expires_at"],
            "retryable": row["retryable"],
            "retry_after_seconds": row["retry_after_seconds"],
            "request_count_left": getattr(flow, "request_count_left", None),
            "code_length": getattr(flow, "code_length", None),
        }

    @app.post("/api/public/onboarding/{token}/{session_id}/cancel")
    async def onboarding_cancel(token: str, session_id: str, request: Request) -> dict[str, str]:
        _require_same_origin(request)
        attempt = guest_onboarding_session(token, session_id)
        if attempt["state"] == "completed":
            raise HTTPException(409, "onboarding_already_completed")
        if attempt["state"] not in terminal_onboarding_states:
            cancel_onboarding(session_id, "cancelled", "cancelled_by_guest")
        return {"state": "cancelled"}

    def flow_hint(flow) -> str:
        return str(getattr(flow, "hint", "") or "")

    @app.post("/api/public/onboarding/{token}/{session_id}/check-membership")
    async def onboarding_check_membership(token: str, session_id: str, request: Request) -> dict[str, bool]:
        _require_same_origin(request)
        remote = request.client.host if request.client else "unknown"
        if rate_limited(f"guest-membership:{digest_token(remote)}:{digest_token(session_id)}", 12, 900):
            raise HTTPException(429, "membership_check_rate_limited")
        attempt = guest_onboarding_session(token, session_id)
        if attempt["state"] in {"expired", "cancelled"}:
            raise HTTPException(410, str(attempt["error_code"] or "onboarding_session_unavailable"))
        with db() as connection:
            row = connection.execute(
                "SELECT s.*,a.group_id,a.phone,g.chat_id,p.address FROM onboarding_sessions s "
                "JOIN accounts a ON a.id=s.account_id JOIN groups g ON g.id=a.group_id "
                "JOIN ip_assignments ia ON ia.account_id=a.id JOIN server_ips p ON p.id=ia.ip_id "
                "AND p.enabled=1 AND p.available=1 WHERE s.id=? AND a.auth_state='authenticated'",
                (session_id,),
            ).fetchone()
        if row is None or row["token_hash"] != digest_token(token) or row["state"] != "waiting_membership":
            raise HTTPException(404, "onboarding_session_unavailable")
        if not row["chat_id"]:
            raise HTTPException(503, "group_resolution_failed")
        lock = account_session_locks.for_account(row["account_id"])
        adapter = None
        membership_started = perf_counter()

        def membership_diagnostic(stage: str, result: str, duration_ms: int, response: bool, error_class: str | None) -> None:
            record_onboarding_event(
                attempt_id=session_id, group_id=int(row["group_id"]), account_id=int(row["account_id"]),
                ip_id=int(row["ip_id"]), stage=stage, result=result, duration_ms=duration_ms,
                response_received=response, error_class=error_class,
            )

        def current_membership_ip() -> str:
            with db() as connection:
                assigned = assigned_ip(connection, row["account_id"])
            if assigned != (row["ip_id"], row["address"]) or row["address"] not in host_addresses():
                raise HTTPException(409, "account_assignment_changed_during_verification")
            return row["address"]

        await lock.acquire()
        try:
            source_ip = current_membership_ip()
            vault = session_vault_for(row["account_id"])
            adapter = PyMaxAdapter.create(
                phone=row["phone"], source_ip=source_ip, session_vault=vault,
                before_network_action=current_membership_ip, diagnostic_callback=membership_diagnostic,
            )
            await adapter.connect()
            current_membership_ip()
            chat = await adapter.get_chat(int(row["chat_id"]))
            current_membership_ip()
            joined = member_proof(chat, str(row["chat_id"]))
        except HTTPException:
            raise
        except Exception as exc:
            if PyMaxAdapter.is_invalid_saved_session_error(exc):
                mark_reauth_required(row["account_id"])
            record_onboarding_event(
                attempt_id=session_id, group_id=int(row["group_id"]), account_id=int(row["account_id"]),
                ip_id=int(row["ip_id"]), stage="membership_check", result="failed",
                duration_ms=int((perf_counter() - membership_started) * 1000),
                response_received=False, error_class=type(exc).__name__,
            )
            raise HTTPException(503, "membership_check_unavailable") from exc
        finally:
            try:
                if adapter is not None:
                    try:
                        await adapter.close()
                    except Exception as exc:
                        logger.error(
                            "membership_check_session_close_failed account_id=%s error_class=%s",
                            row["account_id"], type(exc).__name__,
                        )
                        raise HTTPException(503, "session_save_failed") from exc
            finally:
                lock.release()
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT s.state,s.expires_at,s.token_hash AS session_token_hash,i.active,"
                "i.expires_at AS invite_expires_at,i.token_hash AS invite_token_hash,a.group_id,a.status AS account_status,a.auth_state,"
                "g.chat_id,ia.ip_id AS assigned_ip_id,p.enabled AS assigned_ip_enabled,p.available AS assigned_ip_available,p.address "
                "FROM onboarding_sessions s JOIN onboarding_invites i ON i.id=s.invite_id "
                "JOIN accounts a ON a.id=s.account_id JOIN groups g ON g.id=a.group_id "
                "LEFT JOIN ip_assignments ia ON ia.account_id=a.id LEFT JOIN server_ips p ON p.id=ia.ip_id "
                "WHERE s.id=?",
                (session_id,),
            ).fetchone()
            now = datetime.now(timezone.utc).isoformat()
            if (current is None or current["state"] != "waiting_membership" or current["expires_at"] <= now
                    or not current["active"] or current["session_token_hash"] != current["invite_token_hash"]
                    or current["invite_expires_at"] <= now):
                connection.rollback()
                raise HTTPException(410, "onboarding_session_unavailable")
            if (int(current["group_id"]) != int(row["group_id"]) or str(current["chat_id"] or "") != str(row["chat_id"])
                    or current["account_status"] not in {"pending", "needs_membership"}):
                connection.rollback()
                raise HTTPException(409, "group_invite_changed_during_verification")
            if current["auth_state"] != "authenticated":
                connection.rollback()
                raise HTTPException(409, "account_session_unverified")
            if (current["assigned_ip_id"] != row["ip_id"] or current["assigned_ip_enabled"] != 1
                    or current["assigned_ip_available"] != 1 or current["address"] != row["address"]):
                connection.rollback()
                raise HTTPException(409, "account_assignment_changed_during_verification")
            if joined:
                connection.execute("UPDATE accounts SET status='active' WHERE id=?", (row["account_id"],))
                connection.execute(
                    "UPDATE onboarding_sessions SET state='completed',updated_at=?,phone=NULL,full_name=NULL WHERE id=?",
                    (now, session_id),
                )
            connection.commit()
        record_onboarding_event(
            attempt_id=session_id, group_id=int(row["group_id"]), account_id=int(row["account_id"]),
            ip_id=int(row["ip_id"]), stage="membership_check", result="confirmed" if joined else "not_confirmed",
            duration_ms=int((perf_counter() - membership_started) * 1000), response_received=True,
            error_class=None if joined else "MembershipNotConfirmed",
        )
        return {"joined": joined, "completed": joined}

    @app.post("/api/groups", status_code=201)
    async def add_group(body: GroupBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, object]:
        if not _valid_max_invite_link(body.invite_link):
            raise HTTPException(422, "invalid_max_invite_link")
        now = datetime.now(timezone.utc)
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("INSERT INTO groups(name,invite_link) VALUES(?,?)", (body.name.strip(), body.invite_link.strip()))
            token = unique_invite_token(connection)
            connection.execute(
                "INSERT INTO onboarding_invites(group_id,token_hash,token_ciphertext,created_at,expires_at,max_uses,uses_count,active) "
                "VALUES(?,?,?,?,?,NULL,0,1)",
                (cursor.lastrowid, digest_token(token), SecretBox().encrypt(token), now.isoformat(), (now + timedelta(days=7)).isoformat()),
            )
            result = connection.execute("SELECT id,name,chat_id,active FROM groups WHERE id=?", (cursor.lastrowid,)).fetchone()
            connection.execute("INSERT INTO audit_log(created_at,kind,group_id,detail) VALUES(CURRENT_TIMESTAMP,'group_created',?,'{}')", (cursor.lastrowid,))
            connection.commit()
        await worker_manager._sync_group_workers()
        return dict(result)

    @app.put("/api/groups/{group_id}")
    async def update_group(group_id: int, body: GroupUpdateBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, object]:
        if not _valid_max_invite_link(body.invite_link):
            raise HTTPException(422, "invalid_max_invite_link")
        cancelled_sessions: list[str] = []
        with db() as connection:
            old = connection.execute("SELECT invite_link FROM groups WHERE id=?", (group_id,)).fetchone()
            if old is None:
                raise HTTPException(404, "group_not_found")
            changed = old["invite_link"] != body.invite_link
            connection.execute("UPDATE groups SET name=?,invite_link=?,chat_id=CASE WHEN ? THEN NULL ELSE chat_id END WHERE id=?", (body.name.strip(), body.invite_link.strip(), int(changed), group_id))
            if changed:
                connection.execute("UPDATE onboarding_invites SET active=0 WHERE group_id=?", (group_id,))
                cancelled_sessions = cancel_group_onboarding(connection, group_id, "invite_unavailable")
                connection.execute("UPDATE accounts SET status='needs_membership' WHERE group_id=? AND status='active'", (group_id,))
                connection.execute("UPDATE weekly_slots SET status='blocked',error_code='destination_unverified',updated_at=CURRENT_TIMESTAMP WHERE group_id=? AND status='queued'", (group_id,))
            connection.execute("INSERT INTO audit_log(created_at,kind,group_id,detail) VALUES(CURRENT_TIMESTAMP,?,?,?)", ("group_destination_changed" if changed else "group_updated", group_id, "{}"))
            row = connection.execute("SELECT id,name,chat_id,active FROM groups WHERE id=?", (group_id,)).fetchone()
        cancel_onboarding_tasks(cancelled_sessions)
        await worker_manager._sync_group_workers()
        return dict(row)

    @app.post("/api/groups/{group_id}/active")
    async def set_group_active(group_id: int, body: RunBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, bool]:
        with db() as connection:
            cursor = connection.execute("UPDATE groups SET active=? WHERE id=?", (int(body.enabled), group_id))
            if cursor.rowcount == 0:
                raise HTTPException(404, "group_not_found")
            connection.execute("INSERT INTO audit_log(created_at,kind,group_id,detail) VALUES(CURRENT_TIMESTAMP,?,?,?)", ("group_enabled" if body.enabled else "group_disabled", group_id, "{}"))
        await worker_manager._sync_group_workers()
        return {"active": body.enabled}

    @app.get("/api/groups/{group_id}/accounts")
    def list_accounts(group_id: int, _session: sqlite3.Row = Depends(current_session)) -> list[dict[str, object]]:
        monday = monday_of(datetime.now(SCHEDULE_TZ).date())
        week_start = monday.isoformat()
        saturday = (monday + timedelta(days=5)).isoformat()
        with db() as connection:
            connection.execute("BEGIN")
            rows = connection.execute(
                "SELECT a.id,a.full_name,a.status,a.auth_state,a.lifecycle,a.ever_authenticated,a.send_day_pair,"
                "ia.ip_id,p.address AS ip_address,p.enabled AS ip_enabled,p.available AS ip_available,"
                "sa.proxy_id AS send_proxy_id,"
                "CASE WHEN sa.proxy_id IS NOT NULL THEN COALESCE(sr.enabled,0) END AS send_proxy_enabled,"
                "CASE WHEN sa.proxy_id IS NOT NULL THEN COALESCE(sr.manual_disabled,0) END AS send_proxy_manual_disabled,"
                "CASE WHEN sa.proxy_id IS NOT NULL THEN COALESCE(sr.check_status,'unchecked') END AS send_proxy_check_status,"
                "(SELECT os.state FROM onboarding_sessions os WHERE os.account_id=a.id ORDER BY os.created_at DESC LIMIT 1) AS onboarding_state,"
                "(SELECT os.error_code FROM onboarding_sessions os WHERE os.account_id=a.id ORDER BY os.created_at DESC LIMIT 1) AS onboarding_error "
                "FROM accounts a "
                "LEFT JOIN ip_assignments ia ON ia.account_id=a.id LEFT JOIN server_ips p ON p.id=ia.ip_id "
                "LEFT JOIN send_proxy_pool_assignments sa ON sa.account_id=a.id "
                "LEFT JOIN send_proxy_routes sr ON sr.proxy_id=sa.proxy_id AND sr.ip_id=ia.ip_id "
                "WHERE a.group_id=? AND a.lifecycle<>'deleted' ORDER BY a.id",
                (group_id,),
            ).fetchall()
            channel_subscriptions = channel_subscription_for_accounts(connection, group_id)
            slots = connection.execute(
                "SELECT account_id,scheduled_date,day_position,status,error_code FROM weekly_slots "
                "WHERE group_id=? AND scheduled_date BETWEEN ? AND ? AND week_start=? "
                "ORDER BY scheduled_date,day_position",
                (group_id, week_start, saturday, week_start),
            ).fetchall()
        slots_by_day: dict[tuple[int, str], list[dict[str, object]]] = {}
        for slot in slots:
            key = (slot["account_id"], slot["scheduled_date"])
            slots_by_day.setdefault(key, []).append({
                "day_position": slot["day_position"], "status": slot["status"], "error_code": slot["error_code"],
            })
        accounts = []
        for row in rows:
            pair = row["send_day_pair"]
            dates = [] if pair is None else [(monday + timedelta(days=day)).isoformat() for day in SEND_DAY_PAIRS[pair]]
            accounts.append({**dict(row), **channel_subscriptions.get(row["id"], {}), "send_days": [
                {"scheduled_date": day, "slots": slots_by_day.get((row["id"], day), [])} for day in dates
            ]})
        return accounts

    @app.put("/api/accounts/{account_id}/send-proxy")
    async def reassign_send_proxy(account_id: int, body: ProxyAssignmentBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, int]:
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT i.ip_id,a.group_id "
                "FROM accounts a JOIN ip_assignments i ON i.account_id=a.id "
                "WHERE a.id=? AND a.lifecycle='active' AND a.auth_state='authenticated'", (account_id,),
            ).fetchone()
            if current is None:
                raise HTTPException(409, "send_proxy_account_unavailable")
            proxy = connection.execute(
                "SELECT p.url_ciphertext FROM send_proxy_routes r JOIN send_proxy_pool p ON p.id=r.proxy_id "
                "WHERE r.proxy_id=? AND r.ip_id=? AND r.enabled=1 AND r.manual_disabled=0 AND r.check_status='ok'",
                (body.proxy_id, current["ip_id"]),
            ).fetchone()
            if proxy is None:
                raise HTTPException(409, "send_proxy_unavailable")
            try:
                SecretBox().decrypt(proxy["url_ciphertext"])
            except ValueError:
                raise HTTPException(409, "send_proxy_config_invalid") from None
            connection.execute(
                "INSERT INTO send_proxy_pool_assignments(account_id,proxy_id) VALUES(?,?) "
                "ON CONFLICT(account_id) DO UPDATE SET proxy_id=excluded.proxy_id,assigned_at=CURRENT_TIMESTAMP",
                (account_id, body.proxy_id),
            )
            today = datetime.now(SCHEDULE_TZ).date().isoformat()
            connection.execute(
                "UPDATE weekly_slots SET status=CASE WHEN scheduled_date<? THEN 'missed' ELSE 'queued' END,"
                "error_code=NULL,updated_at=CURRENT_TIMESTAMP WHERE account_id=? AND status='blocked' "
                "AND error_code='send_proxy_config_invalid'", (today, account_id),
            )
            connection.execute(
                "INSERT INTO audit_log(created_at,kind,group_id,account_id,detail) VALUES(CURRENT_TIMESTAMP,'send_proxy_reassigned',?,?,?)",
                (current["group_id"], account_id, "{}"),
            )
            connection.commit()
        return {"proxy_id": body.proxy_id}

    @app.delete("/api/accounts/{account_id}")
    async def delete_account(account_id: int, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, bool]:
        stamp = datetime.now(timezone.utc).isoformat()
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            account = connection.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
            if account is None:
                connection.rollback()
                raise HTTPException(404, "account_not_found")
            if account["lifecycle"] == "deleted":
                connection.commit()
                return {"deleted": True}
            if has_unresolved_reactions(connection, account_id):
                connection.rollback()
                raise HTTPException(409, "channel_reaction_reconciliation_required")
            unresolved = connection.execute(
                "SELECT 1 FROM operations WHERE account_id=? AND status IN ('in_flight','unknown') LIMIT 1",
                (account_id,),
            ).fetchone()
            if unresolved:
                connection.rollback()
                raise HTTPException(409, "operation_reconciliation_required")
            try:
                fingerprint = account["phone_fingerprint"] or fingerprint_for(account["phone"])
            except ValueError as exc:
                connection.rollback()
                raise HTTPException(503, "account_deletion_unavailable") from exc
            connection.execute(
                "UPDATE accounts SET lifecycle='delete_pending',deletion_reason='owner_requested',phone_fingerprint=? WHERE id=?",
                (fingerprint, account_id),
            )
            cancelled = [str(row[0]) for row in connection.execute(
                "SELECT id FROM onboarding_sessions WHERE account_id=? AND state NOT IN ('completed','failed','expired','cancelled')",
                (account_id,),
            )]
            if cancelled:
                connection.execute(
                    "UPDATE onboarding_sessions SET state='cancelled',error_code='account_deleted',updated_at=? WHERE id IN (" + ",".join("?" for _ in cancelled) + ")",
                    (stamp, *cancelled),
                )
            group_id = int(account["group_id"])
            assignment = connection.execute(
                "SELECT ip_id FROM ip_assignments WHERE account_id=?", (account_id,),
            ).fetchone()
            if assignment is not None:
                connection.execute(
                    "INSERT INTO onboarding_events(created_at,attempt_id,group_id,account_id,ip_id,stage,result) "
                    "VALUES(?,?,?,?,?,'deletion','started')",
                    (stamp, f"account-{account_id}", group_id, account_id, assignment["ip_id"]),
                )
            connection.execute("DELETE FROM ip_assignments WHERE account_id=?", (account_id,))
            connection.execute(
                "UPDATE weekly_slots SET status='blocked',error_code='account_deleted',updated_at=? WHERE account_id=? AND status='queued'",
                (stamp, account_id),
            )
            connection.commit()
        cancel_onboarding_tasks(cancelled)
        lock = account_session_locks.for_account(account_id)
        await lock.acquire()
        try:
            with db() as connection:
                if has_unresolved_reactions(connection, account_id):
                    raise HTTPException(409, "channel_reaction_reconciliation_required")
                unresolved = connection.execute(
                    "SELECT 1 FROM operations WHERE account_id=? AND status IN ('in_flight','unknown') LIMIT 1",
                    (account_id,),
                ).fetchone()
            if unresolved:
                raise HTTPException(409, "operation_reconciliation_required")
            if not finish_deletion(account_id, reason="owner_requested"):
                raise HTTPException(503, "account_deletion_incomplete")
        finally:
            lock.release()
        return {"deleted": True}

    @app.post("/api/groups/{group_id}/verify-destination")
    async def verify_destination(group_id: int, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, object]:
        used_ips: dict[int, tuple[int, str]] = {}
        with db() as connection:
            group = connection.execute("SELECT invite_link FROM groups WHERE id=?", (group_id,)).fetchone()
            accounts = connection.execute(
                "SELECT a.id,a.phone,p.id AS ip_id,p.address FROM accounts a JOIN ip_assignments ia ON ia.account_id=a.id "
                "JOIN server_ips p ON p.id=ia.ip_id WHERE a.group_id=? AND a.lifecycle='active' AND a.auth_state='authenticated' AND a.status IN ('active','needs_membership') "
                "AND p.enabled=1 AND p.available=1 ORDER BY a.id",
                (group_id,),
            ).fetchall()
        if group is None:
            raise HTTPException(404, "group_not_found")
        if not accounts:
            raise HTTPException(409, "no_connected_account_for_verification")
        chat_id = ""
        states: dict[int, bool] = {}
        for index, account in enumerate(accounts):
            adapter = None
            close_failed = False
            failure_code = None
            failure = None
            stage = "resolve_group" if index == 0 else "check_membership"
            lock = account_session_locks.for_account(account["id"])
            await lock.acquire()
            try:
                def require_current_assignment() -> None:
                    with db() as connection:
                        current = connection.execute(
                            "SELECT a.status,a.auth_state,ia.ip_id,p.address,p.enabled,p.available FROM accounts a "
                            "JOIN ip_assignments ia ON ia.account_id=a.id JOIN server_ips p ON p.id=ia.ip_id "
                            "WHERE a.id=? AND a.group_id=?",
                            (account["id"], group_id),
                        ).fetchone()
                        current_group = connection.execute("SELECT invite_link FROM groups WHERE id=?", (group_id,)).fetchone()
                    if current_group is None or current_group["invite_link"] != group["invite_link"]:
                        raise HTTPException(409, "group_invite_changed_during_verification")
                    if (current is None or current["status"] not in {"active", "needs_membership"} or current["auth_state"] != "authenticated"
                            or not current["enabled"] or not current["available"] or int(current["ip_id"]) != int(account["ip_id"])
                            or current["address"] != account["address"] or account["address"] not in host_addresses()):
                        raise HTTPException(409, "account_assignment_changed_during_verification")

                require_current_assignment()
                vault = session_vault_for(account["id"])
                adapter = PyMaxAdapter.create(phone=account["phone"], source_ip=account["address"], session_vault=vault, before_network_action=require_current_assignment)
                await adapter.connect()
                require_current_assignment()
                if index == 0:
                    resolved = await adapter.resolve_group_by_link(group["invite_link"])
                    require_current_assignment()
                    chat_id = str(getattr(resolved, "id", "") or getattr(resolved, "chat_id", ""))
                    if not chat_id:
                        raise RuntimeError("group_resolution_failed")
                    stage = "check_membership"
                states[int(account["id"])] = member_proof(await adapter.get_chat(int(chat_id)), chat_id)
                require_current_assignment()
            except Exception as exc:
                if PyMaxAdapter.is_invalid_saved_session_error(exc):
                    mark_reauth_required(account["id"])
                failure_code = "group_resolution_failed" if stage == "resolve_group" else "membership_check_unavailable"
                failure = exc
            finally:
                if adapter is not None:
                    try:
                        await adapter.close()
                    except Exception as exc:
                        close_failed = True
                        logger.error("destination_verification_session_close_failed account_id=%s error_class=%s", account["id"], type(exc).__name__)
                lock.release()
            if close_failed:
                raise HTTPException(503, "session_save_failed")
            if failure_code:
                if isinstance(failure, HTTPException):
                    raise failure
                raise HTTPException(503, failure_code) from failure
            used_ips[int(account["id"])] = (int(account["ip_id"]), account["address"])
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute("SELECT invite_link FROM groups WHERE id=?", (group_id,)).fetchone()
            if current is None or current["invite_link"] != group["invite_link"]:
                connection.rollback()
                raise HTTPException(409, "group_invite_changed_during_verification")
            for account_id in states:
                assignment = connection.execute(
                    "SELECT a.status,a.auth_state,ia.ip_id,p.address,p.enabled,p.available FROM accounts a JOIN ip_assignments ia ON ia.account_id=a.id "
                    "JOIN server_ips p ON p.id=ia.ip_id WHERE a.id=? AND a.group_id=?",
                    (account_id, group_id),
                ).fetchone()
                if (assignment is None or assignment["status"] not in {"active", "needs_membership"} or assignment["auth_state"] != "authenticated"
                        or not assignment["enabled"] or not assignment["available"] or int(assignment["ip_id"]) != used_ips[account_id][0]
                        or assignment["address"] != used_ips[account_id][1]):
                    connection.rollback()
                    raise HTTPException(409, "account_assignment_changed_during_verification")
            connection.execute("UPDATE groups SET chat_id=? WHERE id=?", (chat_id, group_id))
            today = datetime.now(SCHEDULE_TZ).date().isoformat()
            for account_id, joined in states.items():
                connection.execute("UPDATE accounts SET auth_state='authenticated',status=? WHERE id=?", ("active" if joined else "needs_membership", account_id))
                next_status = "queued" if joined else "blocked"
                connection.execute(
                    "UPDATE weekly_slots SET status=CASE WHEN scheduled_date>=? THEN ? ELSE 'missed' END,"
                    "error_code=CASE WHEN ?='queued' THEN NULL ELSE 'account_not_active' END,updated_at=? "
                    "WHERE account_id=? AND status='blocked' AND error_code IN ('destination_unverified','account_not_active')",
                    (today, next_status, next_status, datetime.now(timezone.utc).isoformat(), account_id),
                )
            connection.execute("INSERT INTO audit_log(created_at,kind,group_id,detail) VALUES(CURRENT_TIMESTAMP,'group_destination_verified',?,'{}')", (group_id,))
            connection.commit()
        return {"chat_id": chat_id, "verified_accounts": sum(states.values()), "accounts_needing_membership": sum(not v for v in states.values())}

    @app.post("/api/accounts/{account_id}/ip")
    def reassign_ip(account_id: int, body: IPAssignmentBody, _session: sqlite3.Row = Depends(require_csrf)) -> dict[str, object]:
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            account = connection.execute("SELECT group_id,lifecycle FROM accounts WHERE id=?", (account_id,)).fetchone()
            ip_row = connection.execute("SELECT id,address,enabled,available FROM server_ips WHERE id=?", (body.ip_id,)).fetchone()
            if account is None or account["lifecycle"] != "active" or ip_row is None:
                connection.rollback()
                raise HTTPException(404, "account_or_ip_not_found")
            if not ip_row["enabled"] or not ip_row["available"] or not allowed_address(ip_row["address"]) or ip_row["address"] not in host_addresses():
                connection.rollback()
                raise HTTPException(422, "ip_unavailable")
            connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?) ON CONFLICT(account_id) DO UPDATE SET ip_id=excluded.ip_id,assigned_at=CURRENT_TIMESTAMP", (account_id, body.ip_id))
            today = datetime.now(SCHEDULE_TZ).date().isoformat()
            connection.execute(
                "UPDATE weekly_slots SET status=CASE WHEN scheduled_date>=? THEN 'queued' ELSE 'missed' END,"
                "error_code=NULL,updated_at=? WHERE account_id=? AND status='blocked' AND error_code='ip_assignment_unavailable'",
                (today, datetime.now(timezone.utc).isoformat(), account_id),
            )
            connection.execute("INSERT INTO audit_log(created_at,kind,group_id,account_id,detail) VALUES(CURRENT_TIMESTAMP,'ip_reassigned',?,?,?)", (account["group_id"], account_id, "{}"))
            connection.commit()
        return {"ip_id": ip_row["id"], "ip_address": ip_row["address"]}

    @app.post("/api/run/stop")
    async def stop(_session: sqlite3.Row = Depends(require_csrf)) -> dict[str, bool]:
        with db() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            set_channel_reactions_run(connection, stopped=True)
            connection.execute("UPDATE settings SET value='1' WHERE key='global_stop'")
        return {"stopped": True}

    @app.post("/api/run/start")
    async def start(_session: sqlite3.Row = Depends(require_csrf)) -> dict[str, bool]:
        with db() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            set_channel_reactions_run(connection, stopped=False)
            connection.execute("UPDATE settings SET value='0' WHERE key='global_stop'")
        return {"stopped": False}

    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=static_dir), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(static_dir / "index.html")

    return app


def _require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        return
    parsed = urlsplit(origin)
    if parsed.netloc.lower() != request.url.netloc.lower() or parsed.scheme not in ("https", "http"):
        raise HTTPException(403, "invalid_origin")
