from __future__ import annotations

import sqlite3
from pathlib import Path


WEEKLY_SLOT_DEFINITION = """(
    id INTEGER PRIMARY KEY,
    slot_id TEXT NOT NULL UNIQUE,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    week_start TEXT NOT NULL,
    scheduled_date TEXT NOT NULL,
    day_position INTEGER NOT NULL DEFAULT 1 CHECK(day_position BETWEEN 1 AND 5),
    message_version_id INTEGER NOT NULL REFERENCES message_versions(id),
    text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    retry_count INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(account_id, week_start, scheduled_date, day_position)
)"""


SCHEMA = f"""
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    invite_link TEXT NOT NULL,
    chat_id TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS proxies (
    id INTEGER PRIMARY KEY,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    url_ciphertext TEXT NOT NULL,
    label TEXT NOT NULL,
    position INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    UNIQUE(group_id, position)
);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    phone TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    max_user_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    auth_state TEXT NOT NULL DEFAULT 'unverified',
    lifecycle TEXT NOT NULL DEFAULT 'active',
    deletion_reason TEXT,
    ever_authenticated INTEGER NOT NULL DEFAULT 0,
    phone_fingerprint TEXT,
    send_weekday INTEGER CHECK(send_weekday BETWEEN 0 AND 6),
    send_day_pair INTEGER CHECK(send_day_pair BETWEEN 0 AND 2),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS proxy_assignments (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    proxy_id INTEGER NOT NULL REFERENCES proxies(id),
    assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS server_ips (
    id INTEGER PRIMARY KEY,
    address TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 0,
    manual_disabled INTEGER NOT NULL DEFAULT 0 CHECK(manual_disabled IN (0,1)),
    available INTEGER NOT NULL DEFAULT 0,
    last_checked_at TEXT,
    last_assigned_at TEXT
);
CREATE TABLE IF NOT EXISTS ip_assignments (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    ip_id INTEGER NOT NULL REFERENCES server_ips(id),
    assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS send_proxies (
    id INTEGER PRIMARY KEY,
    ip_id INTEGER NOT NULL REFERENCES server_ips(id),
    url_ciphertext TEXT NOT NULL,
    url_fingerprint TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
    manual_disabled INTEGER NOT NULL DEFAULT 0 CHECK(manual_disabled IN (0,1)),
    check_status TEXT NOT NULL DEFAULT 'unchecked',
    last_checked_at TEXT,
    UNIQUE(ip_id, url_fingerprint)
);
CREATE TABLE IF NOT EXISTS send_proxy_assignments (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    proxy_id INTEGER NOT NULL REFERENCES send_proxies(id),
    assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_send_proxy_assignments_proxy ON send_proxy_assignments(proxy_id);
CREATE TABLE IF NOT EXISTS send_proxy_pool (
    id INTEGER PRIMARY KEY,
    url_ciphertext TEXT NOT NULL,
    url_fingerprint TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS send_proxy_routes (
    ip_id INTEGER NOT NULL REFERENCES server_ips(id),
    proxy_id INTEGER NOT NULL REFERENCES send_proxy_pool(id),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
    manual_disabled INTEGER NOT NULL DEFAULT 0 CHECK(manual_disabled IN (0,1)),
    check_status TEXT NOT NULL DEFAULT 'unchecked',
    last_checked_at TEXT,
    PRIMARY KEY(ip_id, proxy_id)
);
CREATE INDEX IF NOT EXISTS idx_send_proxy_routes_proxy ON send_proxy_routes(proxy_id);
CREATE TABLE IF NOT EXISTS send_proxy_pool_assignments (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    proxy_id INTEGER NOT NULL REFERENCES send_proxy_pool(id),
    assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_send_proxy_pool_assignments_proxy ON send_proxy_pool_assignments(proxy_id);
CREATE TABLE IF NOT EXISTS owner_sessions (
    token_hash TEXT PRIMARY KEY,
    csrf_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_attempts (
    attempt_key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    window_start INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cloud_password_failures (
    phone_fingerprint TEXT NOT NULL PRIMARY KEY,
    locked_until REAL
);
CREATE TABLE IF NOT EXISTS onboarding_invites (
    id INTEGER PRIMARY KEY,
    group_id INTEGER NOT NULL UNIQUE REFERENCES groups(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    token_ciphertext TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    max_uses INTEGER,
    uses_count INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS onboarding_sessions (
    id TEXT PRIMARY KEY,
    invite_id INTEGER NOT NULL REFERENCES onboarding_invites(id),
    token_hash TEXT NOT NULL,
    csrf_hash TEXT NOT NULL,
    phone TEXT,
    full_name TEXT,
    state TEXT NOT NULL,
    max_user_id TEXT,
    account_id INTEGER REFERENCES accounts(id),
    proxy_id INTEGER REFERENCES proxies(id),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    error_code TEXT
);
CREATE TABLE IF NOT EXISTS message_versions (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    checksum TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY,
    version_id INTEGER NOT NULL REFERENCES message_versions(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    text TEXT NOT NULL,
    UNIQUE(version_id, ordinal),
    UNIQUE(version_id, text)
);
CREATE TABLE IF NOT EXISTS message_bag (
    id INTEGER PRIMARY KEY,
    version_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    UNIQUE(version_id, position),
    UNIQUE(version_id, message_id)
);
CREATE TABLE IF NOT EXISTS weekly_slots {WEEKLY_SLOT_DEFINITION};
CREATE TABLE IF NOT EXISTS chat_dispatch_policies (
    chat_id TEXT PRIMARY KEY,
    pause_seconds INTEGER NOT NULL CHECK(pause_seconds >= 0),
    daily_limit INTEGER NOT NULL CHECK(daily_limit >= 0)
);
CREATE TABLE IF NOT EXISTS group_worker_leases (
    group_id INTEGER PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operations (
    id INTEGER PRIMARY KEY,
    operation_id TEXT NOT NULL UNIQUE,
    slot_id TEXT NOT NULL REFERENCES weekly_slots(slot_id),
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    group_id INTEGER NOT NULL REFERENCES groups(id),
    destination_chat_id TEXT,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    dispatch_finished_at TEXT,
    provider_message_id TEXT,
    error_code TEXT
);
CREATE INDEX IF NOT EXISTS idx_operations_slot ON operations(slot_id, id);
CREATE TABLE IF NOT EXISTS send_log (
    id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    group_id INTEGER NOT NULL REFERENCES groups(id),
    slot_id TEXT NOT NULL UNIQUE REFERENCES weekly_slots(slot_id),
    sent_at TEXT NOT NULL,
    provider_message_id TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    group_id INTEGER,
    account_id INTEGER,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS onboarding_events (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    group_id INTEGER NOT NULL REFERENCES groups(id),
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    ip_id INTEGER REFERENCES server_ips(id),
    stage TEXT NOT NULL,
    result TEXT NOT NULL,
    duration_ms INTEGER,
    response_received INTEGER NOT NULL DEFAULT 0,
    error_class TEXT,
    error_code TEXT
);
CREATE TABLE IF NOT EXISTS onboarding_log_context (
    attempt_id TEXT NOT NULL PRIMARY KEY,
    created_at TEXT NOT NULL,
    group_id INTEGER NOT NULL REFERENCES groups(id),
    phone_ciphertext TEXT NOT NULL,
    rejection_code TEXT
);
CREATE INDEX IF NOT EXISTS idx_onboarding_rejected_starts ON onboarding_log_context(created_at DESC)
    WHERE rejection_code IS NOT NULL;
CREATE TABLE IF NOT EXISTS channel_reaction_configs (
    id INTEGER PRIMARY KEY,
    channel_url TEXT NOT NULL,
    reactions TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    chat_id INTEGER,
    retired_at_ms INTEGER,
    history_through_ms INTEGER,
    scan_before_ms INTEGER,
    scan_floor_ms INTEGER,
    scan_newest_ms INTEGER,
    scan_page_size INTEGER NOT NULL DEFAULT 50
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_channel_reaction_current
    ON channel_reaction_configs((1)) WHERE retired_at_ms IS NULL;
CREATE TABLE IF NOT EXISTS channel_reaction_pauses (
    id INTEGER PRIMARY KEY,
    scope INTEGER NOT NULL,
    started_at_ms INTEGER NOT NULL,
    resumed_at_ms INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_channel_reaction_open_pause
    ON channel_reaction_pauses(scope) WHERE resumed_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_channel_reaction_pause_time ON channel_reaction_pauses(scope,started_at_ms);
CREATE TABLE IF NOT EXISTS channel_subscriptions (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id),
    config_id INTEGER NOT NULL REFERENCES channel_reaction_configs(id),
    status TEXT NOT NULL DEFAULT 'pending',
    joined_at_ms INTEGER,
    last_emoji TEXT,
    next_attempt_ms INTEGER NOT NULL DEFAULT 0,
    error_code TEXT
);
CREATE INDEX IF NOT EXISTS idx_channel_subscription_ready ON channel_subscriptions(config_id,status,next_attempt_ms);
CREATE TABLE IF NOT EXISTS channel_reaction_operations (
    id INTEGER PRIMARY KEY,
    config_id INTEGER NOT NULL REFERENCES channel_reaction_configs(id),
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    chat_id INTEGER NOT NULL,
    post_id INTEGER NOT NULL,
    published_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    emoji TEXT,
    next_attempt_ms INTEGER NOT NULL DEFAULT 0,
    inspect_pending INTEGER NOT NULL DEFAULT 0 CHECK(inspect_pending IN (0,1)),
    read_due_ms INTEGER,
    UNIQUE(account_id,chat_id,post_id)
);
CREATE INDEX IF NOT EXISTS idx_channel_reaction_op_config ON channel_reaction_operations(config_id,status,next_attempt_ms);
CREATE INDEX IF NOT EXISTS idx_channel_reaction_op_account ON channel_reaction_operations(account_id,config_id,published_at_ms);
CREATE INDEX IF NOT EXISTS idx_channel_reaction_unresolved ON channel_reaction_operations(account_id,config_id)
    WHERE status IN ('in_flight','unknown');
"""

DEFAULTS = {
    "global_stop": "1",
}


def connect(path: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(path), timeout=15, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=15000")
    if str(path) != ":memory:":
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
    return connection


def initialize(connection: sqlite3.Connection) -> None:
    connection.executescript(SCHEMA)
    _migrate_weekly_slots(connection)
    _migrate_send_proxy_pool(connection)
    connection.execute("CREATE INDEX IF NOT EXISTS idx_weekly_due ON weekly_slots(group_id, scheduled_date, status)")
    columns = {row[1] for row in connection.execute("PRAGMA table_info(accounts)")}
    if "send_day_pair" not in columns:
        connection.execute("ALTER TABLE accounts ADD COLUMN send_day_pair INTEGER CHECK(send_day_pair BETWEEN 0 AND 2)")
    connection.execute("UPDATE accounts SET send_day_pair=send_weekday % 3 WHERE send_day_pair IS NULL AND send_weekday BETWEEN 0 AND 5")
    if "session_generation" not in columns:
        connection.execute("ALTER TABLE accounts ADD COLUMN session_generation INTEGER NOT NULL DEFAULT 0")
    if "auth_state" not in columns:
        connection.execute("ALTER TABLE accounts ADD COLUMN auth_state TEXT NOT NULL DEFAULT 'unverified'")
        connection.execute(
            "UPDATE accounts SET auth_state='authenticated' WHERE status IN ('active','needs_membership')"
        )
    columns = {row[1] for row in connection.execute("PRAGMA table_info(accounts)")}
    if "lifecycle" not in columns:
        connection.execute("ALTER TABLE accounts ADD COLUMN lifecycle TEXT NOT NULL DEFAULT 'active'")
    if "deletion_reason" not in columns:
        connection.execute("ALTER TABLE accounts ADD COLUMN deletion_reason TEXT")
    if "ever_authenticated" not in columns:
        connection.execute("ALTER TABLE accounts ADD COLUMN ever_authenticated INTEGER NOT NULL DEFAULT 0")
        connection.execute(
            "UPDATE accounts SET ever_authenticated=1 WHERE auth_state IN ('authenticated','reauth_required') "
            "OR status IN ('active','needs_membership') OR max_user_id IS NOT NULL"
        )
    if "phone_fingerprint" not in columns:
        connection.execute("ALTER TABLE accounts ADD COLUMN phone_fingerprint TEXT")
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_account_phone_fingerprint ON accounts(phone_fingerprint) "
        "WHERE phone_fingerprint IS NOT NULL"
    )
    columns = {row[1] for row in connection.execute("PRAGMA table_info(onboarding_sessions)")}
    if "ip_id" not in columns:
        connection.execute("ALTER TABLE onboarding_sessions ADD COLUMN ip_id INTEGER REFERENCES server_ips(id)")
    event_columns = {row[1] for row in connection.execute("PRAGMA table_info(onboarding_events)")}
    if "error_code" not in event_columns:
        connection.execute("ALTER TABLE onboarding_events ADD COLUMN error_code TEXT")
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_onboarding_event_error ON onboarding_events(attempt_id,error_code) WHERE error_code IS NOT NULL"
    )
    ip_columns = {row[1] for row in connection.execute("PRAGMA table_info(server_ips)")}
    if "last_assigned_at" not in ip_columns:
        connection.execute("ALTER TABLE server_ips ADD COLUMN last_assigned_at TEXT")
    if "manual_disabled" not in ip_columns:
        connection.execute(
            "ALTER TABLE server_ips ADD COLUMN manual_disabled INTEGER NOT NULL DEFAULT 0 CHECK(manual_disabled IN (0,1))"
        )
    operation_columns = {row[1] for row in connection.execute("PRAGMA table_info(operations)")}
    if "destination_chat_id" not in operation_columns:
        connection.execute("ALTER TABLE operations ADD COLUMN destination_chat_id TEXT")
    if "dispatch_finished_at" not in operation_columns:
        connection.execute("ALTER TABLE operations ADD COLUMN dispatch_finished_at TEXT")
    channel_columns = {row[1] for row in connection.execute("PRAGMA table_info(channel_reaction_operations)")}
    if "read_due_ms" not in channel_columns:
        connection.execute("ALTER TABLE channel_reaction_operations ADD COLUMN read_due_ms INTEGER")
    connection.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_in_flight ON operations(destination_chat_id) "
        "WHERE destination_chat_id IS NOT NULL AND status='in_flight'"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_chat_daily_operations ON operations(destination_chat_id,status,started_at)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_chat_dispatch_finishes ON operations(destination_chat_id,status,dispatch_finished_at)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_chat_group_turn ON operations(destination_chat_id,group_id,id) "
        "WHERE status IN ('accepted','unknown')"
    )
    connection.execute(
        "UPDATE onboarding_sessions SET phone=NULL,full_name=NULL WHERE state IN "
        "('completed','failed','expired','cancelled')"
    )
    connection.executemany(
        "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", DEFAULTS.items()
    )


def _migrate_send_proxy_pool(connection: sqlite3.Connection) -> None:
    migration_key = "send_proxy_pool_migrated"
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(send_proxies)")}
        if "check_status" not in columns:
            connection.execute("ALTER TABLE send_proxies ADD COLUMN check_status TEXT NOT NULL DEFAULT 'unchecked'")
        if "last_checked_at" not in columns:
            connection.execute("ALTER TABLE send_proxies ADD COLUMN last_checked_at TEXT")
        if "manual_disabled" not in columns:
            connection.execute(
                "ALTER TABLE send_proxies ADD COLUMN manual_disabled INTEGER NOT NULL DEFAULT 0 CHECK(manual_disabled IN (0,1))"
            )

        route_columns = {row[1] for row in connection.execute("PRAGMA table_info(send_proxy_routes)")}
        if "manual_disabled" not in route_columns:
            connection.execute(
                "ALTER TABLE send_proxy_routes ADD COLUMN manual_disabled INTEGER NOT NULL DEFAULT 0 CHECK(manual_disabled IN (0,1))"
            )
            # Keep checked routes that were disabled in the preview disabled across automatic checks.
            connection.execute(
                "UPDATE send_proxy_routes SET manual_disabled=1 WHERE enabled=0 AND check_status<>'unchecked'"
            )
        if connection.execute("SELECT 1 FROM settings WHERE key=?", (migration_key,)).fetchone() is not None:
            return

        # Keep the largest existing ID for each URL so future inserts follow the legacy ID range.
        connection.execute(
            "INSERT INTO send_proxy_pool(id,url_ciphertext,url_fingerprint) "
            "SELECT id,url_ciphertext,url_fingerprint FROM send_proxies "
            "WHERE id IN (SELECT MAX(id) FROM send_proxies GROUP BY url_fingerprint)"
        )
        connection.execute(
            "INSERT INTO send_proxy_routes(ip_id,proxy_id,enabled,manual_disabled,check_status,last_checked_at) "
            "SELECT old.ip_id,p.id,old.enabled,old.manual_disabled,old.check_status,old.last_checked_at FROM send_proxies old "
            "LEFT JOIN send_proxy_pool p ON p.url_fingerprint=old.url_fingerprint"
        )
        connection.execute(
            "INSERT INTO send_proxy_pool_assignments(account_id,proxy_id,assigned_at) "
            "SELECT a.account_id,p.id,a.assigned_at FROM send_proxy_assignments a "
            "LEFT JOIN send_proxies old ON old.id=a.proxy_id "
            "LEFT JOIN send_proxy_pool p ON p.url_fingerprint=old.url_fingerprint"
        )
        connection.execute("INSERT INTO settings(key,value) VALUES(?,'1')", (migration_key,))


def _migrate_weekly_slots(connection: sqlite3.Connection) -> None:
    actual_columns = {row[1] for row in connection.execute("PRAGMA table_info(weekly_slots)")}
    if "day_position" in actual_columns:
        return
    columns = (
        "id", "slot_id", "account_id", "group_id", "week_start", "scheduled_date",
        "message_version_id", "text", "status", "retry_count", "error_code", "updated_at",
    )
    if actual_columns != set(columns):
        raise sqlite3.DatabaseError("unexpected_weekly_slots_schema")

    # SQLite needs a transactional table swap to replace the old inline UNIQUE constraint.
    # Existing slot keys stay the same for both operations and send_log.
    foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()[0]
    connection.execute("PRAGMA foreign_keys=OFF")
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(f"CREATE TABLE weekly_slots_upgrade {WEEKLY_SLOT_DEFINITION}")
        names = ",".join(columns)
        connection.execute(f"INSERT INTO weekly_slots_upgrade({names}) SELECT {names} FROM weekly_slots")
        connection.execute("DROP TABLE weekly_slots")
        connection.execute("ALTER TABLE weekly_slots_upgrade RENAME TO weekly_slots")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise sqlite3.IntegrityError("weekly_slot_references_invalid")
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.execute(f"PRAGMA foreign_keys={foreign_keys}")
