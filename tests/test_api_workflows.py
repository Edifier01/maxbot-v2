import asyncio
import os
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import bcrypt
import pytest
from pymax.exceptions import ApiError
from pymax.protocol.enums import Opcode
from fastapi.testclient import TestClient

from maxbot_v2.app import create_app
from maxbot_v2.crypto import SecretBox
from maxbot_v2.db import connect
from maxbot_v2.lifecycle import phone_fingerprint
from maxbot_v2.message_pool import replace_message_pool
from maxbot_v2.onboarding import record_cloud_password_failure
from maxbot_v2.scheduling import SCHEDULE_TZ, create_weekly_slot, monday_of
from maxbot_v2.security import digest_token


def owner_client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", SecretBox.generate_key())
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: {"62.109.20.186"})
    monkeypatch.setattr("maxbot_v2.egress.host_addresses", lambda: {"62.109.20.186"})
    monkeypatch.setattr("maxbot_v2.egress.probe_address", lambda _address: True)
    app = create_app(
        db_path=tmp_path / "app.db",
        data_dir=tmp_path / "data",
        owner_username="edifier8989",
        owner_password_hash=bcrypt.hashpw(b"correct horse battery", bcrypt.gensalt()).decode(),
        secret_key="unit-test-app-secret-key-with-32-chars",
        secure_cookies=False,
    )
    client = TestClient(app, base_url="https://test.local")
    db = connect(app.state.database)
    db.execute("INSERT INTO server_ips(address,enabled,available) VALUES('62.109.20.186',1,1)")
    db.close()
    response = client.post("/api/auth/login", json={"username": "edifier8989", "password": "correct horse battery"})
    assert response.status_code == 200
    return client, response.json()["csrf_token"]


def test_channel_configuration_requires_owner_and_csrf(tmp_path, monkeypatch):
    owner, csrf = owner_client(tmp_path, monkeypatch)
    guest = TestClient(owner.app, base_url="https://test.local")
    endpoint = "/api/channel-reactions"
    assert guest.get(endpoint).status_code == 401
    assert owner.get(endpoint).json()["enabled"] is False
    payload = {"enabled": True, "channel_url": "https://max.ru/test-channel", "reactions": ["👍", "🔥"]}
    assert owner.put(endpoint, json=payload).status_code == 403
    headers = {"X-CSRF-Token": csrf}
    assert owner.put(endpoint, headers=headers, json={**payload, "reactions": ["👍"]}).status_code == 422
    assert owner.put(endpoint, headers=headers, json={**payload, "channel_url": "https://max.ru/join/secret"}).status_code == 422
    saved = owner.put(endpoint, headers=headers, json=payload)
    assert saved.status_code == 200
    assert all(saved.json()[key] == value for key, value in payload.items())
    assert saved.json()["stopped"] is True
    assert saved.json()["reviews"] == []


@pytest.mark.parametrize("manual_membership", [False, True])
def test_first_successful_connection_enrolls_for_channel_without_blocking_group(tmp_path, monkeypatch, manual_membership):
    tasks = []
    real_create_task = asyncio.create_task

    def capture_onboarding(coroutine, **kwargs):
        if coroutine.cr_code.co_name == "run_onboarding_auth":
            tasks.append(coroutine)
            return None
        return real_create_task(coroutine, **kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", capture_onboarding)
    owner, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    config = {"enabled": True, "channel_url": "https://max.ru/test-channel", "reactions": ["👍", "🔥"]}
    assert owner.put("/api/channel-reactions", headers=headers, json=config).status_code == 200
    group_id = owner.post("/api/groups", headers=headers, json={
        "name": "Клуб", "invite_link": "https://max.ru/join/test",
    }).json()["id"]
    token = owner.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    with closing(connect(owner.app.state.database)) as db:
        db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,ever_authenticated) "
            "VALUES(?,'+79991234568','Ранее подключён','active','authenticated',1)", (group_id,),
        )
    channel_joins = []
    group_reads = 0

    class FakeAdapter:
        client = SimpleNamespace(me=SimpleNamespace(contact=SimpleNamespace(id=781)))

        async def connect(self):
            pass

        def persist_session_snapshot(self):
            return True

        async def resolve_group_by_link(self, _link):
            return SimpleNamespace(id=100)

        async def resolve_channel(self, link):
            assert link == config["channel_url"]
            return SimpleNamespace(id=-42, type="CHANNEL")

        async def get_chat(self, chat_id):
            nonlocal group_reads
            if chat_id == 100:
                group_reads += 1
                if manual_membership and group_reads == 1:
                    raise ConnectionResetError()
                return SimpleNamespace(id=chat_id, status="member", join_time=1)
            assert chat_id == -42
            return SimpleNamespace(
                id=chat_id, type="CHANNEL", status="member" if channel_joins and not manual_membership else "left",
                join_time=1 if channel_joins and not manual_membership else 0,
            )

        async def join_channel(self, link):
            channel_joins.append(link)
            if manual_membership:
                raise TimeoutError()
            return SimpleNamespace(id=-42, type="CHANNEL", status="member", join_time=1)

        async def close(self):
            pass

    def adapter_factory(_cls, **kwargs):
        assert kwargs.get("send_proxy_url") is None
        assert kwargs["source_ip"] == "62.109.20.186"
        return FakeAdapter()

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(adapter_factory))
    guest = f"/api/public/onboarding/{token}"
    attempt = owner.post(f"{guest}/start", json={"full_name": "Иван", "phone": "+79991234567"})
    assert attempt.status_code == 200
    session = f"{guest}/{attempt.json()['session_id']}"
    asyncio.run(tasks.pop())
    worker = owner.app.state.channel_reaction_worker
    if manual_membership:
        assert owner.get(session).json()["state"] == "waiting_membership"
        asyncio.run(worker.run_once())
        assert channel_joins == []
        assert owner.post(f"{session}/check-membership", json={}).json()["completed"]

    assert owner.get(session).json()["state"] == "completed"
    asyncio.run(worker.run_once())
    assert channel_joins == [config["channel_url"]]
    accounts = owner.get(f"/api/groups/{group_id}/accounts").json()
    assert accounts[0].get("channel_subscription_status") is None
    assert accounts[1]["channel_subscription_status"] == ("join_uncertain" if manual_membership else "subscribed")
    assert accounts[1]["status"] == "active"


def test_channel_reads_and_writes_only_through_the_account_verified_proxy(tmp_path, monkeypatch):
    owner, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    assert owner.put("/api/channel-reactions", headers=headers, json={
        "enabled": True, "channel_url": "https://max.ru/test-channel", "reactions": ["👍", "🔥"],
    }).status_code == 200
    group_id = owner.post("/api/groups", headers=headers, json={
        "name": "Клуб", "invite_link": "https://max.ru/join/test",
    }).json()["id"]
    ip_id = owner.get("/api/ips").json()[0]["id"]
    proxy_pool = f"/api/ips/{ip_id}/send-proxies"
    route_url = "socks5://8.8.4.4:1080"
    proxy_id, alternate_id = owner.post(
        "/api/send-proxies", headers=headers, json={"urls": [route_url, "socks5://1.1.1.1:1080"]},
    ).json()["proxy_ids"]
    check_and_enable_fake_proxies(owner, proxy_pool, headers, [proxy_id], monkeypatch)
    published_at_ms = int(datetime.now(timezone.utc).timestamp() * 1000) - 1
    with closing(connect(owner.app.state.database)) as db:
        account_id = db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,ever_authenticated) "
            "VALUES(?,'+79991234567','Иван','active','authenticated',1)", (group_id,),
        ).lastrowid
        config_id = db.execute("SELECT id FROM channel_reaction_configs").fetchone()[0]
        db.execute("UPDATE channel_reaction_configs SET chat_id=-42 WHERE id=?", (config_id,))
        db.execute(
            "INSERT INTO channel_subscriptions(account_id,config_id,status,joined_at_ms) VALUES(?,?,'subscribed',?)",
            (account_id, config_id, published_at_ms - 100),
        )
        db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
        db.execute("INSERT INTO send_proxy_pool_assignments(account_id,proxy_id) VALUES(?,?)", (account_id, proxy_id))
        db.execute("UPDATE send_proxy_routes SET enabled=0 WHERE ip_id=? AND proxy_id=?", (ip_id, proxy_id))
        other_ip = db.execute(
            "INSERT INTO server_ips(address,enabled,available) VALUES('62.109.20.187',1,1)",
        ).lastrowid
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: {"62.109.20.186", "62.109.20.187"})

    calls = []

    class FakeAdapter:
        def __init__(self, validate):
            self.validate = validate

        async def connect(self):
            self.validate()

        async def close(self):
            pass

        async def fetch_channel_posts(self, chat_id, **_options):
            self.validate()
            calls.append(("history", chat_id))
            return [SimpleNamespace(id=81, published_at_ms=published_at_ms, is_publication=True)]

        async def read_channel_reaction(self, chat_id, post_id):
            self.validate()
            calls.append(("read_reaction", chat_id, post_id))
            return None

        async def mark_channel_post_read(self, chat_id, post_id):
            self.validate()
            calls.append(("mark_read", chat_id, post_id))

        async def write_channel_reaction(self, chat_id, post_id, emoji):
            self.validate()
            calls.append(("write", chat_id, post_id))
            return emoji

    def adapter_factory(_cls, **kwargs):
        assert kwargs["source_ip"] == "62.109.20.187"
        assert kwargs["send_proxy_url"] == route_url
        assert owner.app.state.account_session_locks.for_account(account_id).locked()
        return FakeAdapter(kwargs["before_network_action"])

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(adapter_factory))
    assert owner.post("/api/run/start", headers=headers).status_code == 200
    worker = owner.app.state.channel_reaction_worker
    asyncio.run(worker.run_once())
    assert calls == []
    with closing(connect(owner.app.state.database)) as db:
        db.execute("UPDATE send_proxy_routes SET enabled=1 WHERE ip_id=? AND proxy_id=?", (ip_id, proxy_id))
        db.execute("UPDATE server_ips SET available=0 WHERE id=?", (ip_id,))
    asyncio.run(worker.run_once())
    assert calls == []
    with closing(connect(owner.app.state.database)) as db:
        db.execute("UPDATE server_ips SET available=1 WHERE id=?", (ip_id,))
    new_pool = f"/api/ips/{other_ip}/send-proxies"
    check_and_enable_fake_proxies(owner, new_pool, headers, [alternate_id], monkeypatch)
    assert owner.post(f"/api/accounts/{account_id}/ip", headers=headers, json={"ip_id": other_ip}).status_code == 200
    asyncio.run(worker.run_once())
    assert calls == []
    check_and_enable_fake_proxies(owner, new_pool, headers, [proxy_id], monkeypatch)
    asyncio.run(worker.run_once())
    assert calls == [("history", -42), ("mark_read", -42, 81), ("read_reaction", -42, 81), ("write", -42, 81)]


def test_unknown_channel_reaction_blocks_deletion_until_owner_reconciles(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSION_RUNTIME_DIR", str(tmp_path / "runtime"))
    owner, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    config_url = "/api/channel-reactions"
    assert owner.put(config_url, headers=headers, json={
        "enabled": True, "channel_url": "https://max.ru/test-channel", "reactions": ["👍", "🔥"],
    }).status_code == 200
    group_id = owner.post("/api/groups", headers=headers, json={
        "name": "Клуб", "invite_link": "https://max.ru/join/test",
    }).json()["id"]
    with closing(connect(owner.app.state.database)) as db:
        account_id = db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,ever_authenticated) "
            "VALUES(?,'+79991234567','Иван','active','authenticated',1)", (group_id,),
        ).lastrowid
        config_id = db.execute("SELECT id FROM channel_reaction_configs").fetchone()[0]
        db.execute(
            "INSERT INTO channel_subscriptions(account_id,config_id,status,joined_at_ms) VALUES(?,?,'subscribed',1)",
            (account_id, config_id),
        )
        operation_id = db.execute(
            "INSERT INTO channel_reaction_operations(config_id,account_id,chat_id,post_id,published_at_ms,status,emoji) "
            "VALUES(?,?,-42,81,5,'unknown','🔥')", (config_id, account_id),
        ).lastrowid
    account_url = f"/api/accounts/{account_id}"
    reconcile_url = f"{config_url}/operations/{operation_id}/reconcile"
    blocked = owner.delete(account_url, headers=headers)
    assert (blocked.status_code, blocked.json()["detail"]) == (409, "channel_reaction_reconciliation_required")
    assert owner.post(reconcile_url, json={"outcome": "not_applied"}).status_code == 403
    assert owner.post(reconcile_url, headers=headers, json={"outcome": "not_applied"}).json() == {"resolved": True}
    assert owner.post(reconcile_url, headers=headers, json={"outcome": "confirmed"}).status_code == 409
    assert owner.delete(account_url, headers=headers).json() == {"deleted": True}
    with closing(connect(owner.app.state.database)) as db:
        assert db.execute("SELECT status FROM channel_reaction_operations WHERE id=?", (operation_id,)).fetchone()[0] == "not_applied"


def test_group_invite_and_message_pool_are_owner_scoped(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"})
    assert group.status_code == 201
    group_id = group.json()["id"]
    issued = client.post(f"/api/groups/{group_id}/onboarding-link?days=7", headers=headers, json={})
    assert issued.status_code == 200
    guest_url = issued.json()["url"]
    token = guest_url.rsplit("/", 1)[1]
    assert client.get(f"/join-info/{token}").json()["group"] == "Клуб"
    assert client.delete(f"/api/groups/{group_id}/onboarding-link", headers=headers).json()["revoked"]
    assert client.get(f"/join-info/{token}").status_code == 404
    saved = client.put("/api/messages", headers=headers, json={"texts": ["Один", "Два"]})
    assert saved.status_code == 200
    assert client.get("/api/messages").json()["texts"] == ["Один", "Два"]
    assert client.put("/api/messages", headers=headers, json={"texts": ["same", "same"]}).status_code == 422


def test_two_signup_groups_keep_separate_links_and_names_without_dispatch_settings(tmp_path, monkeypatch):
    from maxbot_v2.onboarding import attach_group_on_first_account

    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_ids = [client.post(
        "/api/groups", headers=headers, json={"name": name, "invite_link": "https://max.ru/join/campaign"},
    ).json()["id"] for name in ("Команда А", "Команда Б", "Другая группа")]
    links = [client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"] for group_id in group_ids]
    assert len(set(links)) == 3
    connection = connect(client.app.state.database)
    try:
        for group_id, target, name in zip(group_ids, ("100", "100", "200"), ("Анна Фамилия", "Борис Фамилия", "Ирина Фамилия"), strict=True):
            attach_group_on_first_account(connection, group_id, target)
            connection.execute(
                "INSERT INTO accounts(group_id,phone,full_name,status,auth_state) VALUES(?,?,?,'active','authenticated')",
                (group_id, f"+7000000000{group_id}", name),
            )
    finally:
        connection.close()

    endpoint = f"/api/groups/{group_ids[0]}/chat-dispatch-policy"
    assert client.put(endpoint, headers=headers, json={"chat_id": "100", "pause_seconds": 45, "daily_limit": 3}).status_code == 404
    groups = {row["id"]: row for row in client.get("/api/groups").json()}
    assert [groups[group_id]["chat_id"] for group_id in group_ids] == ["100", "100", "200"]
    assert all({"chat_pause_seconds", "chat_daily_limit"}.isdisjoint(group) for group in groups.values())
    assert [client.get(f"/api/groups/{group_id}/accounts").json()[0]["full_name"] for group_id in group_ids[:2]] == ["Анна Фамилия", "Борис Фамилия"]


def test_account_list_shows_both_days_of_moscow_week_without_duplicate_accounts(tmp_path, monkeypatch):
    clock = datetime(2026, 9, 20, 22, tzinfo=timezone.utc)

    class FixedClock(datetime):
        @classmethod
        def now(cls, zone=None):
            return clock.astimezone(zone)

    monkeypatch.setattr("maxbot_v2.app.datetime", FixedClock)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    endpoint = f"/api/groups/{group_id}/accounts"
    db = connect(client.app.state.database)
    try:
        account_id = db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state) VALUES(?,'+79990000000','Иван','active','authenticated')",
            (group_id,),
        ).lastrowid
        unassigned = client.get(endpoint).json()[0]
        assert unassigned["send_day_pair"] is None
        assert unassigned["send_days"] == []
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('timezone','UTC')")
        db.execute("UPDATE accounts SET send_day_pair=0 WHERE id=?", (account_id,))
        version = replace_message_pool(db, ["fixture"])
        db.executemany(
            "INSERT INTO weekly_slots(slot_id,account_id,group_id,week_start,scheduled_date,day_position,message_version_id,text,status,error_code,updated_at) "
            "VALUES(?,?,?,'2026-09-21',?,?,?,'fixture',?,?,CURRENT_TIMESTAMP)",
            [("monday-2", account_id, group_id, "2026-09-21", 2, version, "unknown", "uncertain_delivery"),
             ("monday-1", account_id, group_id, "2026-09-21", 1, version, "accepted", None),
             ("thursday-1", account_id, group_id, "2026-09-24", 1, version, "queued", None),
             ("legacy-sunday-1", account_id, group_id, "2026-09-27", 1, version, "accepted", None)],
        )
    finally:
        db.close()

    result = client.get(endpoint).json()
    assert len(result) == 1
    account = result[0]
    assert account["id"] == account_id
    assert account["send_day_pair"] == 0
    assert account["send_days"] == [
        {"scheduled_date": "2026-09-21", "slots": [
            {"day_position": 1, "status": "accepted", "error_code": None},
            {"day_position": 2, "status": "unknown", "error_code": "uncertain_delivery"},
        ]},
        {"scheduled_date": "2026-09-24", "slots": [
            {"day_position": 1, "status": "queued", "error_code": None},
        ]},
    ]
    assert {"phone", "phone_fingerprint", "send_weekday", "slot_status"}.isdisjoint(account)


def test_confirming_an_old_unknown_operation_preserves_the_dispatch_record(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Группа", "invite_link": "https://max.ru/join/test"}).json()["id"]
    clock = datetime.now(timezone.utc)
    older = clock - timedelta(days=2)

    db = connect(client.app.state.database)
    try:
        db.execute("UPDATE groups SET chat_id='100' WHERE id=?", (group_id,))
        account_id = db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state) VALUES(?,'+70000000001','Fixture','active','authenticated')",
            (group_id,),
        ).lastrowid
        version = replace_message_pool(db, ["fixture"])
        day = older.astimezone(SCHEDULE_TZ).date()
        slot = create_weekly_slot(db, account_id=account_id, week_start=monday_of(day).isoformat(),
                                  scheduled_date=day.isoformat(), text="fixture", message_version_id=version)
        db.execute("UPDATE weekly_slots SET status='unknown' WHERE slot_id=?", (slot["slot_id"],))
        db.execute(
            "INSERT INTO operations(operation_id,slot_id,account_id,group_id,destination_chat_id,status,started_at,dispatch_finished_at) "
            "VALUES('legacy-unknown',?,?,?,'100','unknown',?,?)",
            (slot["slot_id"], account_id, group_id, older.isoformat(), older.isoformat()),
        )
        response = client.post("/api/operations/legacy-unknown/resolve", headers=headers,
                               json={"outcome": "accepted", "provider_message_id": "confirmed"})
        assert response.status_code == 200
        operation = db.execute("SELECT * FROM operations WHERE operation_id='legacy-unknown'").fetchone()
        assert (operation["status"], operation["destination_chat_id"]) == ("accepted", "100")
        assert operation["started_at"] == operation["dispatch_finished_at"] == older.isoformat()
        assert datetime.fromisoformat(operation["finished_at"]) >= clock
    finally:
        db.close()


def test_reopening_onboarding_link_returns_the_existing_group_link(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]

    first = client.post(f"/api/groups/{group_id}/onboarding-link", headers=headers, json={})
    assert first.status_code == 200
    first_token = first.json()["url"].rsplit("/", 1)[1]
    second = client.post(f"/api/groups/{group_id}/onboarding-link", headers=headers, json={})

    assert second.status_code == 200
    assert second.json()["url"] == first.json()["url"]
    assert client.get(f"/join-info/{first_token}").status_code == 200


def test_new_group_has_a_guest_link_without_second_admin_action(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post("/api/groups", headers={"X-CSRF-Token": csrf}, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    first = client.get(f"/api/groups/{group_id}/onboarding-link").json()
    second = client.get(f"/api/groups/{group_id}/onboarding-link").json()
    assert first["status"] == "active"
    assert first["url"] == second["url"]
    assert first["max_uses"] is None


def test_new_group_link_is_short_and_opens_guest_form(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post(
        "/api/groups", headers={"X-CSRF-Token": csrf},
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]

    url = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"]
    assert url.startswith("https://test.local/j/")
    token = url.rsplit("/", 1)[1]
    assert len(token) == 8
    assert all(character in "0123456789ABCDEFGHJKMNPQRSTVWXYZ" for character in token)
    assert client.get(f"/j/{token}").status_code == 200
    assert client.get(f"/join-info/{token}").json()["group"] == "Клуб"


def test_short_link_generation_retries_duplicate_codes(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    codes = iter(("7KMP9TRQ", "7KMP9TRQ", "4VW82JDN"))
    monkeypatch.setattr("maxbot_v2.app.new_invite_token", lambda: next(codes), raising=False)
    headers = {"X-CSRF-Token": csrf}
    first_id = client.post(
        "/api/groups", headers=headers,
        json={"name": "Первая", "invite_link": "https://max.ru/join/first"},
    ).json()["id"]
    second_id = client.post(
        "/api/groups", headers=headers,
        json={"name": "Вторая", "invite_link": "https://max.ru/join/second"},
    ).json()["id"]
    assert client.get(f"/api/groups/{first_id}/onboarding-link").json()["url"].endswith("/j/7KMP9TRQ")
    assert client.get(f"/api/groups/{second_id}/onboarding-link").json()["url"].endswith("/j/4VW82JDN")
    assert client.get("/join-info/7KMP9TRQ").json()["group"] == "Первая"
    assert client.get("/join-info/4VW82JDN").json()["group"] == "Вторая"


def test_short_guest_link_accepts_lowercase_manual_entry(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post(
        "/api/groups", headers={"X-CSRF-Token": csrf},
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]
    token = "7KMP9TRQ"
    connection = connect(client.app.state.database)
    try:
        connection.execute(
            "UPDATE onboarding_invites SET token_hash=?, token_ciphertext=? WHERE group_id=?",
            (digest_token(token, "unit-test-app-secret-key-with-32-chars"),
             SecretBox().encrypt(token), group_id),
        )
    finally:
        connection.close()

    response = client.get(f"/j/{token.lower()}")
    assert response.status_code == 200
    assert str(response.url).endswith(f"/j/{token}")
    assert client.get(f"/join-info/{token}").json()["group"] == "Клуб"


@pytest.mark.parametrize("old_token,path", [("a" * 43, "join"), ("a" * 22, "j")])
def test_existing_link_keeps_its_url_and_opens_guest_form(tmp_path, monkeypatch, old_token, path):
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post(
        "/api/groups", headers={"X-CSRF-Token": csrf},
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]
    connection = connect(client.app.state.database)
    try:
        connection.execute(
            "UPDATE onboarding_invites SET token_hash=?, token_ciphertext=? WHERE group_id=?",
            (digest_token(old_token, "unit-test-app-secret-key-with-32-chars"),
             SecretBox().encrypt(old_token), group_id),
        )
    finally:
        connection.close()

    expected_url = f"https://test.local/{path}/{old_token}"
    assert client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"] == expected_url
    assert client.post(
        f"/api/groups/{group_id}/onboarding-link", headers={"X-CSRF-Token": csrf}, json={},
    ).json()["url"] == expected_url
    assert client.get(f"/{path}/{old_token}").status_code == 200


def test_start_normalizes_phone_and_reuses_legacy_pending_account(tmp_path, monkeypatch):
    real_create_task = asyncio.create_task

    def skip(coro, **_kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coro.close()
            return None
        return real_create_task(coro, **_kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    db = connect(client.app.state.database)
    legacy_id = db.execute("INSERT INTO accounts(group_id,phone,full_name,status) VALUES(?,'+89991234567','Иван','pending')", (group_id,)).lastrowid
    ip_id = db.execute("SELECT id FROM server_ips WHERE address='62.109.20.186'").fetchone()[0]
    db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (legacy_id, ip_id))
    db.close()
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    start = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "8 (999) 123-45-67"})
    assert start.status_code == 200
    db = connect(client.app.state.database)
    row = db.execute("SELECT id,phone FROM accounts WHERE id=?", (legacy_id,)).fetchone()
    assert (row["id"], row["phone"]) == (legacy_id, "+79991234567")
    assert db.execute("SELECT phone FROM onboarding_sessions WHERE id=?", (start.json()["session_id"],)).fetchone()[0] == "+79991234567"
    db.close()


def test_authenticated_membership_attempt_survives_auth_expiry_and_cannot_retry_login(tmp_path, monkeypatch):
    real_create_task = asyncio.create_task

    def skip(coro, **_kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coro.close()
            return None
        return real_create_task(coro, **_kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    first = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "89991234567"})
    db = connect(client.app.state.database)
    db.execute("UPDATE onboarding_sessions SET state='waiting_membership',expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (first.json()["session_id"],))
    db.execute("UPDATE accounts SET status='needs_membership',auth_state='authenticated' WHERE phone='+79991234567'")
    db.close()
    monkeypatch.setattr("maxbot_v2.app.bootstrap_ips", lambda _connection: None)

    with TestClient(client.app, base_url="https://test.local") as restarted:
        status = restarted.get(f"/api/public/onboarding/{token}/{first.json()['session_id']}")
        second = restarted.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79991234567"})

    assert status.json()["state"] == "waiting_membership"
    assert status.json()["retryable"] is False
    connection = connect(client.app.state.database)
    invite_expiry = connection.execute("SELECT expires_at FROM onboarding_invites WHERE group_id=?", (group_id,)).fetchone()[0]
    connection.close()
    assert status.json()["expires_at"] == invite_expiry
    assert second.status_code == 409
    assert second.json()["detail"] == "phone_already_exists"
    connection = connect(client.app.state.database)
    connection.execute("UPDATE onboarding_invites SET expires_at='2000-01-01T00:00:00+00:00' WHERE group_id=?", (group_id,))
    connection.close()
    expired = client.get(f"/api/public/onboarding/{token}/{first.json()['session_id']}")
    assert expired.json()["state"] == "cancelled"
    assert expired.json()["error"] == "invite_unavailable"
    assert expired.json()["retryable"] is False


def test_expired_attempt_releases_one_use_invite_before_capacity_check(tmp_path, monkeypatch):
    real_create_task = asyncio.create_task

    def skip(coro, **_kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coro.close()
            return None
        return real_create_task(coro, **_kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    token = client.post(f"/api/groups/{group_id}/onboarding-link?max_uses=1", headers=headers, json={}).json()["url"].rsplit("/", 1)[1]
    first = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79991234567"})
    assert first.status_code == 200
    connection = connect(client.app.state.database)
    connection.execute("UPDATE onboarding_sessions SET state='waiting_code',expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (first.json()["session_id"],))
    connection.close()

    second = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Пётр", "phone": "+79991234568"})

    assert second.status_code == 200
    connection = connect(client.app.state.database)
    states = [row[0] for row in connection.execute("SELECT state FROM onboarding_sessions ORDER BY created_at,id")]
    connection.close()
    assert states == ["expired", "starting"]


def test_ip_api_splits_assignments_authentication_and_live_attempts(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post("/api/groups", headers={"X-CSRF-Token": csrf}, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    ip_id = client.get("/api/ips").json()[0]["id"]
    connection = connect(client.app.state.database)
    accounts = []
    for index in range(3):
        account_id = connection.execute("INSERT INTO accounts(group_id,phone,full_name,status) VALUES(?,?,?,'pending')", (group_id, f'+7999000000{index}', 'guest')).lastrowid
        connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
        accounts.append(account_id)
    connection.execute("UPDATE accounts SET auth_state='authenticated',status='needs_membership',ever_authenticated=1 WHERE id=?", (accounts[0],))
    invite = connection.execute("SELECT id,token_hash FROM onboarding_invites WHERE group_id=?", (group_id,)).fetchone()
    invite_id = invite["id"]
    connection.execute("INSERT INTO onboarding_sessions(id,invite_id,token_hash,csrf_hash,state,account_id,expires_at,created_at,updated_at) VALUES('live-count',?,'hash-counts','csrf','waiting_code',?,'2099-01-01','2026-09-27','2026-09-27')", (invite_id, accounts[1]))
    connection.execute("UPDATE onboarding_sessions SET token_hash=? WHERE id='live-count'", (invite["token_hash"],))
    connection.execute("INSERT INTO onboarding_sessions(id,invite_id,token_hash,csrf_hash,state,account_id,expires_at,created_at,updated_at) VALUES('failed-count',?,?,?,'failed',?,'2099-01-01','2026-09-27','2026-09-27')", (invite_id, invite["token_hash"], 'csrf', accounts[2]))
    connection.close()

    ip = next(row for row in client.get("/api/ips").json() if row["id"] == ip_id)

    assert ip["assigned_count"] == 3
    assert ip["authenticated_count"] == 1
    assert ip["in_progress_count"] == 1
    assert ip["unconfirmed_count"] == 1
    group = next(row for row in client.get("/api/groups").json() if row["id"] == group_id)
    assert group["account_count"] == 1
    assert group["authenticated_account_count"] == 1
    assert group["onboarding_attempt_count"] == 1
    assert group["in_progress_account_count"] == 1
    assert group["unconfirmed_account_count"] == 1


def test_guest_form_rejects_duplicate_code_and_password_while_verifying(tmp_path, monkeypatch):
    real_create_task = asyncio.create_task

    def skip(coro, **_kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coro.close()
            return None
        return real_create_task(coro, **_kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip)
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post("/api/groups", headers={"X-CSRF-Token": csrf}, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    session_id = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"}).json()["session_id"]
    runtime = client.app.state.onboarding_flows[session_id]
    connection = connect(client.app.state.database)
    connection.execute("UPDATE onboarding_sessions SET state='waiting_code' WHERE id=?", (session_id,))
    connection.close()

    code = client.post(f"/api/public/onboarding/{token}/{session_id}/code", json={"code": "123456"})
    duplicate_code = client.post(f"/api/public/onboarding/{token}/{session_id}/code", json={"code": "654321"})

    assert code.status_code == 200
    assert duplicate_code.status_code == 409
    assert duplicate_code.json()["detail"] == "onboarding_session_not_waiting_for_code"
    assert runtime["flow"].codes.qsize() == 1

    runtime["flow"].codes.get_nowait()
    connection = connect(client.app.state.database)
    connection.execute("UPDATE onboarding_sessions SET state='waiting_password' WHERE id=?", (session_id,))
    connection.close()
    password = client.post(f"/api/public/onboarding/{token}/{session_id}/password", json={"password": "synthetic-password"})
    duplicate_password = client.post(f"/api/public/onboarding/{token}/{session_id}/password", json={"password": "another-password"})

    assert password.status_code == 200
    assert password.json()["state"] == "verifying_password"
    assert duplicate_password.status_code == 409
    assert duplicate_password.json()["detail"] == "onboarding_session_not_waiting_for_password"
    assert runtime["flow"].passwords.qsize() == 1


def test_rejected_pymax_session_requires_a_new_generation_on_manual_retry(tmp_path, monkeypatch):
    coroutines = []
    real_create_task = asyncio.create_task

    def capture(coro, **_kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coroutines.append(coro)
            return None
        return real_create_task(coro, **_kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", capture)
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post("/api/groups", headers={"X-CSRF-Token": csrf}, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]

    class FakeAdapter:
        async def connect(self):
            raise ApiError(opcode=Opcode.LOGIN.value, error="FAIL_LOGIN_TOKEN", message="safe synthetic provider error")

        async def close(self):
            return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(lambda _cls, **_kwargs: FakeAdapter()))
    first = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"})
    asyncio.run(coroutines.pop())
    connection = connect(client.app.state.database)
    account_id = connection.execute("SELECT account_id FROM onboarding_sessions WHERE id=?", (first.json()["session_id"],)).fetchone()[0]
    original_ip = connection.execute("SELECT ip_id FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone()[0]
    assert connection.execute("SELECT auth_state FROM accounts WHERE id=?", (account_id,)).fetchone()[0] == "reauth_required"
    assert connection.execute("SELECT error_code FROM onboarding_sessions WHERE id=?", (first.json()["session_id"],)).fetchone()[0] == "saved_session_rejected"
    connection.close()

    retry = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"})
    connection = connect(client.app.state.database)
    reset = connection.execute("SELECT session_generation,auth_state FROM accounts WHERE id=?", (account_id,)).fetchone()
    assert (reset["session_generation"], reset["auth_state"]) == (1, "unverified")
    assert connection.execute("SELECT ip_id FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone()[0] == original_ip
    assert connection.execute("SELECT COUNT(*) FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone()[0] == 1
    connection.close()
    coroutines.pop().close()
    assert retry.status_code == 200


def test_active_account_with_rejected_saved_session_can_start_manual_reauth(tmp_path, monkeypatch):
    coroutines = []
    real_create_task = asyncio.create_task

    def capture(coro, **kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coroutines.append(coro)
            return None
        return real_create_task(coro, **kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", capture)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    ip_id = client.get("/api/ips").json()[0]["id"]
    connection = connect(client.app.state.database)
    account_id = connection.execute(
        "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,max_user_id,ever_authenticated) VALUES(?,?,?,'active','authenticated','max-user',1)",
        (group_id, "+79990000000", "Иван"),
    ).lastrowid
    connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    connection.close()

    class RejectedAdapter:
        async def connect(self):
            raise ApiError(opcode=Opcode.LOGIN.value, error="FAIL_LOGIN_TOKEN", message="safe synthetic provider error")

        async def close(self):
            return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(lambda _cls, **_kwargs: RejectedAdapter()))
    checked = client.post(f"/api/groups/{group_id}/verify-destination", headers=headers, json={})
    assert checked.status_code == 503
    connection = connect(client.app.state.database)
    assert connection.execute("SELECT auth_state FROM accounts WHERE id=?", (account_id,)).fetchone()[0] == "reauth_required"
    assert connection.execute("SELECT ever_authenticated,lifecycle FROM accounts WHERE id=?", (account_id,)).fetchone()[:] == (1, "active")
    invite = connection.execute("SELECT id,token_hash FROM onboarding_invites WHERE group_id=?", (group_id,)).fetchone()
    connection.execute("UPDATE onboarding_invites SET max_uses=1,uses_count=1 WHERE id=?", (invite["id"],))
    connection.execute("UPDATE accounts SET status='needs_membership' WHERE id=?", (account_id,))
    connection.execute(
        "INSERT INTO onboarding_sessions(id,invite_id,token_hash,csrf_hash,phone,full_name,state,account_id,ip_id,expires_at,created_at,updated_at) "
        "VALUES('old-membership',?,?,?,'+79990000000','Иван','waiting_membership',?,?, '2099-01-01T00:00:00+00:00','2026-09-27T00:00:00+00:00','2026-09-27T00:00:00+00:00')",
        (invite["id"], invite["token_hash"], "synthetic-csrf-hash", account_id, ip_id),
    )
    connection.close()

    restarted = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"})
    assert restarted.status_code == 200
    connection = connect(client.app.state.database)
    account = connection.execute("SELECT status,auth_state,session_generation FROM accounts WHERE id=?", (account_id,)).fetchone()
    assert tuple(account) == ("pending", "unverified", 1)
    assert tuple(connection.execute("SELECT state,error_code FROM onboarding_sessions WHERE id='old-membership'").fetchone()) == ("cancelled", "reauthentication_started")
    assert connection.execute("SELECT COUNT(*) FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone()[0] == 1
    connection.close()
    asyncio.run(coroutines.pop())
    connection = connect(client.app.state.database)
    assert connection.execute("SELECT ever_authenticated,lifecycle,auth_state FROM accounts WHERE id=?", (account_id,)).fetchone()[:] == (1, "active", "reauth_required")
    assert connection.execute("SELECT phone,full_name FROM onboarding_sessions WHERE id=?", (restarted.json()["session_id"],)).fetchone()[:] == (None, None)
    connection.close()


def test_invalid_body_does_not_echo_password(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    secret = "synthetic-secret-" * 30
    response = client.post("/api/auth/login", json={"username": "owner", "password": secret})
    assert response.status_code == 422
    assert secret not in response.text


def test_account_list_does_not_return_full_phone(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post("/api/groups", headers={"X-CSRF-Token": csrf}, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    db = connect(client.app.state.database)
    db.execute("INSERT INTO accounts(group_id,phone,full_name,status) VALUES(?,'+79991234567','Иван','pending')", (group_id,))
    db.close()
    account = client.get(f"/api/groups/{group_id}/accounts").json()[0]
    assert "phone" not in account
    assert "+79991234567" not in str(account)


def test_owner_deletion_erases_all_session_generations_and_preserves_history(tmp_path, monkeypatch):
    from maxbot_v2.session_vault import EncryptedSessionFile

    monkeypatch.setenv("SESSION_RUNTIME_DIR", str(tmp_path / "runtime"))
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post(
        "/api/groups", headers=headers,
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]
    connection = connect(client.app.state.database)
    account_id = connection.execute(
        "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,ever_authenticated,phone_fingerprint) "
        "VALUES(?, '+79990000001','Guest','active','authenticated',1,'private-fingerprint')",
        (group_id,),
    ).lastrowid
    ip_id = connection.execute("SELECT id FROM server_ips LIMIT 1").fetchone()[0]
    connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    event_id = connection.execute(
        "INSERT INTO onboarding_events(created_at,attempt_id,group_id,account_id,ip_id,stage,result) "
        "VALUES('2026-09-27','attempt-1',?,?,?,'request_code','failed')",
        (group_id, account_id, ip_id),
    ).lastrowid
    connection.close()

    data_dir = client.app.state.data_dir
    box = SecretBox()
    vaults = [
        EncryptedSessionFile(account_id, generation=generation, durable_dir=data_dir / "sessions", runtime_dir=tmp_path / "runtime", box=box)
        for generation in (0, 1)
    ]
    neighbor = EncryptedSessionFile(account_id + 1, durable_dir=data_dir / "sessions", runtime_dir=tmp_path / "runtime", box=box)
    for vault in (*vaults, neighbor):
        vault.open()
        vault.work_path.write_bytes(b"temporary sqlite")
        vault.encrypted_path.write_bytes(box.encrypt_bytes(b"encrypted session"))

    response = client.delete(f"/api/accounts/{account_id}", headers=headers)

    assert response.status_code == 200
    assert response.json() == {"deleted": True}
    connection = connect(client.app.state.database)
    account = connection.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    assert account["lifecycle"] == "deleted"
    assert account["phone"] == f"deleted:{account_id}"
    assert account["full_name"] == ""
    assert account["phone_fingerprint"] == "private-fingerprint"
    assert connection.execute("SELECT 1 FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone() is None
    assert connection.execute("SELECT id FROM onboarding_events WHERE id=?", (event_id,)).fetchone()[0] == event_id
    cleanup_event = connection.execute(
        "SELECT ip_id,result FROM onboarding_events WHERE account_id=? AND stage='session_cleanup' ORDER BY id DESC LIMIT 1",
        (account_id,),
    ).fetchone()
    assert tuple(cleanup_event) == (ip_id, "deleted")
    deletion_event = connection.execute(
        "SELECT ip_id,result FROM onboarding_events WHERE account_id=? AND stage='deletion' ORDER BY id DESC LIMIT 1",
        (account_id,),
    ).fetchone()
    assert tuple(deletion_event) == (ip_id, "started")
    assert connection.execute("SELECT COUNT(*) FROM accounts WHERE phone='+79990000001'").fetchone()[0] == 0
    connection.close()
    assert all(not vault.encrypted_path.exists() and not vault.work_dir.exists() for vault in vaults)
    assert neighbor.encrypted_path.exists() and neighbor.work_path.exists()


def test_owner_deletion_waits_for_live_auth_client_to_close(tmp_path, monkeypatch):
    monkeypatch.setenv("SESSION_RUNTIME_DIR", str(tmp_path / "runtime"))
    real_create_task = asyncio.create_task
    tasks = []

    def create_tracked_task(coro, **kwargs):
        task = real_create_task(coro, **kwargs)
        if coro.cr_code.co_name == "run_onboarding_auth":
            tasks.append(task)
        return task

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", create_tracked_task)
    started = threading.Event()
    closed = threading.Event()

    class BlockingAdapter:
        async def connect(self):
            started.set()
            await asyncio.sleep(3600)

        async def close(self):
            closed.set()

    monkeypatch.setattr(
        "maxbot_v2.app.PyMaxAdapter.create",
        classmethod(lambda _cls, **_kwargs: BlockingAdapter()),
    )
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post(
        "/api/groups", headers=headers,
        json={"name": "Гонка удаления", "invite_link": "https://max.ru/join/delete-race"},
    ).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    attempt = client.post(
        f"/api/public/onboarding/{token}/start",
        json={"full_name": "Тестовый пользователь", "phone": "+79990000444"},
    )
    assert attempt.status_code == 200
    assert started.wait(timeout=3)
    connection = connect(client.app.state.database)
    account_id = connection.execute(
        "SELECT account_id FROM onboarding_sessions WHERE id=?", (attempt.json()["session_id"],),
    ).fetchone()[0]
    connection.close()

    response = client.delete(f"/api/accounts/{account_id}", headers=headers)

    assert response.status_code == 200
    assert closed.wait(timeout=1)
    connection = connect(client.app.state.database)
    account = connection.execute(
        "SELECT lifecycle,phone FROM accounts WHERE id=?", (account_id,),
    ).fetchone()
    attempt_row = connection.execute(
        "SELECT state,phone,full_name FROM onboarding_sessions WHERE id=?", (attempt.json()["session_id"],),
    ).fetchone()
    connection.close()
    assert tuple(account) == ("deleted", f"deleted:{account_id}")
    assert tuple(attempt_row) == ("cancelled", None, None)


@pytest.mark.parametrize("connect_failure", [True, False])
def test_failed_new_onboarding_cleans_account_and_logs_safe_failure_before_retry(tmp_path, monkeypatch, connect_failure):
    coroutines = []
    real_create_task = asyncio.create_task

    def capture(coro, **_kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coroutines.append(coro)
            return None
        return real_create_task(coro, **_kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", capture)
    client, _csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post(
        "/api/groups", headers={"X-CSRF-Token": _csrf},
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]

    class FakeAdapter:
        client = SimpleNamespace(me=SimpleNamespace(id=1234))

        async def connect(self):
            if connect_failure:
                raise OSError("synthetic network text must never be logged")
            client.app.state.onboarding_flows[first.json()["session_id"]]["flow"].current_stage = "send_code"

        def persist_session_snapshot(self):
            return False

        async def close(self):
            return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(lambda _cls, **_kwargs: FakeAdapter()))
    first = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79991234567"})
    connection = connect(client.app.state.database)
    old_id = int(connection.execute("SELECT account_id FROM onboarding_sessions WHERE id=?", (first.json()["session_id"],)).fetchone()[0])
    connection.close()
    asyncio.run(coroutines.pop())

    connection = connect(client.app.state.database)
    account = connection.execute("SELECT lifecycle,phone,full_name FROM accounts WHERE id=?", (old_id,)).fetchone()
    attempt = connection.execute("SELECT state,phone,full_name FROM onboarding_sessions WHERE id=?", (first.json()["session_id"],)).fetchone()
    assert tuple(account) == ("deleted", f"deleted:{old_id}", "")
    assert tuple(attempt) == ("failed", None, None)
    assert connection.execute("SELECT 1 FROM ip_assignments WHERE account_id=?", (old_id,)).fetchone() is None
    connection.close()
    owner_log = client.get("/api/log")
    log = owner_log.json()
    failure = next(entry for entry in log if entry.get("attempt_id") == first.json()["session_id"] and entry["detail"].startswith("failed"))
    assert failure["kind"] == ("connect" if connect_failure else "persist_authenticated_session")
    assert failure["error_class"] == ("OSError" if connect_failure else "RuntimeError")
    assert failure["phone"] == "+79991234567"
    assert failure["error_code"] == ("oserror" if connect_failure else "auth_session_not_saved")
    assert "synthetic network text" not in owner_log.text and "phone_ciphertext" not in owner_log.text
    assert "no-store" in owner_log.headers["cache-control"]
    guest = TestClient(client.app, base_url="https://test.local")
    assert guest.get("/api/log").status_code == 401
    status = guest.get(f"/api/public/onboarding/{token}/{first.json()['session_id']}")
    assert status.status_code == 200 and "+79991234567" not in status.text
    with closing(connect(client.app.state.database)) as connection:
        ciphertext = connection.execute(
            "SELECT phone_ciphertext FROM onboarding_log_context WHERE attempt_id=?", (failure["attempt_id"],),
        ).fetchone()[0]
        assert ciphertext != failure["phone"] and SecretBox().decrypt(ciphertext) == failure["phone"]
        assert "+79991234567" not in "\n".join(connection.iterdump())
    assert client.get("/api/overview").json()["counts"]["accounts"] == 0

    second = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79991234567"})
    assert second.status_code == 200
    connection = connect(client.app.state.database)
    new_id = int(connection.execute("SELECT account_id FROM onboarding_sessions WHERE id=?", (second.json()["session_id"],)).fetchone()[0])
    assert new_id != old_id
    assert connection.execute("SELECT COUNT(*) FROM accounts WHERE phone='+79991234567' AND lifecycle='active'", ()).fetchone()[0] == 1
    connection.close()
    coroutines.pop().close()


def test_owner_journal_shows_number_rejected_before_max_start(tmp_path, monkeypatch):
    owner, csrf = owner_client(tmp_path, monkeypatch)
    group_id = owner.post(
        "/api/groups", headers={"X-CSRF-Token": csrf},
        json={"name": "Fixture", "invite_link": "https://max.ru/join/fixture"},
    ).json()["id"]
    link = owner.get(f"/api/groups/{group_id}/onboarding-link").json()["url"]
    token = link.rsplit("/", 1)[1]
    with closing(connect(owner.app.state.database)) as db:
        db.execute("UPDATE server_ips SET enabled=0")

    guest = TestClient(owner.app, base_url="https://test.local")
    for code in ("invalid-link", token):
        response = guest.post(
            f"/api/public/onboarding/{code}/start", json={"full_name": "Fixture", "phone": "8 (999) 123-45-67"},
        )
        assert "+79991234567" not in response.text
    assert response.status_code == 409 and response.json()["detail"] == "ip_assignment_required"
    with closing(connect(owner.app.state.database)) as db:
        assert db.execute("SELECT count(*) FROM onboarding_sessions").fetchone()[0] == 0

    entries = [event for event in owner.get("/api/log").json() if event.get("phone")]
    assert len(entries) == 1
    assert (entries[0]["phone"], entries[0]["error_code"], entries[0]["group_id"]) == (
        "+79991234567", "ip_assignment_required", group_id,
    )


def test_failed_attempt_cleanup_failure_blocks_reuse_until_retry_completes(tmp_path, monkeypatch):
    from maxbot_v2.session_vault import EncryptedSessionFile

    coroutines = []
    real_create_task = asyncio.create_task

    def capture(coro, **kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coroutines.append(coro)
            return None
        return real_create_task(coro, **kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", capture)
    client, _csrf = owner_client(tmp_path, monkeypatch)
    group_id = client.post(
        "/api/groups", headers={"X-CSRF-Token": _csrf},
        json={"name": "Сбой очистки", "invite_link": "https://max.ru/join/cleanup-retry"},
    ).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]

    class FailedAdapter:
        async def connect(self):
            raise OSError("safe synthetic connection failure")

        async def close(self):
            return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(lambda _cls, **_kwargs: FailedAdapter()))
    delete_all = EncryptedSessionFile.delete_all_generations
    monkeypatch.setattr(EncryptedSessionFile, "delete_all_generations", lambda _self: (_ for _ in ()).throw(OSError("private path")))
    first = client.post(
        f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000999"},
    )
    connection = connect(client.app.state.database)
    account_id = connection.execute(
        "SELECT account_id FROM onboarding_sessions WHERE id=?", (first.json()["session_id"],),
    ).fetchone()[0]
    connection.close()
    asyncio.run(coroutines.pop())

    connection = connect(client.app.state.database)
    failed = connection.execute("SELECT state,phone,full_name FROM onboarding_sessions WHERE id=?", (first.json()["session_id"],)).fetchone()
    pending = connection.execute("SELECT lifecycle FROM accounts WHERE id=?", (account_id,)).fetchone()[0]
    connection.close()
    assert tuple(failed) == ("failed", None, None)
    assert pending == "delete_pending"
    retry_while_blocked = client.post(
        f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000999"},
    )
    assert retry_while_blocked.status_code == 409
    assert retry_while_blocked.json()["detail"] == "account_deletion_incomplete"

    monkeypatch.setattr(EncryptedSessionFile, "delete_all_generations", delete_all)
    retry = client.post(
        f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000999"},
    )
    assert retry.status_code == 200
    connection = connect(client.app.state.database)
    new_id = connection.execute(
        "SELECT account_id FROM onboarding_sessions WHERE id=?", (retry.json()["session_id"],),
    ).fetchone()[0]
    assert new_id != account_id
    assert connection.execute("SELECT lifecycle FROM accounts WHERE id=?", (account_id,)).fetchone()[0] == "deleted"
    connection.close()
    coroutines.pop().close()


@pytest.mark.parametrize("operation_status", ["in_flight", "unknown"])
def test_owner_delete_conflicts_unresolved_send_without_changing_account_or_ip(tmp_path, monkeypatch, operation_status):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post(
        "/api/groups", headers=headers,
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]
    db = connect(client.app.state.database)
    account_id = db.execute(
        "INSERT INTO accounts(group_id,phone,full_name,status,auth_state) VALUES(?, '+79990000002','Member','active','authenticated')",
        (group_id,),
    ).lastrowid
    ip_id = db.execute("SELECT id FROM server_ips LIMIT 1").fetchone()[0]
    db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    version_id = db.execute(
        "INSERT INTO message_versions(created_at,checksum) VALUES('2026-09-27','test-version')"
    ).lastrowid
    slot = create_weekly_slot(db, account_id=account_id, week_start="2026-09-21", scheduled_date="2026-09-21", text="hello", message_version_id=version_id)
    db.execute(
        "INSERT INTO operations(operation_id,slot_id,account_id,group_id,status,started_at) VALUES('unresolved-op',?,?,?,?, '2026-09-21')",
        (slot["slot_id"], account_id, group_id, operation_status),
    )
    db.close()

    response = client.delete(f"/api/accounts/{account_id}", headers=headers)

    assert response.status_code == 409
    assert response.json()["detail"] == "operation_reconciliation_required"
    db = connect(client.app.state.database)
    assert db.execute("SELECT lifecycle,phone FROM accounts WHERE id=?", (account_id,)).fetchone()["lifecycle"] == "active"
    assert db.execute("SELECT ip_id FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone()[0] == ip_id
    assert db.execute("SELECT status FROM operations WHERE operation_id='unresolved-op'").fetchone()[0] == operation_status
    db.close()


def test_owner_delete_keeps_retryable_state_when_session_file_removal_fails(tmp_path, monkeypatch):
    from maxbot_v2.session_vault import EncryptedSessionFile

    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post(
        "/api/groups", headers=headers,
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]
    db = connect(client.app.state.database)
    account_id = db.execute(
        "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,ever_authenticated) VALUES(?, '+79990000003','Member','active','authenticated',1)",
        (group_id,),
    ).lastrowid
    ip_id = db.execute("SELECT id FROM server_ips LIMIT 1").fetchone()[0]
    db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    db.close()
    original_delete = EncryptedSessionFile.delete_all_generations

    def fail_delete(_vault):
        raise OSError("private path")

    monkeypatch.setattr(EncryptedSessionFile, "delete_all_generations", fail_delete)
    first = client.delete(f"/api/accounts/{account_id}", headers=headers)
    assert first.status_code == 503
    db = connect(client.app.state.database)
    pending = db.execute("SELECT lifecycle,phone FROM accounts WHERE id=?", (account_id,)).fetchone()
    assert tuple(pending) == ("delete_pending", "+79990000003")
    assert db.execute("SELECT 1 FROM ip_assignments WHERE account_id=?", (account_id,)).fetchone() is None
    db.close()

    monkeypatch.setattr(EncryptedSessionFile, "delete_all_generations", original_delete)
    second = client.delete(f"/api/accounts/{account_id}", headers=headers)
    assert second.status_code == 200
    assert second.json() == {"deleted": True}
    assert client.delete(f"/api/accounts/{account_id}", headers=headers).json() == {"deleted": True}


def test_refresh_enables_new_ip_and_respects_manual_disable(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    db = connect(client.app.state.database)
    account_id = db.execute("INSERT INTO accounts(group_id,phone,full_name,status) VALUES(?,'+79991234567','Иван','active')", (group_id,)).lastrowid
    ip_id = db.execute("SELECT id FROM server_ips WHERE address='62.109.20.186'").fetchone()[0]
    db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    db.close()

    from maxbot_v2.egress import refresh_ips
    monkeypatch.setattr("maxbot_v2.app.refresh_ips", lambda db: refresh_ips(db, addresses={"62.109.20.186", "62.109.20.187"}, probe=lambda _address: True))
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: {"62.109.20.186", "62.109.20.187"})
    rows = client.post("/api/ips/refresh", headers=headers).json()
    new = next(row for row in rows if row["address"] == "62.109.20.187")
    assert new["enabled"] == new["available"] == 1
    assert client.patch(f"/api/ips/{new['id']}", headers=headers, json={"enabled": False}).status_code == 200
    refreshed = client.post("/api/ips/refresh", headers=headers).json()
    assert next(row for row in refreshed if row["id"] == new["id"])["enabled"] == 0
    assert client.post(f"/api/accounts/{account_id}/ip", headers=headers, json={"ip_id": new["id"]}).status_code == 422
    assert client.patch(f"/api/ips/{new['id']}", headers=headers, json={"enabled": True}).status_code == 200
    assert client.post(f"/api/accounts/{account_id}/ip", headers=headers, json={"ip_id": new["id"]}).json() == {"ip_id": new["id"], "ip_address": "62.109.20.187"}
    assert client.get(f"/api/groups/{group_id}/accounts").json()[0]["ip_id"] == new["id"]


def test_owner_manages_shared_proxy_pool_with_independent_ip_checks(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    catalog = "/api/send-proxies"
    ip_id = client.get("/api/ips").json()[0]["id"]
    endpoint = f"/api/ips/{ip_id}/send-proxies"
    sources = {"62.109.20.186", "62.109.20.187"}
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: sources)
    with closing(connect(client.app.state.database)) as db:
        other_ip = db.execute(
            "INSERT INTO server_ips(address,enabled,available) VALUES('62.109.20.187',1,1)",
        ).lastrowid
    other_endpoint = f"/api/ips/{other_ip}/send-proxies"
    url = "socks5://sample-user:sample-password@8.8.4.4:1080"

    assert TestClient(client.app, base_url="https://test.local").get(catalog).status_code == 401
    assert client.post(catalog, json={"urls": [url]}).status_code == 403
    rejected = client.post(catalog, headers=headers, json={"urls": [url, "socks5://127.0.0.1:1080"]})
    assert rejected.status_code == 422
    assert client.get(catalog).json() == []

    result = client.post(catalog, headers=headers, json={"urls": [url, url]})
    assert result.status_code == 201
    rows = client.get(endpoint).json()
    assert len(rows) == 1
    proxy_id = rows[0]["id"]
    assert result.json() == {"added": 1, "duplicates": 1, "proxy_ids": [proxy_id, proxy_id]}
    assert client.get(catalog).json() == [{"id": proxy_id, "assigned_count": 0}]
    assert client.get(other_endpoint).json() == rows
    repeated = client.post(other_endpoint, headers=headers, json={"urls": [url]})
    assert repeated.json() == {"added": 0, "duplicates": 1, "proxy_ids": [proxy_id]}
    assert not rows[0]["enabled"]
    assert not rows[0]["manual_disabled"]
    assert rows[0]["check_status"] == "unchecked"
    assert rows[0]["last_checked_at"] is None
    assert "sample-user" not in str(rows) and "sample-password" not in str(rows)
    with closing(connect(client.app.state.database)) as db:
        ciphertext = db.execute("SELECT url_ciphertext FROM send_proxy_pool").fetchone()[0]
        assert ciphertext != url
        assert SecretBox().decrypt(ciphertext) == url
    change = f"{endpoint}/{proxy_id}"
    check = f"{endpoint}/check"
    ids = {"proxy_ids": [proxy_id, proxy_id]}
    assert client.patch(change, headers=headers, json={"enabled": True}).json()["detail"] == "send_proxy_check_required"
    assert client.post(catalog, headers=headers, json={"urls": [url], "enabled": True}).status_code == 422

    probes = []
    result_status = "auth_failed"

    async def probe(*, source_ip, url):
        probes.append((source_ip, url))
        return result_status if source_ip == "62.109.20.186" else "ok"

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.check_send_proxy", staticmethod(probe))
    assert client.post(check, json=ids).status_code == 403
    assert TestClient(client.app, base_url="https://test.local").post(check, json=ids).status_code == 401
    assert client.post(check, headers=headers, json={"proxy_ids": [proxy_id] * 31}).status_code == 422
    assert client.post(check, headers=headers, json={"proxy_ids": [proxy_id, proxy_id + 1]}).status_code == 404
    assert client.post(f"/api/ips/{other_ip + 1}/send-proxies/check", headers=headers, json=ids).status_code == 404
    assert probes == []

    response = client.post(check, headers=headers, json=ids)
    assert response.status_code == 200
    failed, = response.json()
    assert failed["check_status"] == "auth_failed"
    assert failed["last_checked_at"]
    assert set(failed) == {"id", "check_status", "last_checked_at"}
    assert probes == [("62.109.20.186", url)]
    assert client.patch(change, headers=headers, json={"enabled": True}).status_code == 409
    assert client.get(other_endpoint).json()[0]["check_status"] == "unchecked"
    other_change = f"{other_endpoint}/{proxy_id}"
    assert client.patch(other_change, headers=headers, json={"enabled": False}).status_code == 200
    assert client.get(other_endpoint).json()[0]["manual_disabled"]
    assert client.post(f"{other_endpoint}/check", headers=headers, json=ids).json()[0]["check_status"] == "ok"
    assert probes[-1] == ("62.109.20.187", url)
    other_route = client.get(other_endpoint).json()[0]
    assert other_route["manual_disabled"] and not other_route["enabled"]
    assert client.patch(other_change, headers=headers, json={"enabled": True}).status_code == 200
    assert client.get(endpoint).json()[0]["check_status"] == "auth_failed"
    assert not client.get(endpoint).json()[0]["enabled"]

    result_status = "ok"
    response = client.post(check, headers=headers, json=ids)
    assert response.json()[0]["check_status"] == "ok"
    assert client.get(endpoint).json()[0]["enabled"]
    assert client.patch(change, headers=headers, json={"enabled": False}).status_code == 200
    assert client.post(check, headers=headers, json=ids).json()[0]["check_status"] == "ok"
    primary_route = client.get(endpoint).json()[0]
    assert primary_route["manual_disabled"] and not primary_route["enabled"]
    other_route = client.get(other_endpoint).json()[0]
    assert other_route["enabled"] and not other_route["manual_disabled"]
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: set())
    assert client.post(check, headers=headers, json=ids).status_code == 409
    assert len(probes) == 4
    assert "sample-password" not in client.get("/api/log").text


def test_proxy_batch_checks_thirty_saved_routes_with_bounded_concurrency(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    ip_id = client.get("/api/ips").json()[0]["id"]
    endpoint = f"/api/ips/{ip_id}/send-proxies"
    urls = [f"socks5://8.8.4.4:{1080 + index}" for index in range(30)]
    proxy_ids = client.post(endpoint, headers=headers, json={"urls": urls}).json()["proxy_ids"]
    active = peak = 0

    async def probe(**_route):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0)
        active -= 1
        return "ok"

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.check_send_proxy", staticmethod(probe))
    response = client.post(f"{endpoint}/check", headers=headers, json={"proxy_ids": proxy_ids})
    assert response.status_code == 200
    assert [row["id"] for row in response.json()] == proxy_ids
    assert {row["check_status"] for row in client.get(endpoint).json()} == {"ok"}
    assert 1 < peak <= 6


def test_daily_proxy_checks_run_with_sending_stopped_and_keep_assignments(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    monkeypatch.setattr("maxbot_v2.app.bootstrap_ips", lambda _db: None)
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: {"62.109.20.186", "62.109.20.187", "62.109.20.188"})
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post(
        "/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    ).json()["id"]
    now = datetime.now(timezone.utc)
    old = (now - timedelta(hours=25)).isoformat()
    recent = (now - timedelta(hours=23)).isoformat()
    box = SecretBox()
    with closing(connect(client.app.state.database)) as db:
        db.execute("UPDATE groups SET active=0 WHERE id=?", (group_id,))
        main_ip = db.execute("SELECT id FROM server_ips").fetchone()[0]
        other_ip = db.execute(
            "INSERT INTO server_ips(address,enabled,available) VALUES('62.109.20.187',1,1)",
        ).lastrowid
        disabled_ip = db.execute(
            "INSERT INTO server_ips(address,enabled,available) VALUES('62.109.20.188',0,1)",
        ).lastrowid
        missing_ip = db.execute(
            "INSERT INTO server_ips(address,enabled,available) VALUES('62.109.20.189',1,1)",
        ).lastrowid
        account = db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state) "
            "VALUES(?,'+79990000000','Fixture','active','authenticated')", (group_id,),
        ).lastrowid
        db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account, main_ip))
        db.executemany(
            "INSERT INTO send_proxy_pool(id,url_ciphertext,url_fingerprint) VALUES(?,?,?)",
            [
                (proxy_id, box.encrypt(f"socks5://8.8.4.4:{port}"), str(proxy_id))
                for proxy_id, port in enumerate((1080, 1081, 1082, 1085, 1086, 1087), 1)
            ],
        )
        db.executemany(
            "INSERT INTO send_proxy_routes(ip_id,proxy_id,enabled,check_status,last_checked_at) VALUES(?,?,?,?,?)",
            (
                (main_ip, 1, 1, "ok", old), (other_ip, 1, 0, "tls_failed", old),
                (main_ip, 2, 1, "ok", recent), (other_ip, 2, 1, "ok", recent),
                (main_ip, 3, 0, "unchecked", None),
                (main_ip, 4, 0, "tls_failed", old), (other_ip, 4, 1, "ok", recent),
                (main_ip, 5, 0, "ok", recent), (other_ip, 5, 1, "ok", recent),
                (main_ip, 6, 1, "ok", old),
                (disabled_ip, 1, 1, "ok", old), (missing_ip, 1, 1, "ok", old),
            ),
        )
        db.execute("INSERT INTO send_proxy_pool_assignments(account_id,proxy_id) VALUES(?,1)", (account,))

    assert client.patch(f"/api/ips/{main_ip}/send-proxies/6", headers=headers, json={"enabled": False}).status_code == 200
    probes = []
    finish_slow_check = asyncio.Event()

    async def probe(*, source_ip, url):
        probes.append((source_ip, url))
        if url.endswith(":1085"):
            await finish_slow_check.wait()
        return "connection_failed" if (source_ip, url) == ("62.109.20.186", "socks5://8.8.4.4:1080") else "ok"

    async def wait_for_results(expected):
        deadline = asyncio.get_running_loop().time() + 2
        while asyncio.get_running_loop().time() < deadline:
            with closing(connect(client.app.state.database)) as db:
                results = {
                    (row["ip_id"], row["proxy_id"]): (
                        row["enabled"], row["manual_disabled"], row["check_status"], row["last_checked_at"],
                    )
                    for row in db.execute("SELECT * FROM send_proxy_routes")
                }
                if all(key in results and results[key][2] == status for key, status in expected.items()):
                    return results
            await asyncio.sleep(0.025)
        return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.check_send_proxy", staticmethod(probe))
    with TestClient(client.app) as running_client:
        early_results = running_client.portal.call(wait_for_results, {(main_ip, 1): "connection_failed"})
        assert early_results is not None, "A slow proxy must not delay saving another route's failure"
        assert early_results[(main_ip, 4)] == (0, 0, "tls_failed", old)
        running_client.portal.call(finish_slow_check.set)
        results = running_client.portal.call(
            wait_for_results, {(main_ip, 4): "ok", (other_ip, 1): "ok", (other_ip, 3): "ok", (other_ip, 6): "ok"},
        )
        assert results is not None, "The background proxy check did not save its results"
        assert sorted(probes) == [
            ("62.109.20.186", "socks5://8.8.4.4:1080"),
            ("62.109.20.186", "socks5://8.8.4.4:1082"),
            ("62.109.20.186", "socks5://8.8.4.4:1085"),
            ("62.109.20.186", "socks5://8.8.4.4:1086"),
            ("62.109.20.187", "socks5://8.8.4.4:1080"),
            ("62.109.20.187", "socks5://8.8.4.4:1082"),
            ("62.109.20.187", "socks5://8.8.4.4:1087"),
        ]
        for key in ((main_ip, 2), (other_ip, 2), (other_ip, 4), (other_ip, 5)):
            assert results[key] == (1, 0, "ok", recent)
        assert results[(disabled_ip, 1)] == results[(missing_ip, 1)] == (1, 0, "ok", old)
        assert results[(main_ip, 6)] == (0, 1, "ok", old)
        assert results[(main_ip, 1)][:3] == (0, 0, "connection_failed")
        for key in ((main_ip, 3), (main_ip, 4), (main_ip, 5), (other_ip, 1), (other_ip, 3), (other_ip, 6)):
            assert results[key][:3] == (1, 0, "ok")
            assert datetime.fromisoformat(results[key][3]) >= now
        with closing(connect(client.app.state.database)) as db:
            assert tuple(db.execute("SELECT ip_id FROM ip_assignments WHERE account_id=?", (account,)).fetchone()) == (main_ip,)
            assert tuple(db.execute("SELECT proxy_id FROM send_proxy_pool_assignments WHERE account_id=?", (account,)).fetchone()) == (1,)
            assert db.execute("SELECT COUNT(*) FROM operations").fetchone()[0] == 0
            assert db.execute("SELECT value FROM settings WHERE key='global_stop'").fetchone()[0] == "1"


def check_and_enable_fake_proxies(client, endpoint, headers, ids, monkeypatch):
    async def probe(**_route):
        return "ok"

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.check_send_proxy", staticmethod(probe))
    assert client.post(f"{endpoint}/check", headers=headers, json={"proxy_ids": ids}).status_code == 200
    for proxy_id in ids:
        assert client.patch(f"{endpoint}/{proxy_id}", headers=headers, json={"enabled": True}).status_code == 200


def test_scheduled_connection_uses_only_the_assigned_external_proxy(tmp_path, monkeypatch):
    from datetime import date

    from maxbot_v2.send_proxies import resume_proxy_blocked_slots
    from maxbot_v2.sender import DispatchPaused

    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    ip_id = client.get("/api/ips").json()[0]["id"]
    endpoint = f"/api/ips/{ip_id}/send-proxies"
    url = "socks5://sample-user:sample-password@8.8.4.4:1080"
    alternate = "socks5://1.1.1.1:1080"
    clock = datetime(2026, 9, 21, 12, tzinfo=timezone.utc)

    class FixedClock(datetime):
        @classmethod
        def now(cls, zone=None):
            return clock.astimezone(zone)

    monkeypatch.setattr("maxbot_v2.workers.datetime", FixedClock)
    db = connect(client.app.state.database)
    try:
        db.execute("UPDATE groups SET chat_id='10' WHERE id=?", (group_id,))
        db.execute("UPDATE settings SET value='0' WHERE key='global_stop'")
        account_id = db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,send_day_pair) VALUES(?,'+79990000000','Fixture','active','authenticated',0)",
            (group_id,),
        ).lastrowid
        db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
        second_account = db.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,send_day_pair) VALUES(?,'+79990000001','Fixture 2','active','authenticated',0)",
            (group_id,),
        ).lastrowid
        db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (second_account, ip_id))
        version_id = replace_message_pool(db, ["fixture"])
        for account in (account_id, second_account):
            create_weekly_slot(db, account_id=account, week_start="2026-09-21", scheduled_date="2026-09-21", text="fixture", message_version_id=version_id)
        db.execute("UPDATE weekly_slots SET status='in_flight'")
        slots = {row["account_id"]: row for row in db.execute("SELECT s.*,g.chat_id FROM weekly_slots s JOIN groups g ON g.id=s.group_id")}
    finally:
        db.close()

    routes = []

    class FakeAdapter:
        async def connect(self):
            pass

        async def close(self):
            pass

    def create(_cls, **kwargs):
        routes.append(kwargs)
        return FakeAdapter()

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(create))
    provider = client.app.state.worker_manager.provider_factory
    with pytest.raises(DispatchPaused, match="send_proxy_required"):
        asyncio.run(provider(slots[account_id]))
    assert routes == []
    assert client.post(endpoint, headers=headers, json={"urls": [url, alternate]}).status_code == 201
    proxy_id, alternate_id = [proxy["id"] for proxy in client.get(endpoint).json()]
    db = connect(client.app.state.database)
    try:
        db.execute("INSERT INTO send_proxy_routes(ip_id,proxy_id,enabled) VALUES(?,?,1)", (ip_id, proxy_id))
        with pytest.raises(DispatchPaused, match="send_proxy_required"):
            asyncio.run(provider(slots[account_id]))
        assert db.execute("SELECT COUNT(*) FROM send_proxy_pool_assignments").fetchone()[0] == 0
    finally:
        db.close()
    check_and_enable_fake_proxies(client, endpoint, headers, [proxy_id, alternate_id], monkeypatch)

    async def check_route():
        connected = await provider(slots[account_id])
        await connected.close()
        assert routes[0]["source_ip"] == "62.109.20.186"
        assert routes[0]["send_proxy_url"] == url
        assert routes[0].get("code_provider") is None
        second_connected = await provider(slots[second_account])
        await second_connected.close()
        assert routes[1]["send_proxy_url"] == alternate

        def manual_stop_during_ip_check():
            db = connect(client.app.state.database)
            try:
                db.execute("UPDATE settings SET value='1' WHERE key='global_stop'")
            finally:
                db.close()
            return {"62.109.20.186"}

        with monkeypatch.context() as race:
            race.setattr("maxbot_v2.app.host_addresses", manual_stop_during_ip_check)
            with pytest.raises(DispatchPaused, match="run_stopped"):
                routes[0]["before_network_action"]()
        assert client.post("/api/run/start", headers=headers, json={}).status_code == 200

        def failed_probe_during_ip_check():
            db = connect(client.app.state.database)
            try:
                db.execute(
                    "UPDATE send_proxy_routes SET check_status='tls_failed' WHERE ip_id=? AND proxy_id=?",
                    (ip_id, proxy_id),
                )
            finally:
                db.close()
            return {"62.109.20.186"}

        with monkeypatch.context() as race:
            race.setattr("maxbot_v2.app.host_addresses", failed_probe_during_ip_check)
            with pytest.raises(DispatchPaused, match="send_proxy_unavailable"):
                routes[0]["before_network_action"]()
        with pytest.raises(DispatchPaused, match="send_proxy_unavailable"):
            await provider(slots[account_id])
        assert len(routes) == 2

    asyncio.run(check_route())
    db = connect(client.app.state.database)
    try:
        version_id = replace_message_pool(db, ["fixture"])
        slot = create_weekly_slot(db, account_id=account_id, week_start="2099-01-05", scheduled_date="2099-01-05", text="fixture", message_version_id=version_id)
        db.execute("UPDATE weekly_slots SET status='blocked',error_code='send_proxy_unavailable' WHERE slot_id=?", (slot["slot_id"],))
        resume_proxy_blocked_slots(db, group_id, date(2099, 1, 5))
        assert db.execute("SELECT status FROM weekly_slots WHERE slot_id=?", (slot["slot_id"],)).fetchone()[0] == "blocked"
        assert db.execute("SELECT proxy_id FROM send_proxy_pool_assignments WHERE account_id=?", (account_id,)).fetchone()[0] == proxy_id
        assert client.post(f"{endpoint}/check", headers=headers, json={"proxy_ids": [proxy_id]}).json()[0]["check_status"] == "ok"
        resume_proxy_blocked_slots(db, group_id, date(2099, 1, 5))
        assert db.execute("SELECT status FROM weekly_slots WHERE slot_id=?", (slot["slot_id"],)).fetchone()[0] == "queued"
        db.execute("UPDATE weekly_slots SET status='blocked',error_code='send_proxy_config_invalid' WHERE slot_id=?", (slot["slot_id"],))
    finally:
        db.close()
    changed = client.put(f"/api/accounts/{account_id}/send-proxy", headers=headers, json={"proxy_id": alternate_id})
    assert changed.json() == {"proxy_id": alternate_id}
    assert client.get(f"/api/groups/{group_id}/accounts").json()[0]["send_proxy_id"] == alternate_id
    db = connect(client.app.state.database)
    try:
        assert tuple(db.execute("SELECT status,error_code FROM weekly_slots WHERE slot_id=?", (slot["slot_id"],)).fetchone()) == ("queued", None)
        other_ip = db.execute(
            "INSERT INTO server_ips(address,enabled,available) VALUES('62.109.20.187',1,1)",
        ).lastrowid
    finally:
        db.close()

    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: {"62.109.20.186", "62.109.20.187"})
    other_endpoint = f"/api/ips/{other_ip}/send-proxies"
    check_and_enable_fake_proxies(client, other_endpoint, headers, [proxy_id], monkeypatch)
    moved = client.post(f"/api/accounts/{account_id}/ip", headers=headers, json={"ip_id": other_ip})
    assert moved.status_code == 200
    account = client.get(f"/api/groups/{group_id}/accounts").json()[0]
    assert account["send_proxy_id"] == alternate_id
    assert not account["send_proxy_enabled"] and account["send_proxy_check_status"] == "unchecked"
    assert client.put(
        f"/api/accounts/{account_id}/send-proxy", headers=headers, json={"proxy_id": alternate_id},
    ).status_code == 409
    with pytest.raises(DispatchPaused, match="send_proxy_unavailable"):
        asyncio.run(provider(slots[account_id]))
    assert len(routes) == 2
    check_and_enable_fake_proxies(client, other_endpoint, headers, [alternate_id], monkeypatch)

    async def connect_after_ip_move():
        connected = await provider(slots[account_id])
        await connected.close()

    asyncio.run(connect_after_ip_move())
    assert routes[-1]["source_ip"] == "62.109.20.187" and routes[-1]["send_proxy_url"] == alternate


def test_legacy_proxy_api_removed_without_dropping_historical_rows(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    db = connect(client.app.state.database)
    db.execute("INSERT INTO proxies(group_id,url_ciphertext,label,position) VALUES(?,'ciphertext','archived',0)", (group_id,))
    db.close()
    assert client.get(f"/api/groups/{group_id}/proxies").status_code == 404
    db = connect(client.app.state.database)
    assert db.execute("SELECT COUNT(*) FROM proxies").fetchone()[0] == 1
    db.close()


def test_reenabling_ip_resumes_future_blocked_slot(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    db = connect(client.app.state.database)
    account_id = db.execute("INSERT INTO accounts(group_id,phone,full_name,status) VALUES(?,'+79991234567','Иван','active')", (group_id,)).lastrowid
    ip_id = db.execute("SELECT id FROM server_ips WHERE address='62.109.20.186'").fetchone()[0]
    db.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    version = replace_message_pool(db, ["test"])
    create_weekly_slot(db, account_id=account_id, week_start="2099-01-05", scheduled_date="2099-01-05", text="test", message_version_id=version)
    db.close()
    assert client.patch(f"/api/ips/{ip_id}", headers=headers, json={"enabled": False}).status_code == 200
    db = connect(client.app.state.database)
    assert db.execute("SELECT status FROM weekly_slots WHERE account_id=?", (account_id,)).fetchone()[0] == "blocked"
    db.close()
    assert client.patch(f"/api/ips/{ip_id}", headers=headers, json={"enabled": True}).status_code == 200
    db = connect(client.app.state.database)
    assert db.execute("SELECT status FROM weekly_slots WHERE account_id=?", (account_id,)).fetchone()[0] == "queued"
    db.close()


@pytest.mark.parametrize("network_error", [TimeoutError, ConnectionResetError])
def test_initial_membership_read_network_error_preserves_authenticated_attempt(tmp_path, monkeypatch, network_error):
    coroutines = []
    real_create_task = asyncio.create_task

    def capture(coro, **kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coroutines.append(coro)
            return None
        return real_create_task(coro, **kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", capture)
    client, csrf = owner_client(tmp_path, monkeypatch)
    created = client.post(
        "/api/groups", headers={"X-CSRF-Token": csrf},
        json={"name": "Клуб", "invite_link": "https://max.ru/join/test"},
    )
    group_id = created.json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    ip_id = client.get("/api/ips").json()[0]["id"]
    proxy_pool = f"/api/ips/{ip_id}/send-proxies"
    headers = {"X-CSRF-Token": csrf}
    added = client.post(proxy_pool, headers=headers, json={"urls": ["socks5://8.8.4.4:1080"]})
    assert added.status_code == 201
    proxy_id = added.json()["proxy_ids"][0]
    check_and_enable_fake_proxies(client, proxy_pool, headers, [proxy_id], monkeypatch)
    reads = 0

    class FakeAdapter:
        client = SimpleNamespace(me=SimpleNamespace(contact=SimpleNamespace(id=123)))

        async def connect(self):
            pass

        def persist_session_snapshot(self):
            return True

        async def resolve_group_by_link(self, _link):
            return SimpleNamespace(id=7001)

        async def get_chat(self, chat_id):
            nonlocal reads
            reads += 1
            if reads == 1:
                raise network_error()
            return SimpleNamespace(id=chat_id, status="member", join_time=1)

        async def join_group(self, _link):
            pytest.fail("An unavailable membership check must not trigger an automatic join")

        async def close(self):
            pass

    def direct_adapter(_cls, **kwargs):
        assert kwargs.get("send_proxy_url") is None
        return FakeAdapter()

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(direct_adapter))
    base = f"/api/public/onboarding/{token}"
    started = client.post(f"{base}/start", json={"full_name": "Иван", "phone": "+79991234567"})
    assert started.status_code == 200
    session_id = started.json()["session_id"]
    asyncio.run(coroutines.pop())

    status = client.get(f"{base}/{session_id}").json()
    assert (status["state"], status["error"]) == ("waiting_membership", "membership_check_unavailable")
    db = connect(client.app.state.database)
    try:
        account = db.execute("SELECT auth_state,ever_authenticated,status FROM accounts").fetchone()
        assert tuple(account) == ("authenticated", 1, "needs_membership")
        assert db.execute("SELECT proxy_id FROM send_proxy_pool_assignments").fetchone()[0] == proxy_id
    finally:
        db.close()
    checked = client.post(f"{base}/{session_id}/check-membership", json={})
    assert checked.json() == {"joined": True, "completed": True}
    assert client.get(f"{base}/{session_id}").json()["state"] == "completed"


def test_membership_check_stops_when_assigned_ip_changes_during_connect(tmp_path, monkeypatch):
    real_create_task = asyncio.create_task

    def skip(coro, **_kwargs):
        if coro.cr_code.co_name == "run_onboarding_auth":
            coro.close()
            return None
        return real_create_task(coro, **_kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    token = client.get(f"/api/groups/{group_id}/onboarding-link").json()["url"].rsplit("/", 1)[1]
    session_id = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79991234567"}).json()["session_id"]
    db = connect(client.app.state.database)
    db.execute("UPDATE groups SET chat_id='7001' WHERE id=?", (group_id,))
    db.execute("UPDATE onboarding_sessions SET state='waiting_membership' WHERE id=?", (session_id,))
    db.execute("UPDATE accounts SET status='needs_membership',auth_state='authenticated' WHERE id=(SELECT account_id FROM onboarding_sessions WHERE id=?)", (session_id,))
    db.close()

    class FakeAdapter:
        async def connect(self):
            db = connect(client.app.state.database)
            db.execute("UPDATE server_ips SET enabled=0 WHERE address='62.109.20.186'")
            db.close()

        async def get_chat(self, _chat_id):
            raise AssertionError("stale IP must not be used")

        async def close(self):
            return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(lambda _cls, **_kwargs: FakeAdapter()))
    response = client.post(f"/api/public/onboarding/{token}/{session_id}/check-membership", json={})
    assert response.status_code == 409
    assert response.json()["detail"] == "account_assignment_changed_during_verification"


def test_explicit_link_rotation_invalidates_old_link(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]

    first = client.post(f"/api/groups/{group_id}/onboarding-link", headers=headers, json={})
    first_token = first.json()["url"].rsplit("/", 1)[1]
    second = client.post(f"/api/groups/{group_id}/onboarding-link?rotate=1", headers=headers, json={})

    assert second.status_code == 200
    assert second.json()["url"] != first.json()["url"]
    assert second.json()["url"].startswith("https://test.local/j/")
    assert len(second.json()["url"].rsplit("/", 1)[1]) == 8
    assert client.get(f"/join-info/{first_token}").status_code == 404
    assert client.get(f"/join-info/{second.json()['url'].rsplit('/', 1)[1]}").status_code == 200


def test_group_link_can_be_read_after_reload_and_is_not_cached(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    issued = client.post(f"/api/groups/{group_id}/onboarding-link", headers=headers, json={}).json()

    response = client.get(f"/api/groups/{group_id}/onboarding-link")

    assert response.status_code == 200
    assert response.json()["url"] == issued["url"]
    assert response.json()["status"] == "active"
    assert "no-store" in response.headers["cache-control"]


def test_group_link_read_hides_revoked_and_expired_urls(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    client.post(f"/api/groups/{group_id}/onboarding-link", headers=headers, json={})
    connection = connect(client.app.state.database)
    try:
        connection.execute("UPDATE onboarding_invites SET expires_at='2000-01-01T00:00:00+00:00' WHERE group_id=?", (group_id,))
    finally:
        connection.close()

    expired = client.get(f"/api/groups/{group_id}/onboarding-link").json()
    assert expired["url"] is None
    assert expired["status"] == "expired"

    client.post(f"/api/groups/{group_id}/onboarding-link?rotate=1", headers=headers, json={})
    client.delete(f"/api/groups/{group_id}/onboarding-link", headers=headers)
    revoked = client.get(f"/api/groups/{group_id}/onboarding-link").json()
    assert revoked["url"] is None
    assert revoked["status"] == "revoked"


def test_owner_link_status_ignores_failed_attempts_in_stored_use_count(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    issued = client.post(f"/api/groups/{group_id}/onboarding-link?max_uses=1", headers=headers, json={}).json()
    connection = connect(client.app.state.database)
    try:
        invite = connection.execute("SELECT id,token_hash FROM onboarding_invites WHERE group_id=?", (group_id,)).fetchone()
        connection.execute("UPDATE onboarding_invites SET uses_count=1 WHERE id=?", (invite["id"],))
        connection.execute(
            "INSERT INTO onboarding_sessions(id,invite_id,token_hash,csrf_hash,state,expires_at,created_at,updated_at) "
            "VALUES('failed-attempt',?,?,?,'failed','2099-01-01T00:00:00+00:00','2026-09-25','2026-09-25')",
            (invite["id"], invite["token_hash"], "csrf-hash"),
        )
    finally:
        connection.close()

    response = client.get(f"/api/groups/{group_id}/onboarding-link")

    assert response.json()["status"] == "active"
    assert response.json()["url"] == issued["url"]


def test_editing_group_does_not_resume_a_stopped_group(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    client.post(f"/api/groups/{group_id}/active", headers=headers, json={"enabled": False})

    response = client.put(f"/api/groups/{group_id}", headers=headers, json={"name": "Новое имя", "invite_link": "https://max.ru/join/test"})

    assert response.status_code == 200
    assert response.json()["active"] == 0


def test_disabled_ip_keeps_account_assignment_but_blocks_verification(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    ip_id = client.get("/api/ips").json()[0]["id"]
    connection = connect(client.app.state.database)
    try:
        connection.execute("INSERT INTO accounts(group_id,phone,full_name,status) VALUES(?,?,?,'active')", (group_id, "+79990000000", "Иван"))
        account_id = connection.execute("SELECT id FROM accounts WHERE phone=?", ("+79990000000",)).fetchone()[0]
        connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    finally:
        connection.close()

    assert client.patch(f"/api/ips/{ip_id}", headers=headers, json={"enabled": False}).status_code == 200
    account = client.get(f"/api/groups/{group_id}/accounts").json()[0]
    assert account["ip_id"] == ip_id
    assert account["ip_enabled"] == 0
    assert client.get("/api/groups").json()[0]["verifiable_account_count"] == 0


def test_group_invite_link_must_be_resolvable_by_pinned_pymax(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    response = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/group/test"})
    assert response.status_code == 422
    assert response.json()["detail"] == "invalid_max_invite_link"
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    response = client.put(f"/api/groups/{group_id}", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/group/test", "active": True})
    assert response.status_code == 422


def test_guest_auth_start_is_not_blocked_by_local_authorization_file(tmp_path, monkeypatch):
    async def no_worker_sync(_manager):
        return None

    real_create_task = asyncio.create_task

    def skip_onboarding_network(coroutine, **kwargs):
        if coroutine.cr_code.co_name == "run_onboarding_auth":
            coroutine.close()
            return None
        return real_create_task(coroutine, **kwargs)

    monkeypatch.setenv("MAX_AUTHORIZATION_FILE", str(tmp_path / "missing.json"))
    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip_onboarding_network)
    monkeypatch.setattr("maxbot_v2.workers.GroupWorkerManager._sync_group_workers", no_worker_sync)
    client, _csrf = owner_client(tmp_path, monkeypatch)
    no_csrf = client.post("/api/groups", json={"name": "Клуб", "invite_link": "https://max.ru/join/test"})
    assert no_csrf.status_code == 403
    csrf = client.cookies.get("owner_csrf")
    group = client.post("/api/groups", headers={"X-CSRF-Token": csrf}, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"})
    link = client.post(f"/api/groups/{group.json()['id']}/onboarding-link", headers={"X-CSRF-Token": csrf}, json={}).json()["url"]
    token = link.rsplit("/", 1)[1]
    response = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"})
    assert response.status_code == 200
    assert response.json()["state"] == "starting"


def test_failed_first_onboarding_can_retry_same_phone_with_one_use_link(tmp_path, monkeypatch):
    async def no_worker_sync(_manager):
        return None

    real_create_task = asyncio.create_task

    def skip_onboarding_network(coroutine, **kwargs):
        if coroutine.cr_code.co_name == "run_onboarding_auth":
            coroutine.close()
            return None
        return real_create_task(coroutine, **kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip_onboarding_network)
    monkeypatch.setattr("maxbot_v2.workers.GroupWorkerManager._sync_group_workers", no_worker_sync)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    link = client.post(f"/api/groups/{group_id}/onboarding-link?max_uses=1", headers=headers, json={}).json()["url"]
    token = link.rsplit("/", 1)[1]
    first = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"})
    assert first.status_code == 200

    connection = connect(client.app.state.database)
    try:
        connection.execute("UPDATE onboarding_sessions SET state='failed',error_code='timeouterror' WHERE id=?", (first.json()["session_id"],))
        first_account_id = connection.execute("SELECT account_id FROM onboarding_sessions WHERE id=?", (first.json()["session_id"],)).fetchone()[0]
        connection.execute("UPDATE accounts SET auth_state='reauth_required' WHERE id=?", (first_account_id,))
        original_ip = connection.execute("SELECT ip_id FROM ip_assignments WHERE account_id=?", (first_account_id,)).fetchone()[0]
    finally:
        connection.close()

    retry = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"})
    assert retry.status_code == 200
    assert retry.json()["session_id"] != first.json()["session_id"]
    connection = connect(client.app.state.database)
    try:
        retry_account_id = connection.execute("SELECT account_id FROM onboarding_sessions WHERE id=?", (retry.json()["session_id"],)).fetchone()[0]
        assert retry_account_id == first_account_id
        assert connection.execute("SELECT session_generation FROM accounts WHERE id=?", (first_account_id,)).fetchone()[0] == 1
        assert connection.execute("SELECT ip_id FROM ip_assignments WHERE account_id=?", (first_account_id,)).fetchone()[0] == original_ip
        assert connection.execute("SELECT COUNT(*) FROM ip_assignments WHERE account_id=?", (first_account_id,)).fetchone()[0] == 1
        assert connection.execute("SELECT uses_count FROM onboarding_invites WHERE group_id=?", (group_id,)).fetchone()[0] == 1
    finally:
        connection.close()


def test_unknown_operation_can_be_manually_resolved_without_duplicate_count(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    connection = connect(client.app.state.database)
    try:
        connection.execute("INSERT INTO groups(name,invite_link,chat_id) VALUES('Клуб','https://max.ru/join/test','123')")
        connection.execute("INSERT INTO accounts(group_id,phone,full_name,status) VALUES(1,'+79990000000','Иван','active')")
        version = replace_message_pool(connection, ["hello"])
        slot = create_weekly_slot(connection, account_id=1, week_start="2026-09-21", scheduled_date="2026-09-21", text="hello", message_version_id=version)
        connection.execute("INSERT INTO operations(operation_id,slot_id,account_id,group_id,status,started_at) VALUES('op-unknown',?,1,1,'unknown','2026-09-21T10:00:00Z')", (slot["slot_id"],))
    finally:
        connection.close()
    headers = {"X-CSRF-Token": csrf}
    resolved = client.post("/api/operations/op-unknown/resolve", headers=headers, json={"outcome": "accepted", "provider_message_id": "max-123"})
    assert resolved.status_code == 200
    assert client.post("/api/operations/op-unknown/resolve", headers=headers, json={"outcome": "accepted", "provider_message_id": "max-123"}).status_code == 409
    connection = connect(client.app.state.database)
    try:
        assert connection.execute("SELECT COUNT(*) FROM send_log").fetchone()[0] == 1
        assert connection.execute("SELECT status FROM weekly_slots").fetchone()[0] == "accepted"
    finally:
        connection.close()


def test_rotating_guest_link_cancels_existing_attempt_and_rejects_otp(tmp_path, monkeypatch):
    async def no_worker_sync(_manager):
        return None

    real_create_task = asyncio.create_task

    def skip_onboarding_network(coroutine, **kwargs):
        if coroutine.cr_code.co_name == "run_onboarding_auth":
            coroutine.close()
            return None
        return real_create_task(coroutine, **kwargs)

    monkeypatch.setattr("maxbot_v2.app.asyncio.create_task", skip_onboarding_network)
    monkeypatch.setattr("maxbot_v2.workers.GroupWorkerManager._sync_group_workers", no_worker_sync)
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    token = client.post(f"/api/groups/{group_id}/onboarding-link", headers=headers, json={}).json()["url"].rsplit("/", 1)[1]
    started = client.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Иван", "phone": "+79990000000"}).json()
    session_id = started["session_id"]
    connection = connect(client.app.state.database)
    try:
        connection.execute("UPDATE onboarding_sessions SET state='waiting_code' WHERE id=?", (session_id,))
    finally:
        connection.close()

    rotated = client.post(f"/api/groups/{group_id}/onboarding-link?rotate=1", headers=headers, json={})

    assert rotated.status_code == 200
    status = client.get(f"/api/public/onboarding/{token}/{session_id}")
    assert status.status_code == 200
    assert status.json()["state"] == "cancelled"
    rejected = client.post(f"/api/public/onboarding/{token}/{session_id}/code", json={"code": "123456"})
    assert rejected.status_code == 410


def test_destination_verification_includes_accounts_needing_membership(tmp_path, monkeypatch):
    from types import SimpleNamespace

    class FakeAdapter:
        async def connect(self):
            return None

        async def resolve_group_by_link(self, _link):
            return SimpleNamespace(id=123)

        async def get_chat(self, _chat_id):
            return SimpleNamespace(id=123, status="member", join_time=1)

        async def close(self):
            return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(lambda _cls, **_kwargs: FakeAdapter()))
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    ip_id = client.get("/api/ips").json()[0]["id"]
    connection = connect(client.app.state.database)
    try:
        connection.execute("INSERT INTO accounts(group_id,phone,full_name,status,auth_state) VALUES(?,?,?,'needs_membership','authenticated')", (group_id, "+79990000000", "Иван"))
        account_id = connection.execute("SELECT id FROM accounts WHERE phone='+79990000000'").fetchone()[0]
        connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    finally:
        connection.close()

    response = client.post(f"/api/groups/{group_id}/verify-destination", headers=headers, json={})

    assert response.status_code == 200
    assert response.json()["verified_accounts"] == 1
    assert client.get(f"/api/groups/{group_id}/accounts").json()[0]["status"] == "active"


def test_destination_verification_stops_when_ip_changes_during_connect(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    ip_id = client.get("/api/ips").json()[0]["id"]
    connection = connect(client.app.state.database)
    account_id = connection.execute("INSERT INTO accounts(group_id,phone,full_name,status,auth_state) VALUES(?,?,?,'needs_membership','authenticated')", (group_id, "+79990000000", "Иван")).lastrowid
    connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
    connection.close()

    class FakeAdapter:
        async def connect(self):
            connection = connect(client.app.state.database)
            connection.execute("UPDATE server_ips SET enabled=0 WHERE id=?", (ip_id,))
            connection.close()

        async def resolve_group_by_link(self, _link):
            raise AssertionError("must not use an obsolete IP")

        async def close(self):
            return None

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(lambda _cls, **_kwargs: FakeAdapter()))
    response = client.post(f"/api/groups/{group_id}/verify-destination", headers=headers, json={})
    assert response.status_code == 409
    assert response.json()["detail"] == "account_assignment_changed_during_verification"


def test_destination_verification_button_requires_an_assigned_enabled_ip(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    group_id = client.post("/api/groups", headers=headers, json={"name": "Клуб", "invite_link": "https://max.ru/join/test"}).json()["id"]
    ip_id = client.get("/api/ips").json()[0]["id"]
    connection = connect(client.app.state.database)
    try:
        connection.execute("INSERT INTO accounts(group_id,phone,full_name,status,auth_state) VALUES(?,?,?,'needs_membership','authenticated')", (group_id, "+79990000000", "Иван"))
        account_id = connection.execute("SELECT id FROM accounts WHERE phone='+79990000000'").fetchone()[0]
    finally:
        connection.close()

    assert client.get("/api/groups").json()[0]["verifiable_account_count"] == 0
    connection = connect(client.app.state.database)
    try:
        connection.execute("INSERT INTO ip_assignments(account_id,ip_id) VALUES(?,?)", (account_id, ip_id))
        connection.execute("UPDATE server_ips SET enabled=0 WHERE id=?", (ip_id,))
    finally:
        connection.close()
    assert client.get("/api/groups").json()[0]["verifiable_account_count"] == 0


def test_manual_run_control_without_schedule_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("BUILD_REVISION", "test-revision")
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    assert client.get("/api/settings").status_code == 404
    assert client.put("/api/settings", headers=headers, json={"auto_run": True}).status_code == 404

    assert client.post("/api/run/stop", headers=headers, json={}).json()["stopped"] is True
    started = client.post("/api/run/start", headers=headers, json={})

    assert started.json()["stopped"] is False
    overview = client.get("/api/overview").json()
    assert overview["stopped"] is False
    assert "auto_run" not in overview
    assert overview["run_wait_reason"]
    assert client.get("/health").json() == {"status": "ok", "revision": "test-revision"}


def test_every_restart_starts_stopped_even_with_legacy_autostart_on(tmp_path, monkeypatch):
    client, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    connection = connect(client.app.state.database)
    try:
        connection.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('auto_run','1')")
        connection.execute("UPDATE settings SET value='0' WHERE key='global_stop'")
    finally:
        connection.close()

    with client:
        overview = client.get("/api/overview").json()
        assert overview["stopped"] is True
        assert client.post("/api/run/start", headers=headers, json={}).json()["stopped"] is False
        assert client.get("/api/overview").json()["stopped"] is False


def test_password_lockout_is_shared_across_invites_and_expires_after_restart(tmp_path, monkeypatch):
    from maxbot_v2.egress import bootstrap_ips

    owner, csrf = owner_client(tmp_path, monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    groups = []
    tokens = []
    for name in ("Первая группа", "Вторая группа"):
        group = owner.post("/api/groups", headers=headers, json={"name": name, "invite_link": "https://max.ru/join/test"})
        assert group.status_code == 201
        groups.append(group.json()["id"])
        link = owner.post(f"/api/groups/{groups[-1]}/onboarding-link", headers=headers, json={}).json()["url"]
        tokens.append(link.rsplit("/", 1)[1])

    database = owner.app.state.database
    fingerprint = phone_fingerprint("+79990000000", os.environ["DATA_ENCRYPTION_KEY"])
    with closing(connect(database)) as connection:
        assert not record_cloud_password_failure(connection, fingerprint, 1_000_000.0)
    locked_at = 1_001_800.0
    with closing(connect(database)) as connection:
        assert record_cloud_password_failure(connection, fingerprint, locked_at)

    clock = SimpleNamespace(time=lambda: locked_at)
    monkeypatch.setattr("maxbot_v2.app.time", clock)
    max_requests = []

    def stop_before_network(_cls, *, phone, **_kwargs):
        max_requests.append(phone)
        raise RuntimeError("fixture stops before network")

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(stop_before_network))
    monkeypatch.setattr("maxbot_v2.app.bootstrap_ips", lambda db: bootstrap_ips(db, addresses={"62.109.20.186"}, probe=lambda _address: True))
    restarted = create_app(db_path=database, data_dir=owner.app.state.data_dir,
                           secret_key="unit-test-app-secret-key-with-32-chars", secure_cookies=False)
    restarted.state.worker_manager.poll_seconds = 0.05
    with TestClient(restarted, base_url="https://test.local", client=("192.0.2.50", 10000)) as guest:
        for token, number in zip(tokens, ("+79990000000", "8 999 000-00-00"), strict=True):
            response = guest.post(f"/api/public/onboarding/{token}/start", json={"full_name": "Fixture", "phone": number})
            assert response.status_code == 429
            assert response.json() == {"detail": "cloud_password_locked"}
            assert response.headers["Retry-After"] == "86400"
        assert max_requests == []
        with closing(connect(database)) as connection:
            assert connection.execute("SELECT count(*) FROM accounts").fetchone()[0] == 0
            assert connection.execute("SELECT count(*) FROM onboarding_sessions").fetchone()[0] == 0
            pending = connection.execute(
                "INSERT INTO accounts(group_id,phone,full_name,lifecycle,deletion_reason,phone_fingerprint) "
                "VALUES(?,'+79990000000','Fixture','delete_pending','failed_attempt',?)",
                (groups[0], fingerprint),
            ).lastrowid

        pending_reply = guest.post(f"/api/public/onboarding/{tokens[0]}/start", json={"full_name": "Fixture", "phone": "+79990000000"})
        assert pending_reply.status_code == 429
        with closing(connect(database)) as connection:
            assert connection.execute("SELECT lifecycle FROM accounts WHERE id=?", (pending,)).fetchone()[0] == "delete_pending"
            connection.execute(
                "UPDATE accounts SET lifecycle='deleted',phone='deleted:'||id,full_name='' WHERE id=?",
                (pending,),
            )

        other = guest.post(f"/api/public/onboarding/{tokens[1]}/start", json={"full_name": "Fixture", "phone": "+79990000001"})
        assert other.status_code == 200, other.text
        clock.time = lambda: locked_at + 86399.875
        still_locked = guest.post(f"/api/public/onboarding/{tokens[1]}/start", json={"full_name": "Fixture", "phone": "+79990000000"})
        assert still_locked.status_code == 429
        assert still_locked.headers["Retry-After"] == "1"
        clock.time = lambda: locked_at + 86400
        allowed = guest.post(f"/api/public/onboarding/{tokens[0]}/start", json={"full_name": "Fixture", "phone": "+79990000000"})
        assert allowed.status_code == 200, allowed.text

    with closing(connect(database)) as connection:
        assert not record_cloud_password_failure(connection, fingerprint, clock.time())


def test_api_log_sorts_sqlite_and_iso_timestamps_chronologically(tmp_path, monkeypatch):
    client, _csrf = owner_client(tmp_path, monkeypatch)
    connection = connect(client.app.state.database)
    connection.executemany(
        "INSERT INTO audit_log(created_at,kind,detail) VALUES(?,?,?)",
        [
            ("2026-09-27 10:00:00", "later", "later"),
            ("2026-09-27T09:59:00+00:00", "earlier", "earlier"),
        ],
    )
    connection.close()

    entries = client.get("/api/log").json()

    assert [entry["detail"] for entry in entries[:2]] == ["later", "earlier"]


def test_owner_journal_recovers_legacy_numbers_and_terminal_state_reasons(tmp_path, monkeypatch):
    owner, csrf = owner_client(tmp_path, monkeypatch)
    group_id = owner.post(
        "/api/groups", headers={"X-CSRF-Token": csrf},
        json={"name": "Fixture", "invite_link": "https://max.ru/join/fixture"},
    ).json()["id"]
    with closing(connect(owner.app.state.database)) as db:
        invite_id = db.execute("SELECT id FROM onboarding_invites WHERE group_id=?", (group_id,)).fetchone()[0]
        for phone, session_id in (("+89991234567", "legacy"), ("deleted:2", "anonymized")):
            account_id = db.execute(
                "INSERT INTO accounts(group_id,phone,full_name) VALUES(?,?,'')", (group_id, phone),
            ).lastrowid
            db.execute(
                "INSERT INTO onboarding_sessions(id,invite_id,token_hash,csrf_hash,state,account_id,expires_at,created_at,updated_at,error_code) "
                "VALUES(?,?,'fixture','fixture','failed',?,'2099-01-01','2026-11-20T01:00:00+00:00',"
                "'2026-11-20T01:01:00+00:00','process_interrupted')",
                (session_id, invite_id, account_id),
            )

    entries = {
        item["attempt_id"]: item for item in owner.get("/api/log").json()
        if item.get("error_code") == "process_interrupted"
    }
    assert entries["legacy"]["phone"] == "+79991234567"
    assert entries["anonymized"]["phone"] is None
