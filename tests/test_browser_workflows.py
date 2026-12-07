from __future__ import annotations

import socket
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.request import urlopen

import bcrypt
import pytest
from pymax.auth.sms import SmsAuthFlow
from pymax.exceptions import ApiError
from pymax.protocol.enums import Opcode

playwright = pytest.importorskip("playwright.sync_api")
from playwright.sync_api import Page, expect

from maxbot_v2.app import create_app
from maxbot_v2.crypto import SecretBox
from maxbot_v2.db import connect
from maxbot_v2.max_adapter import PyMaxAdapter
from maxbot_v2.message_pool import replace_message_pool
from maxbot_v2.scheduling import SCHEDULE_TZ, create_weekly_slot, monday_of


@pytest.fixture
def fake_pymax(monkeypatch):
    code_requests = []
    joined_requests = []
    memberships = set()
    join_should_fail = set()
    resolve_should_fail = set()
    auth_error = {"value": None}
    password_attempts = []

    class FakeAuth:
        async def request_code(self, phone):
            code_requests.append((phone, "62.109.20.186"))
            return SimpleNamespace(token="fixture-auth-token", code_length=6, request_count_left=3, request_max_duration=300)

        async def send_code(self, token, code):
            assert token == "fixture-auth-token"
            assert code == "123456"
            if auth_error["value"] == "password_challenge":
                return SimpleNamespace(login_token=None, password_challenge=SimpleNamespace(track_id="fixture-track", hint="Проверьте облачный пароль"), register_token=None)
            if auth_error["value"]:
                raise ApiError(opcode=18, error=auth_error["value"])
            return SimpleNamespace(login_token="fixture-login-token", password_challenge=None, register_token=None)

        async def check_password(self, track_id, password):
            assert track_id == "fixture-track"
            accepted = password == "correct-two-factor"
            password_attempts.append(accepted)
            if not accepted:
                raise ApiError(opcode=Opcode.AUTH_LOGIN_CHECK_PASSWORD, error="login.cred", message="FAIL_WRONG_PASSWORD")
            return SimpleNamespace(error=None, login_token="fixture-login-token")

    class FakeAdapter:
        def __init__(self, phone, code_provider, password_provider, session_vault, cloud_password_result):
            self.auth_flow = SmsAuthFlow(code_provider, password_provider) if code_provider is not None else None
            self.auth = FakeAuth()
            if cloud_password_result is not None:
                self.auth.check_password = PyMaxAdapter.observe_cloud_password(self.auth.check_password, cloud_password_result)
            self.session_vault = session_vault
            self.client = SimpleNamespace(me=SimpleNamespace(contact=SimpleNamespace(id=314159)))
            self.phone = phone
            session_vault.open()

        async def connect(self):
            if self.auth_flow is not None:
                app = SimpleNamespace(
                    api=SimpleNamespace(auth=self.auth),
                    config=SimpleNamespace(phone=self.phone, registration_config=None, password_max_attempts=5),
                )
                await self.auth_flow.authenticate(app)
                connection = sqlite3.connect(self.session_vault.work_path)
                try:
                    connection.execute("CREATE TABLE IF NOT EXISTS sessions (token TEXT NOT NULL PRIMARY KEY)")
                    connection.execute("INSERT OR REPLACE INTO sessions(token) VALUES('fixture-auth-token')")
                    connection.commit()
                finally:
                    connection.close()

        def persist_session_snapshot(self):
            return self.session_vault.snapshot()

        async def resolve_group_by_link(self, _link):
            if self.phone in resolve_should_fail:
                raise RuntimeError("invalid invite")
            return SimpleNamespace(id=7001)

        async def join_group(self, link):
            joined_requests.append((self.phone, link))
            if self.phone in join_should_fail:
                raise TimeoutError("uncertain join result")
            memberships.add(self.phone)
            return SimpleNamespace(id=7001)

        async def get_chat(self, _chat_id):
            joined = self.phone in memberships
            return SimpleNamespace(id=7001, status="member" if joined else "none", join_time=1 if joined else 0)

        async def close(self):
            self.session_vault.seal()

    def create_adapter(_cls, *, phone, code_provider=None, password_provider=None, session_vault,
                       cloud_password_result=None, **_kwargs):
        return FakeAdapter(phone, code_provider, password_provider, session_vault, cloud_password_result)

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.create", classmethod(create_adapter))
    return SimpleNamespace(code_requests=code_requests, joined_requests=joined_requests, memberships=memberships, join_should_fail=join_should_fail, resolve_should_fail=resolve_should_fail, auth_error=auth_error, password_attempts=password_attempts)


@pytest.fixture
def local_app(tmp_path, monkeypatch, fake_pymax):
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", SecretBox.generate_key())
    monkeypatch.setenv("SESSION_RUNTIME_DIR", str(tmp_path / "runtime"))
    from maxbot_v2.egress import bootstrap_ips
    monkeypatch.setattr("maxbot_v2.app.bootstrap_ips", lambda db: bootstrap_ips(db, addresses={"62.109.20.186"}, probe=lambda _address: True))
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: {"62.109.20.186"})
    password = "Browser-test-password-42"
    app = create_app(
        db_path=tmp_path / "browser.sqlite3",
        data_dir=tmp_path / "data",
        owner_username="owner",
        owner_password_hash=bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode(),
        secret_key="browser-test-app-secret-key-with-32-characters",
        secure_cookies=False,
    )
    app.state.worker_manager.poll_seconds = 0.05
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(128)
    port = listener.getsockname()[1]

    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with urlopen(f"http://127.0.0.1:{port}/health", timeout=0.2) as response:
                if response.status != 200:
                    raise RuntimeError("test application returned an unhealthy response")
                break
        except OSError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=5)
        raise RuntimeError("test application did not start")

    try:
        yield SimpleNamespace(app=app, url=f"http://127.0.0.1:{port}", password=password, code_requests=fake_pymax.code_requests, joined_requests=fake_pymax.joined_requests, memberships=fake_pymax.memberships, join_should_fail=fake_pymax.join_should_fail, resolve_should_fail=fake_pymax.resolve_should_fail, auth_error=fake_pymax.auth_error, password_attempts=fake_pymax.password_attempts)
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        if thread.is_alive():
            server.force_exit = True
            thread.join(timeout=5)
        listener.close()


def login(page: Page, local_app):
    page.goto(local_app.url)
    page.get_by_label("Логин").fill("owner")
    page.get_by_label("Пароль").fill(local_app.password)
    page.get_by_role("button", name="Войти").click()
    expect(page.locator("#title")).to_have_text("Обзор")


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_fixed_schedule_and_separate_signup_names(page: Page, local_app, width):
    connection = connect(local_app.app.state.database)
    try:
        account_ids = []
        for pair, (group, person) in enumerate((("Первая команда", "Анна Первая"), ("Вторая команда", "Борис Второй"))):
            group_id = connection.execute(
                "INSERT INTO groups(name,invite_link,chat_id) VALUES(?,'https://max.ru/join/fixture','7001')", (group,),
            ).lastrowid
            account_ids.append(connection.execute(
                "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,ever_authenticated,send_day_pair) "
                "VALUES(?,?,?,'active','authenticated',1,?)", (group_id, f"+7000000000{pair}", person, pair),
            ).lastrowid)
        version = replace_message_pool(connection, ["fixture"])
        monday = monday_of(datetime.now(SCHEDULE_TZ).date())
        for position in (1, 2):
            slot = create_weekly_slot(
                connection, account_id=account_ids[0], week_start=monday.isoformat(),
                scheduled_date=monday.isoformat(), day_position=position, text="fixture", message_version_id=version,
            )
            connection.execute("UPDATE weekly_slots SET status=? WHERE slot_id=?", ("accepted" if position == 1 else "unknown", slot["slot_id"]))
        create_weekly_slot(
            connection, account_id=account_ids[0], week_start=monday.isoformat(),
            scheduled_date=(monday + timedelta(days=3)).isoformat(), text="fixture", message_version_id=version,
        )
    finally:
        connection.close()

    page.set_viewport_size({"width": width, "height": 900})
    login(page, local_app)
    expect(page.get_by_text("По 5 сообщений в каждый назначенный день", exact=False)).to_be_visible()
    expect(page.get_by_text("В воскресенье отправок нет. Окно отправки сообщений — с 08:00 до 20:00 по Москве.", exact=False)).to_be_visible()
    expect(page.get_by_role("button", name="Настройки", exact=True)).to_have_count(0)
    pending_ip_list = []

    def delay_first_ip_list(route):
        if pending_ip_list:
            route.continue_()
        else:
            pending_ip_list.append(route)

    page.route("**/api/ips", delay_first_ip_list)
    page.get_by_role("button", name="Группы, номера и IP").click()
    first = page.locator(".group-card").filter(has_text="Первая команда")
    second = page.locator(".group-card").filter(has_text="Вторая команда")
    for card in (first, second):
        expect(card.get_by_text("Правила отправки в чат MAX", exact=True)).to_have_count(0)
        card.get_by_role("button", name="Номера", exact=True).press("Enter")
    try:
        expect(first.get_by_text("Анна Первая", exact=True)).to_have_count(1)
        assert pending_ip_list
    finally:
        if pending_ip_list:
            pending_ip_list[0].continue_()
    expect(second).to_contain_text("Борис Второй")
    expect(first).not_to_contain_text("Борис Второй")
    expect(first.get_by_text("Пн и Чт", exact=True)).to_be_visible()
    expect(second.get_by_text("Вт и Пт", exact=True)).to_be_visible()
    expect(first.get_by_text("1 из 5 отправлено", exact=True)).to_be_visible()
    expect(first.get_by_text("Неизвестный результат", exact=False)).to_be_visible()
    expect(first.get_by_text("0 из 5 отправлено", exact=True)).to_be_visible()
    expect(second.get_by_text("Слоты ещё не созданы", exact=True)).to_have_count(2)
    assert page_has_no_overflow(page)


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_owner_adds_number_from_selected_group(page: Page, local_app, width):
    page.set_viewport_size({"width": width, "height": 900})
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    for name, link in (
        ("Первая группа", "https://max.ru/join/first-owner-group"),
        ("Группа администратора", "https://max.ru/join/owner-group"),
    ):
        form = page.locator("#new-group")
        form.get_by_label("Название", exact=True).fill(name)
        form.get_by_label("Ссылка MAX").fill(link)
        form.get_by_role("button", name="Добавить", exact=True).click()
        expect(page.locator(".group-card").filter(has_text=name)).to_be_visible()

    group = page.locator(".group-card").filter(has_text="Группа администратора")
    add_number = group.get_by_role("link", name="Добавить номер", exact=True)
    expect(add_number).to_be_visible()
    assert page_has_no_overflow(page)
    add_number.focus()
    with page.expect_popup() as popup:
        page.keyboard.press("Enter")
    connection_page = popup.value
    expect(connection_page.get_by_role("heading", name="Группа администратора")).to_be_visible()
    assert local_app.code_requests == []
    connection_page.get_by_label("ФИО").fill("Администратор теста")
    connection_page.get_by_label("Телефон").fill("8 (999) 000-00-00")
    connection_page.get_by_role("button", name="Начать подключение").click()
    expect(connection_page.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    connection_page.get_by_label("Код").fill("123456")
    connection_page.get_by_role("button", name="Проверить код").click()
    expect(connection_page.locator("#flow")).to_contain_text("Номер подключён")
    assert page_has_no_overflow(connection_page)
    group.get_by_role("button", name="Номера", exact=True).click()
    expect(group).to_contain_text("Администратор теста")
    expect(group).to_contain_text("подключён")
    assert "79990000000" not in group.inner_text()
    connection = connect(local_app.app.state.database)
    try:
        account = connection.execute(
            "SELECT a.auth_state,a.status,g.name FROM accounts a JOIN groups g ON g.id=a.group_id"
        ).fetchone()
        assert tuple(account) == ("authenticated", "active", "Группа администратора")
    finally:
        connection.close()
        connection_page.close()


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_ip_list_is_compact_and_keyboard_operable(page: Page, local_app, monkeypatch, width):
    from maxbot_v2.egress import refresh_ips
    monkeypatch.setattr(
        "maxbot_v2.app.refresh_ips",
        lambda connection: refresh_ips(connection, addresses={"62.109.20.186"}, probe=lambda _address: True),
    )
    connection = connect(local_app.app.state.database)
    try:
        connection.executemany(
            "INSERT INTO server_ips(address,enabled,available) VALUES(?,0,1)",
            [(f"62.109.20.{number}",) for number in range(187, 199)],
        )
        connection.commit()
    finally:
        connection.close()
    page.set_viewport_size({"width": width, "height": 900})
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    expect(page.locator("#ip-list .row")).to_have_count(13)
    expect(page.get_by_role("button", name="Обновить IP")).to_be_hidden()
    expect(page.locator("#ip-list")).to_be_hidden()
    summary = page.locator("#ip-panel summary")
    expect(summary).to_contain_text("13")
    assert page.locator("#ip-panel").bounding_box()["height"] < 130
    summary.focus()
    page.keyboard.press("Enter")
    expect(page.get_by_role("button", name="Обновить IP")).to_be_visible()
    expect(page.locator("#ip-list")).to_be_visible()
    expect(page.locator("#ip-panel")).not_to_contain_text("62.109.10.109")
    assert page.locator("#ip-list").bounding_box()["height"] <= 420
    assert page.locator("#ip-list").evaluate("element => element.scrollHeight > element.clientHeight")
    assert page_has_no_overflow(page)
    row = page.locator("#ip-list .row").filter(has_text="62.109.20.186")
    row.get_by_role("button", name="Отключить", exact=True).click()
    expect(row.get_by_role("button", name="Включить", exact=True)).to_be_enabled()
    expect(page.locator("#ip-list")).to_be_visible()
    page.get_by_role("button", name="Обновить IP").click()
    expect(page.locator("#notice")).to_have_text("Список IP обновлён")
    expect(page.locator("#ip-list")).to_be_visible()
    expect(page.locator("#ip-list .row")).to_have_count(13)
    summary.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#ip-list")).to_be_hidden()
    assert page_has_no_overflow(page)


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_owner_imports_shared_proxies_and_checks_each_source_ip(page: Page, local_app, monkeypatch, width):
    from maxbot_v2.egress import refresh_ips

    first_ip = "62.109.20.186"
    second_ip = "62.109.20.187"
    addresses = {first_ip, second_ip}

    async def probe(*, source_ip, url):
        assert source_ip in addresses
        return "auth_failed" if source_ip == second_ip and "example-password" in url else "ok"

    monkeypatch.setattr("maxbot_v2.app.PyMaxAdapter.check_send_proxy", staticmethod(probe))
    monkeypatch.setattr("maxbot_v2.app.host_addresses", lambda: addresses)
    monkeypatch.setattr(
        "maxbot_v2.app.refresh_ips",
        lambda connection: refresh_ips(connection, addresses=addresses, probe=lambda _address: True),
    )
    connection = connect(local_app.app.state.database)
    try:
        connection.execute("DELETE FROM server_ips")
        connection.commit()
    finally:
        connection.close()

    page.set_viewport_size({"width": width, "height": 900})
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    pool = page.locator("#send-proxy-pool")
    expect(pool.get_by_role("heading", name="Общий пул SOCKS5")).to_be_visible()
    source = pool.get_by_label("Исходящий IPv4")
    expect(source).to_be_disabled()
    file_input = pool.get_by_label("Список SOCKS5 в TXT")
    file_input.set_input_files({
        "name": "pool.txt", "mimeType": "text/plain",
        "buffer": b"socks5://example-user:example-password@8.8.4.4:1080\nsocks5://1.1.1.1:1080\n",
    })
    pool.get_by_role("button", name="Добавить прокси").press("Enter")
    expect(page.locator("#notice")).to_have_text("Добавлено: 2 · уже в пуле: 0")
    expect(file_input).to_have_value("")
    proxies = pool.locator(".proxy-entries .row")
    expect(proxies).to_have_count(2)
    expect(pool).to_contain_text("Номера в порядке импорта: №")
    expect(pool).not_to_contain_text("example-password")
    expect(pool.get_by_role("button", name="Проверить", exact=True)).to_have_count(0)
    assert page_has_no_overflow(page)

    page.locator("#ip-panel summary").press("Enter")
    page.get_by_role("button", name="Обновить IP").press("Enter")
    first_ip_row = page.locator("#ip-list .row").filter(has_text=first_ip)
    second_ip_row = page.locator("#ip-list .row").filter(has_text=second_ip)
    for row in (first_ip_row, second_ip_row):
        expect(row).to_contain_text("Доступен на VDS · включён")
    expect(source.locator("option:checked")).to_have_text(first_ip)
    proxy = proxies.first
    proxy_id_label = proxy.inner_text().split(" · ")[0]
    expect(proxy).to_contain_text("Ожидает проверки")
    expect(proxy).to_contain_text("Проверка ещё не запускалась")
    proxy.get_by_role("button", name="Отключить", exact=True).press("Enter")
    expect(proxy).to_contain_text("Отключён вручную")
    expect(proxy.get_by_role("button", name="Включить", exact=True)).to_be_disabled()
    batch = pool.get_by_role("button", name="Проверить импортированные")
    batch.press("Enter")
    expect(proxy).to_contain_text("TLS до MAX установлен")
    expect(proxy).to_contain_text("Отключён вручную")
    expect(proxies.last).to_contain_text("Включён")
    expect(batch).to_be_focused()

    source.press("ArrowDown")
    expect(source.locator("option:checked")).to_have_text(second_ip)
    expect(proxy).to_contain_text(proxy_id_label)
    expect(proxy).to_contain_text("Ожидает проверки")
    proxy.get_by_role("button", name="Проверить", exact=True).press("Enter")
    expect(proxy).to_contain_text("SOCKS5 отклонил авторизацию")
    expect(proxy).to_contain_text("Приостановлен")

    second_ip_row.get_by_role("button", name="Отключить", exact=True).press("Enter")
    expect(source.locator("option:checked")).to_have_text(f"{second_ip} (отключён вручную)")
    expect(proxy).to_contain_text("SOCKS5 отклонил авторизацию")
    expect(proxy.get_by_role("button", name="Проверить", exact=True)).to_be_disabled()
    source.press("ArrowUp")
    expect(source.locator("option:checked")).to_have_text(first_ip)
    expect(proxy).to_contain_text(proxy_id_label)
    expect(proxy).to_contain_text("TLS до MAX установлен")
    expect(proxy).to_contain_text("Отключён вручную")
    proxy.get_by_role("button", name="Включить", exact=True).press("Enter")
    expect(proxy).to_contain_text("Включён")
    expect(proxy.get_by_role("button", name="Отключить", exact=True)).to_be_focused()
    expect(pool.get_by_role("button", name="Добавить прокси")).to_have_count(1)
    assert page_has_no_overflow(page)


def test_owner_add_number_tracks_invite_rotation_and_revocation(page: Page, local_app):
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Обновление подключения")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/owner-rotate")
    page.get_by_role("button", name="Добавить", exact=True).click()
    add_number = page.get_by_role("link", name="Добавить номер", exact=True)
    expect(add_number).to_be_visible()
    previous_link = add_number.get_attribute("href")
    page.on("dialog", lambda dialog: dialog.accept())
    page.get_by_role("button", name="Заменить ссылку", exact=True).click()
    expect(add_number).not_to_have_attribute("href", previous_link)
    page.get_by_role("button", name="Отозвать", exact=True).click()
    expect(page.get_by_role("button", name="Добавить номер", exact=True)).to_be_disabled()
    expect(add_number).to_have_count(0)
    page.get_by_role("button", name="Создать новую ссылку", exact=True).click()
    expect(add_number).to_be_visible()
    assert local_app.code_requests == []


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_owner_login_navigation_and_run_controls_at_supported_widths(page: Page, local_app, width):
    page.set_viewport_size({"width": width, "height": 900})
    login(page, local_app)

    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    run_toggle = page.locator("#run-toggle")
    expect(page.locator("#run-state")).to_have_text("Остановлено")
    expect(run_toggle).to_have_text("Запустить")
    run_toggle.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#run-state")).to_have_text("Работа сейчас включена")
    expect(page.locator("#view")).to_contain_text("Нет включённых групп")
    expect(run_toggle).to_have_text("Остановить")
    run_toggle.press("Enter")
    expect(page.locator("#run-state")).to_have_text("Остановлено")
    expect(page.locator("#view")).to_contain_text("Работа сейчас остановлена")

    for name, heading in (
        ("Группы, номера и IP", "Группы, номера и IP"),
        ("Пул сообщений", "Пул сообщений"),
        ("Журнал", "Журнал"),
        ("Обзор", "Обзор"),
    ):
        page.get_by_role("button", name=name).click()
        expect(page.locator("#title")).to_have_text(heading)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")

    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Неверная ссылка")
    page.get_by_label("Ссылка MAX").fill("https://example.com/join/test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    expect(page.locator("#new-group [data-form-error]")).to_contain_text("Укажите действующую ссылку приглашения MAX")
    expect(page.get_by_label("Ссылка MAX")).to_have_value("https://example.com/join/test")

    page.get_by_role("button", name="Пул сообщений").click()
    page.locator("#texts").fill("Первый тестовый текст\nВторой тестовый текст")
    page.get_by_role("button", name="Сохранить новый цикл").click()
    expect(page.locator("#view")).to_contain_text("2 текстов")


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_owner_configures_channel_reactions_and_uses_common_run_controls(page: Page, local_app, width):
    page.set_viewport_size({"width": width, "height": 900})
    login(page, local_app)
    panel = page.get_by_role("region", name="Канал и реакции")
    enabled = panel.get_by_role("checkbox", name="Включить автоподписку и реакции")
    channel = panel.get_by_label("Ссылка на публичный канал MAX")
    reactions = panel.get_by_label("Реакции", exact=True)
    save = panel.get_by_role("button", name="Сохранить настройки канала")

    expect(panel.get_by_role("status")).to_have_text("Выключено")
    expect(enabled).not_to_be_checked()
    channel.fill("https://max.ru/test-channel")
    reactions.fill("👍, 👍")
    enabled.press("Space")
    save.press("Enter")
    expect(panel.get_by_role("alert")).to_have_text("Укажите минимум две разные реакции.")
    expect(reactions).to_have_value("👍, 👍")

    channel.fill("https://example.com/test-channel")
    reactions.fill("👍, 🔥")
    save.press("Enter")
    expect(panel.get_by_role("alert")).to_have_text("Укажите публичную ссылку канала вида https://max.ru/…")

    channel.fill("https://max.ru/test-channel")
    save.press("Enter")
    expect(page.locator("#notice")).to_have_text("Настройки канала сохранены")
    expect(panel.get_by_role("status")).to_have_text("Реакции остановлены")
    assert page_has_no_overflow(page)

    page.reload()
    expect(enabled).to_be_checked()
    expect(channel).to_have_value("https://max.ru/test-channel")
    expect(reactions).to_have_value("👍, 🔥")
    page.locator("#run-toggle").press("Enter")
    expect(panel.get_by_role("status")).to_have_text("Реакции запущены")
    page.locator("#run-toggle").press("Enter")
    expect(panel.get_by_role("status")).to_have_text("Реакции остановлены")
    assert page_has_no_overflow(page)


@pytest.fixture
def channel_subscription(local_app):
    with closing(connect(local_app.app.state.database)) as connection:
        group_id = connection.execute(
            "INSERT INTO groups(name,invite_link,chat_id) VALUES('Группа MAX','https://max.ru/join/test','7001')",
        ).lastrowid
        account_id = connection.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status,auth_state,ever_authenticated) "
            "VALUES(?, '+79990000123', 'Иван Тестовый', 'active', 'authenticated', 1)",
            (group_id,),
        ).lastrowid
        config_id = connection.execute(
            "INSERT INTO channel_reaction_configs(channel_url,reactions,enabled,chat_id) "
            "VALUES('https://max.ru/test-channel', '[]', 0, -232)",
        ).lastrowid
        connection.execute(
            "INSERT INTO channel_subscriptions(account_id,config_id,status,joined_at_ms) VALUES(?,?,'subscribed',1)",
            (account_id, config_id),
        )
    return SimpleNamespace(account_id=account_id, config_id=config_id)


def test_owner_reconciles_channel_reaction_with_keyboard(page: Page, local_app, channel_subscription):
    page.set_viewport_size({"width": 390, "height": 900})
    post_id = 9_007_199_254_740_993
    published_at_ms = int(datetime(2026, 11, 25, 10, 30, tzinfo=timezone.utc).timestamp() * 1000)
    with closing(connect(local_app.app.state.database)) as connection:
        operation_id = connection.execute(
            "INSERT INTO channel_reaction_operations(config_id,account_id,chat_id,post_id,published_at_ms,status,emoji) "
            "VALUES(?,?,-232,?,?,'unknown','🔥')",
            (channel_subscription.config_id, channel_subscription.account_id, post_id, published_at_ms),
        ).lastrowid
        connection.execute(
            "UPDATE channel_reaction_configs SET retired_at_ms=? WHERE id=?",
            (published_at_ms + 1, channel_subscription.config_id),
        )
        connection.execute(
            "INSERT INTO channel_reaction_configs(channel_url,reactions,enabled) "
            "VALUES('https://max.ru/new-test-channel', '[]', 0)"
        )
    login(page, local_app)
    panel = page.get_by_role("region", name="Канал и реакции")
    review = panel.get_by_text(f"Аккаунт {channel_subscription.account_id} · канал -232 · пост {post_id} · 🔥")
    expect(review).to_be_visible()
    expect(panel.get_by_label("Ссылка на публичный канал MAX")).to_have_value("https://max.ru/new-test-channel")
    old_channel = panel.get_by_role("link", name="Открыть канал в MAX")
    expect(old_channel).to_have_attribute("href", "https://max.ru/test-channel")
    expect(old_channel).to_have_attribute("rel", "noopener noreferrer")
    published_at = panel.locator(f'[data-review-id="{operation_id}"] time')
    expect(published_at).to_have_attribute("datetime", "2026-11-25T10:30:00.000Z")
    expect(published_at).to_contain_text("13:30")
    assert page_has_no_overflow(page)
    panel.get_by_role("button", name="Реакция есть").press("Enter")
    expect(page.locator("#notice")).to_have_text("Результат сверки сохранён")
    expect(review).to_have_count(0)
    with closing(connect(local_app.app.state.database)) as connection:
        row = connection.execute("SELECT status,emoji FROM channel_reaction_operations WHERE id=?", (operation_id,)).fetchone()
        assert tuple(row) == ("confirmed", "🔥")


def test_owner_sees_channel_subscription_error_separately_from_group_status(page: Page, local_app, channel_subscription):
    with closing(connect(local_app.app.state.database)) as connection:
        connection.execute(
            "UPDATE channel_subscriptions SET status='failed',error_code='ip_assignment_unavailable' WHERE account_id=?",
            (channel_subscription.account_id,),
        )
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_role("button", name="Номера", exact=True).press("Enter")
    row = page.locator(".account-row").filter(has_text="Иван Тестовый")
    expect(row).to_contain_text("подключён · авторизован")
    expect(row).to_contain_text("Канал: ошибка подписки")
    expect(row).to_contain_text("Назначенный IP недоступен.")


def test_guest_connect_survives_reload_and_verifies_membership(page: Page, browser, local_app):
    page.set_viewport_size({"width": 390, "height": 844})
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Тестовая группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/browser-test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    expect(page.get_by_role("button", name="Проверить назначение")).to_be_disabled()
    invite = page.locator(".invite-link a")
    expect(invite).to_be_visible()

    guest = browser.new_page(viewport={"width": 390, "height": 844})
    guest.goto(invite.get_attribute("href"))
    guest.get_by_label("ФИО").fill("Тестовый пользователь")
    guest.get_by_label("Телефон").fill("+79990000000")
    guest.get_by_role("button", name="Начать подключение").click()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    expect(guest.locator("#code-hint")).to_contain_text("не подтверждает доставку SMS")
    assert page_has_no_overflow(guest)
    stored = guest.evaluate("({count: sessionStorage.length, values: Object.values(sessionStorage)})")
    assert stored["count"] == 1
    assert len(stored["values"][0]) >= 20

    guest.reload()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    guest.get_by_label("Код").fill("123456")
    guest.get_by_role("button", name="Проверить код").click()
    assert page_has_no_overflow(guest)
    stored = guest.evaluate("Object.values(sessionStorage).join(' ')")
    assert "123456" not in stored
    expect(guest.locator("#flow")).to_contain_text("Номер подключён", timeout=5000)
    assert local_app.code_requests == [
        ("+79990000000", "62.109.20.186")
    ]
    assert local_app.joined_requests == [("+79990000000", "https://max.ru/join/browser-test")]

    connection = connect(local_app.app.state.database)
    try:
        assert connection.execute("SELECT status FROM accounts WHERE phone='+79990000000'").fetchone()[0] == "active"
        assert connection.execute("SELECT state FROM onboarding_sessions").fetchone()[0] == "completed"
        account_id = connection.execute("SELECT id FROM accounts WHERE phone='+79990000000'").fetchone()[0]
        assert (local_app.app.state.data_dir / "sessions" / f"account-{account_id}.session.enc").exists()
    finally:
        connection.close()


def test_guest_2fa_retries_wrong_password_without_requesting_a_new_otp(page: Page, browser, local_app):
    local_app.auth_error["value"] = "password_challenge"
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Двухфакторная группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/two-factor-test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    guest = browser.new_page()
    guest.goto(page.locator(".invite-link a").get_attribute("href"))
    guest.get_by_label("ФИО").fill("Тестовый пользователь")
    guest.get_by_label("Телефон").fill("+79990000000")
    guest.get_by_role("button", name="Начать подключение").click()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    guest.get_by_label("Код").fill("123456")
    guest.get_by_role("button", name="Проверить код").click()

    expect(guest.get_by_role("heading", name="Облачный пароль MAX")).to_be_visible()
    guest.get_by_label("Пароль").fill("incorrect-two-factor")
    guest.get_by_role("button", name="Продолжить").click()
    session_id = guest.evaluate("Object.values(sessionStorage)[0]")
    flow = local_app.app.state.onboarding_flows[session_id]["flow"]
    deadline = time.monotonic() + 5
    while (not local_app.password_attempts or flow.waiting_for != "password") and time.monotonic() < deadline:
        time.sleep(0.01)
    assert local_app.password_attempts == [False]
    assert flow.waiting_for == "password"
    expect(guest.locator("#password-hint")).to_contain_text("не принял предыдущий облачный пароль", timeout=5000)
    guest.get_by_label("Пароль").fill("correct-two-factor")
    guest.get_by_role("button", name="Продолжить").click()
    expect(guest.locator("#flow")).to_contain_text("Номер подключён", timeout=5000)

    assert len(local_app.code_requests) == 1
    assert local_app.password_attempts == [False, True]
    with closing(connect(local_app.app.state.database)) as connection:
        assert connection.execute("SELECT count(*) FROM cloud_password_failures").fetchone()[0] == 0


def test_guest_is_locked_after_two_rejected_cloud_passwords(page: Page, browser, local_app):
    local_app.auth_error["value"] = "password_challenge"
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Двухфакторная группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/password-lockout")
    page.get_by_role("button", name="Добавить", exact=True).click()
    invite = page.locator(".invite-link a").get_attribute("href")
    guest = browser.new_page(viewport={"width": 390, "height": 844})

    def start(phone):
        guest.get_by_label("ФИО").fill("Тестовый пользователь")
        guest.get_by_label("Телефон").fill(phone)
        guest.get_by_role("button", name="Начать подключение").click()

    guest.goto(invite)
    start("+79990000000")
    guest.get_by_label("Код").fill("123456")
    guest.get_by_role("button", name="Проверить код").click()
    guest.get_by_label("Пароль").fill("first-wrong-password")
    guest.get_by_label("Пароль").press("Enter")
    expect(guest.locator("#password-hint")).to_contain_text("не принял предыдущий облачный пароль")
    guest.get_by_label("Пароль").fill("second-wrong-password")
    guest.get_by_label("Пароль").press("Enter")
    expect(guest.locator("#flow")).to_contain_text("заблокировано на 24 часа")
    expect(guest.get_by_role("button", name="Повторить подключение")).to_have_count(0)
    assert page_has_no_overflow(guest)

    guest.reload()
    start("8 (999) 000-00-00")
    expect(guest.locator("#start-error")).to_contain_text("заблокировано на 24 часа")
    assert local_app.code_requests == [("+79990000000", "62.109.20.186")]
    assert local_app.password_attempts == [False, False]


def test_guest_can_cancel_an_authorization_attempt(page: Page, browser, local_app):
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Тестовая группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/cancel-test")
    page.get_by_role("button", name="Добавить", exact=True).click()

    guest = browser.new_page()
    guest.goto(page.locator(".invite-link a").get_attribute("href"))
    guest.get_by_label("ФИО").fill("Тестовый пользователь")
    guest.get_by_label("Телефон").fill("+79990000000")
    guest.get_by_role("button", name="Начать подключение").click()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    guest.get_by_role("button", name="Отменить подключение").click()
    expect(guest.get_by_role("button", name="Повторить подключение")).to_be_visible()

    connection = connect(local_app.app.state.database)
    try:
        assert connection.execute("SELECT state FROM onboarding_sessions").fetchone()[0] == "cancelled"
        assert guest.evaluate("sessionStorage.length") == 0
    finally:
        connection.close()


def test_no2fa_after_otp_cleans_unverified_account_without_automatic_code_retry(page: Page, browser, local_app):
    local_app.auth_error["value"] = "error.profile.active.session.no2fa"
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Тестовая группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/no2fa-test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    guest = browser.new_page(viewport={"width": 390, "height": 844})
    guest.goto(page.locator(".invite-link a").get_attribute("href"))
    guest.get_by_label("ФИО").fill("Тестовый пользователь")
    guest.get_by_label("Телефон").fill("+79990000000")
    guest.get_by_role("button", name="Начать подключение").click()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    guest.get_by_label("Код").fill("123456")
    guest.get_by_role("button", name="Проверить код").click()
    expect(guest.locator("#flow")).to_contain_text("«Настройки» → «Безопасность» → «Пароль для входа»", timeout=5000)
    expect(guest.locator("#flow .error")).to_contain_text("«Установить пароль»")
    expect(guest.locator("#flow .error")).to_contain_text("«Повторить подключение»")
    assert page_has_no_overflow(guest)
    guest.get_by_role("button", name="Повторить подключение").click()
    expect(guest.get_by_role("button", name="Начать подключение")).to_be_visible()
    assert len(local_app.code_requests) == 1
    connection = connect(local_app.app.state.database)
    try:
        account = connection.execute("SELECT id,lifecycle,phone FROM accounts WHERE full_name=''").fetchone()
        assert account["lifecycle"] == "deleted"
        assert account["phone"] == f"deleted:{account['id']}"
        assert connection.execute("SELECT COUNT(*) FROM ip_assignments WHERE account_id=?", (account["id"],)).fetchone()[0] == 0
        assert connection.execute("SELECT error_code FROM onboarding_sessions").fetchone()[0] == "max_password_required_on_active_session"
        assert connection.execute("SELECT phone,full_name FROM onboarding_sessions").fetchone()[:] == (None, None)
    finally:
        connection.close()

    page.get_by_role("button", name="Журнал").press("Enter")
    expect(page.get_by_role("columnheader", name="Телефон")).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    failure = page.get_by_role("row").filter(has_text="MAX требует пароль для входа при активной сессии")
    failure.scroll_into_view_if_needed()
    expect(failure.get_by_role("cell").filter(has_text="+79990000000")).to_be_in_viewport()
    expect(failure.locator(".log-details")).to_be_in_viewport()
    expect(failure).to_contain_text("ответ получен")
    assert page_has_no_overflow(page)
    page.get_by_role("button", name="Выйти").click()
    expect(page.locator("#view")).to_be_empty()
    expect(page.get_by_role("heading", name="Вход")).to_be_visible()


def test_expired_attempt_releases_account_lock_for_new_start(page: Page, browser, local_app):
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Тестовая группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/expiry-test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    guest = browser.new_page()
    guest.goto(page.locator(".invite-link a").get_attribute("href"))
    guest.get_by_label("ФИО").fill("Тестовый пользователь")
    guest.get_by_label("Телефон").fill("89990000000")
    guest.get_by_role("button", name="Начать подключение").click()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    guest.close()
    connection = connect(local_app.app.state.database)
    old_account_id = connection.execute("SELECT account_id FROM onboarding_sessions").fetchone()[0]
    connection.execute("UPDATE onboarding_sessions SET expires_at='2000-01-01T00:00:00+00:00' WHERE state='waiting_code'")
    connection.close()
    second = browser.new_page()
    second.goto(page.locator(".invite-link a").get_attribute("href"))
    second.get_by_label("ФИО").fill("Тестовый пользователь")
    second.get_by_label("Телефон").fill("+79990000000")
    second.get_by_role("button", name="Начать подключение").click()
    expect(second.get_by_role("heading", name="Введите код MAX")).to_be_visible(timeout=5000)
    assert len(local_app.code_requests) == 2
    connection = connect(local_app.app.state.database)
    try:
        new_account_id = connection.execute(
            "SELECT account_id FROM onboarding_sessions WHERE id=(SELECT id FROM onboarding_sessions ORDER BY created_at DESC LIMIT 1)",
        ).fetchone()[0]
        assert new_account_id != old_account_id
        assert connection.execute("SELECT lifecycle FROM accounts WHERE id=?", (old_account_id,)).fetchone()[0] == "deleted"
        assert connection.execute("SELECT COUNT(*) FROM ip_assignments WHERE account_id=?", (old_account_id,)).fetchone()[0] == 0
    finally:
        connection.close()


def test_failed_auto_join_keeps_session_for_manual_membership_check(page: Page, browser, local_app):
    phone = "+79990000000"
    local_app.join_should_fail.add(phone)
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Тестовая группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/manual-test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    guest = browser.new_page(viewport={"width": 390, "height": 844})
    guest.goto(page.locator(".invite-link a").get_attribute("href"))
    guest.get_by_label("ФИО").fill("Тестовый пользователь")
    guest.get_by_label("Телефон").fill("89990000000")
    guest.get_by_role("button", name="Начать подключение").click()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    guest.get_by_label("Код").fill("123456")
    guest.get_by_role("button", name="Проверить код").click()
    expect(guest.get_by_role("button", name="Проверить вступление")).to_be_visible()
    expect(guest.get_by_role("button", name="Отменить подключение")).to_have_count(0)
    connection = connect(local_app.app.state.database)
    try:
        account = connection.execute(
            "SELECT id,status,auth_state,ever_authenticated FROM accounts WHERE phone=?", (phone,),
        ).fetchone()
        assert account["status"] == "needs_membership"
        assert account["auth_state"] == "authenticated" and account["ever_authenticated"] == 1
        attempt = connection.execute(
            "SELECT state,phone,full_name FROM onboarding_sessions WHERE account_id=?", (account["id"],),
        ).fetchone()
        assert tuple(attempt) == ("waiting_membership", phone, "Тестовый пользователь")
    finally:
        connection.close()
    local_app.memberships.add(phone)
    guest.get_by_role("button", name="Проверить вступление").click()
    expect(guest.locator("#flow")).to_contain_text("Номер подключён")
    connection = connect(local_app.app.state.database)
    try:
        attempt = connection.execute(
            "SELECT state,phone,full_name FROM onboarding_sessions WHERE account_id=?", (account["id"],),
        ).fetchone()
        assert tuple(attempt) == ("completed", None, None)
    finally:
        connection.close()


def test_invalid_group_link_preserves_login_for_owner_repair(page: Page, browser, local_app):
    phone = "+79990000000"
    local_app.resolve_should_fail.add(phone)
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Тестовая группа")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/invalid-test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    guest = browser.new_page()
    guest.goto(page.locator(".invite-link a").get_attribute("href"))
    guest.get_by_label("ФИО").fill("Тестовый пользователь")
    guest.get_by_label("Телефон").fill("89990000000")
    guest.get_by_role("button", name="Начать подключение").click()
    expect(guest.get_by_role("heading", name="Введите код MAX")).to_be_visible()
    guest.get_by_label("Код").fill("123456")
    guest.get_by_role("button", name="Проверить код").click()
    expect(guest.get_by_role("button", name="Проверить вступление")).to_be_visible()
    connection = connect(local_app.app.state.database)
    try:
        account = connection.execute("SELECT id,status FROM accounts WHERE phone=?", (phone,)).fetchone()
        assert account["status"] == "needs_membership"
        assert (local_app.app.state.data_dir / "sessions" / f"account-{account['id']}.session.enc").exists()
    finally:
        connection.close()


@pytest.mark.parametrize("width", [390, 768, 1440])
def test_owner_deletes_account_and_sessions_with_keyboard_confirmation(page: Page, local_app, width):
    page.set_viewport_size({"width": width, "height": 900})
    login(page, local_app)
    page.get_by_role("button", name="Группы, номера и IP").click()
    page.get_by_label("Название", exact=True).fill("Очистка аккаунта")
    page.get_by_label("Ссылка MAX").fill("https://max.ru/join/delete-test")
    page.get_by_role("button", name="Добавить", exact=True).click()
    expect(page.locator("#group-list")).to_contain_text("Очистка аккаунта")
    connection = connect(local_app.app.state.database)
    try:
        group = connection.execute("SELECT id FROM groups ORDER BY id DESC LIMIT 1").fetchone()
        account_id = connection.execute(
            "INSERT INTO accounts(group_id,phone,full_name,status) VALUES(?, '+79990000123','Тестовый аккаунт','pending')",
            (group["id"],),
        ).lastrowid
    finally:
        connection.close()
    page.get_by_role("button", name="Номера", exact=True).click()
    delete = page.get_by_role("button", name="Удалить номер и сессию")
    expect(delete).to_be_visible()
    assert page_has_no_overflow(page)
    page.on("dialog", lambda dialog: dialog.accept())
    delete.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#notice")).to_have_text("Номер и сессии удалены")
    expect(page.locator(f'[data-account-delete="{account_id}"]')).to_have_count(0)
    assert page_has_no_overflow(page)


def page_has_no_overflow(page):
    return page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
