import hashlib
import re
import sqlite3
import struct
import zlib
from base64 import b64decode
from contextlib import closing
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from gallery.app import create_app
from gallery.cli import GalleryCLI


API = "/api/v1"
LIMIT = 10 * 1024 * 1024
PASSWORD = "учебныйПароль123"


@pytest.fixture
def gallery(tmp_path):
    database = tmp_path / "gallery.sqlite3"
    storage = tmp_path / "images"
    with TestClient(create_app(database, storage)) as client:
        yield client, database, storage


def account(client, name="alice"):
    credentials = {"username": name, "password": PASSWORD}
    response = client.post(API + "/auth/register", json=credentials)
    assert response.status_code == 201
    user_id = response.json()["id"]
    response = client.post(API + "/auth/login", json=credentials)
    assert response.status_code == 200
    assert response.json()["userId"] == user_id
    return response.json()


def signed_request(client, method, path, session, **options):
    request = client.build_request(method, API + path, **options)
    body = b""
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        body = request.read()
    parts = [method.encode(), request.url.path.encode(), request.url.query, body]
    data = b"\n".join(parts) + session["token"].encode()
    request.headers["Authorization"] = hashlib.sha256(data).hexdigest()
    request.headers["X-User-Id"] = str(session["userId"])
    return request


def send(client, method, path, session, **options):
    request = signed_request(client, method, path, session, **options)
    return client.send(request)


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(size=None):
    signature = b"\x89PNG\r\n\x1a\n"
    header = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    pixels = chunk(b"IDAT", zlib.compress(b"\x00\x28\x70\xb4"))
    end = chunk(b"IEND", b"")
    if size is None:
        return signature + header + pixels + end
    padding = size - len(signature + header + pixels + end) - 12
    text = b"Comment\x00" + b"x" * (padding - 8)
    return signature + header + chunk(b"tEXt", text) + pixels + end


def upload(client, session, title="Лес", data=None, name="photo.png", mime="image/png"):
    if data is None:
        data = png()
    return send(client, "POST", "/images", session,
                data={"title": title, "description": "Снимок"},
                files={"file": (name, data, mime)})


def add_photo(client, session, title="Лес"):
    response = upload(client, session, title)
    assert response.status_code == 201
    return response.json()["id"]


def test_registration_and_argon2id(gallery):
    client, database, _ = gallery
    alice = account(client)
    bob = account(client, "bob")
    assert re.fullmatch(r"[A-F0-9]{64}", alice["token"])
    assert alice["userId"] != bob["userId"]
    with closing(sqlite3.connect(database)) as connection:
        hashes = connection.execute("SELECT password_hash FROM users ORDER BY id").fetchall()
    assert hashes[0][0].startswith("$argon2id$")
    assert hashes[1][0].startswith("$argon2id$")
    assert hashes[0] != hashes[1]
    assert client.post(API + "/auth/register", json={
        "username": "alice", "password": PASSWORD,
    }).status_code == 409
    assert client.post(API + "/auth/register", json={
        "username": "a", "password": PASSWORD,
    }).status_code == 422
    assert client.post(API + "/auth/register", json={
        "username": "charlie", "password": "short",
    }).status_code == 422


def test_failed_login_has_same_message(gallery):
    client, _, _ = gallery
    alice = account(client)
    errors = []
    for name in ("alice", "unknown"):
        response = client.post(API + "/auth/login", json={"username": name, "password": "wrong"})
        assert response.status_code == 401
        errors.append(response.json())
    assert errors[0] == errors[1]
    response = send(client, "GET", "/history?action=login&result=rejected", alice)
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["client_ip"]


def test_password_change_keeps_session(gallery):
    client, _, _ = gallery
    alice = account(client)
    data = {"current_password": "wrong", "new_password": "newpass123"}
    assert send(client, "PATCH", "/users/me/password", alice, json=data).status_code == 400
    data["current_password"] = PASSWORD
    assert send(client, "PATCH", "/users/me/password", alice, json=data).status_code == 204
    assert send(client, "GET", "/history", alice).status_code == 200
    for secret, status in ((PASSWORD, 401), ("newpass123", 200)):
        response = client.post(API + "/auth/login", json={"username": "alice", "password": secret})
        assert response.status_code == status


def test_session_rotation_logout_and_restart(gallery):
    client, database, storage = gallery
    first = account(client)
    with TestClient(create_app(database, storage)) as restarted:
        assert send(restarted, "GET", "/images", first).status_code == 200
        response = restarted.post(API + "/auth/login", json={"username": "alice", "password": PASSWORD})
        second = response.json()
        assert second["token"] != first["token"]
        assert send(client, "GET", "/images", first).status_code == 401
        assert send(restarted, "POST", "/auth/logout", second).status_code == 204
        assert send(restarted, "GET", "/images", second).status_code == 401


def test_all_protected_routes_require_signature(gallery):
    client, _, _ = gallery
    alice = account(client)
    routes = [
        ("POST", "/auth/logout"), ("PATCH", "/users/me/password"),
        ("GET", "/history"), ("DELETE", "/history"),
        ("POST", "/images"), ("GET", "/images"),
        ("GET", "/images/1"), ("PATCH", "/images/1"), ("DELETE", "/images/1"),
    ]
    for method, path in routes:
        response = client.request(method, API + path, headers={"X-User-Id": str(alice["userId"])})
        assert response.status_code == 401


def test_signature_includes_method_path_query_and_bytes(gallery):
    client, _, _ = gallery
    alice = account(client)
    request = signed_request(client, "GET", "/images?page=1&search=%D0%9B", alice)
    assert client.send(request).status_code == 200
    variants = [
        ("GET", "/images?search=%D0%9B&page=1"),
        ("GET", "/history?page=1&search=%D0%9B"),
        ("POST", "/images?page=1&search=%D0%9B"),
    ]
    for method, path in variants:
        assert client.request(method, API + path, headers=request.headers).status_code == 401

    request = signed_request(client, "POST", "/images", alice,
                             data={"title": "Снимок"},
                             files={"file": ("file.png", png(), "image/png")})
    changed = request.content.replace(b"image/png", b"image/jpg")
    assert changed != request.content
    assert client.post(API + "/images", headers=request.headers, content=changed).status_code == 401
    assert client.send(request).status_code == 201


def test_upload_size_boundary(gallery):
    client, _, storage = gallery
    alice = account(client)
    accepted = upload(client, alice, data=png(LIMIT))
    assert accepted.status_code == 201
    assert accepted.json()["size_bytes"] == LIMIT
    rejected = upload(client, alice, data=png(LIMIT + 1))
    assert rejected.status_code == 413
    assert len(list(storage.iterdir())) == 1


def test_reject_bad_uploads(gallery):
    client, _, storage = gallery
    alice = account(client)
    cases = [
        ("file.gif", "image/gif", png()), ("file.jpg", "image/png", png()),
        ("file.png", "image/png", b"not a png"),
    ]
    for name, mime, binary in cases:
        assert upload(client, alice, name=name, mime=mime, data=binary).status_code == 415
    response = send(client, "POST", "/images", alice,
                    files={"file": ("file.png", png(), "image/png")})
    assert response.status_code == 422
    response = send(client, "POST", "/images", alice, files={"title": (None, "Лес")})
    assert response.status_code == 422
    assert not list(storage.iterdir())


def test_upload_preserves_bytes_and_uses_unique_names(gallery):
    client, _, storage = gallery
    session = account(client)
    first = upload(client, session, name="../photo.PNG")
    second = upload(client, session, name="../photo.PNG")
    assert first.status_code == second.status_code == 201
    assert first.json()["original_name"] == "photo.PNG"
    assert first.json()["sha256"] == hashlib.sha256(png()).hexdigest()
    names = sorted(path.name for path in storage.iterdir())
    assert len(names) == 2
    for name in names:
        assert re.fullmatch(r"[0-9a-f]{32}\.png", name)
    response = send(client, "GET", f"/images/{first.json()['id']}", session)
    assert response.headers["content-type"] == "image/png"
    assert response.content == png()


def test_jpeg_is_returned_unchanged(gallery):
    client, _, _ = gallery
    alice = account(client)
    photo = b64decode(
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a"
        "HBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIy"
        "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAEAAQDASIA"
        "AhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAb/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFAEB"
        "AAAAAAAAAAAAAAAAAAAABf/EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/AJcA+Bf/"
        "2Q=="
    )
    response = upload(client, alice, data=photo, name="photo.jpeg", mime="image/jpeg")
    assert response.status_code == 201
    image_id = response.json()["id"]
    content = send(client, "GET", f"/images/{image_id}", alice)
    assert content.headers["content-type"] == "image/jpeg"
    assert content.content == photo


def test_images_filters_sorting_and_pagination(gallery):
    client, database, _ = gallery
    alice = account(client)
    older = add_photo(client, alice, "Лес 01")
    later = add_photo(client, alice, "Лес 02")
    add_photo(client, alice, "Море")

    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute("UPDATE images SET created_at=? WHERE id=?",
                               ("2026-10-01T10:00:00+00:00", older))
            connection.execute("UPDATE images SET created_at=? WHERE id=?",
                               ("2026-10-02T10:00:00+00:00", later))

    params = {"search": "Лес", "date_from": "2026-10-01", "date_to": "2026-10-02",
              "sort": "title", "order": "asc", "page_size": 1}
    for page, expected in ((1, [older]), (2, [later]), (3, [])):
        params["page"] = page
        result = send(client, "GET", "/images", alice, params=params).json()
        assert result["total"] == 2
        assert result["page"] == page
        assert [row["id"] for row in result["items"]] == expected
    for sort in ("created_at", "title"):
        for order, expected in (("asc", [older, later]), ("desc", [later, older])):
            params.update({"sort": sort, "order": order, "page": 1, "page_size": 10})
            result = send(client, "GET", "/images", alice, params=params).json()
            assert [row["id"] for row in result["items"]] == expected
    assert send(client, "GET", "/images?sort=bad", alice).status_code == 422


def test_partial_edit_and_delete(gallery):
    client, _, storage = gallery
    alice = account(client)
    item = add_photo(client, alice)
    path = f"/images/{item}"
    title = send(client, "PATCH", path, alice, json={"title": "Сосны"})
    assert title.status_code == 200
    assert title.json()["title"] == "Сосны"
    assert title.json()["description"] == "Снимок"
    description = send(client, "PATCH", path, alice, json={"description": ""})
    assert description.json()["title"] == "Сосны"
    assert description.json()["description"] == ""
    assert send(client, "PATCH", path, alice, json={}).status_code == 422
    assert send(client, "GET", path, alice).content == png()
    assert send(client, "DELETE", path, alice).status_code == 204
    assert not list(storage.iterdir())
    assert send(client, "GET", path, alice).status_code == 404
    response = send(client, "GET", "/history?action=delete_image&result=success", alice)
    assert response.json()["items"][0]["object_id"] == item


def test_foreign_image_and_history_are_private(gallery):
    client, _, _ = gallery
    alice = account(client)
    bob = account(client, "bob")
    photo = add_photo(client, alice)
    assert send(client, "GET", "/images", bob).json()["total"] == 0
    for method in ("GET", "PATCH", "DELETE"):
        options = {}
        if method == "PATCH":
            options["json"] = {"title": "Чужая правка"}
        foreign = send(client, method, f"/images/{photo}", bob, **options)
        missing = send(client, method, "/images/999999", bob, **options)
        assert foreign.status_code == missing.status_code == 404
        assert foreign.json() == missing.json()
    assert send(client, "GET", "/images", alice).json()["items"][0]["title"] == "Лес"
    assert send(client, "DELETE", "/history", bob).status_code == 200
    result = send(client, "GET", "/history?action=upload_image", alice).json()
    assert result["total"] == 1


def test_history_filter_cutoff_pages_and_clear(gallery):
    client, database, _ = gallery
    alice = account(client)
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            for day in (1, 2, 3):
                connection.execute(
                    """INSERT INTO action_history
                       (user_id, action, object_type, result, created_at)
                       VALUES (?, 'list_images', 'image', 'success', ?)""",
                    (alice["userId"], f"2000-01-0{day}T00:00:00+00:00"),
                )
    params = {"action": "list_images", "result": "success",
              "before": "2000-01-03T03:00:00+03:00", "page_size": 1}
    for page, day in ((1, 2), (2, 1)):
        params["page"] = page
        result = send(client, "GET", "/history", alice, params=params).json()
        assert result["total"] == 2
        assert result["items"][0]["created_at"].startswith(f"2000-01-0{day}")
    response = send(client, "DELETE", "/history", alice, params={"before": params["before"]})
    assert response.json()["deleted"] == 2
    result = send(client, "GET", "/history?action=list_images", alice).json()
    assert result["items"][0]["created_at"].startswith("2000-01-03")
    assert send(client, "DELETE", "/history?before=2000-01-01T00:00:00", alice).status_code == 422
    assert send(client, "DELETE", "/history", alice).status_code == 200
    result = send(client, "GET", "/history", alice).json()
    assert result["total"] == 1
    assert result["items"][0]["action"] == "delete_history"
    for secret in (PASSWORD, alice["token"]):
        assert secret not in str(result)


def test_failed_upload_rolls_back_disk_and_database(gallery):
    client, database, storage = gallery
    alice = account(client)
    with closing(sqlite3.connect(database)) as connection:
        connection.executescript("""
            CREATE TRIGGER reject_upload BEFORE INSERT ON action_history
            WHEN NEW.action = 'upload_image' AND NEW.result = 'success'
            BEGIN SELECT RAISE(ABORT, 'internal test fault'); END;
        """)
    result = upload(client, alice)
    assert result.status_code == 500
    assert "internal test fault" not in result.text
    assert str(storage) not in result.text
    assert not list(storage.iterdir())
    assert send(client, "GET", "/images", alice).json()["total"] == 0
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("DROP TRIGGER reject_upload")
    assert upload(client, alice).status_code == 201


def test_failed_disk_write_does_not_leave_metadata(gallery, monkeypatch):
    client, _, storage = gallery
    alice = account(client)
    real_write = Path.write_bytes

    def fail_write(path, data):
        if path.parent.name.startswith(".upload-"):
            real_write(path, data[:5])
            raise OSError("test write error")
        return real_write(path, data)

    with monkeypatch.context() as change:
        change.setattr(Path, "write_bytes", fail_write)
        assert upload(client, alice).status_code == 500
    assert not list(storage.iterdir())
    assert send(client, "GET", "/images", alice).json()["total"] == 0


def test_failed_file_delete_preserves_file_and_metadata(gallery, monkeypatch):
    client, _, storage = gallery
    alice = account(client)
    item = add_photo(client, alice)
    filename = next(storage.iterdir())
    real_unlink = Path.unlink

    def fail_delete(path, *args, **kwargs):
        if path == filename:
            raise OSError("test delete error")
        return real_unlink(path, *args, **kwargs)

    path = f"/images/{item}"
    with monkeypatch.context() as change:
        change.setattr(Path, "unlink", fail_delete)
        assert send(client, "DELETE", path, alice).status_code == 500
    assert filename.read_bytes() == png()
    assert send(client, "GET", path, alice).status_code == 200
    result = send(client, "GET", "/history?action=delete_image&result=success", alice)
    assert result.json()["total"] == 0
    assert send(client, "DELETE", path, alice).status_code == 204


def test_failed_delete_commit_restores_original(gallery):
    client, database, storage = gallery
    alice = account(client)
    item = add_photo(client, alice)
    with closing(sqlite3.connect(database)) as connection:
        connection.executescript("""
            CREATE TABLE test_ref (
                user_id INTEGER REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED
            );
            CREATE TRIGGER reject_delete AFTER DELETE ON images
            BEGIN INSERT INTO test_ref VALUES (-1); END;
        """)
    path = f"/images/{item}"
    assert send(client, "DELETE", path, alice).status_code == 500
    assert len(list(storage.iterdir())) == 1
    assert send(client, "GET", path, alice).content == png()
    result = send(client, "GET", "/history?action=delete_image&result=success", alice)
    assert result.json()["total"] == 0


def test_restart_recovers_interrupted_removal(gallery):
    client, database, storage = gallery
    alice = account(client)
    item = add_photo(client, alice)
    filename = next(storage.iterdir())
    pending = storage / (".delete-" + filename.name)
    pending.mkdir()
    filename.replace(pending / "image")
    with TestClient(create_app(database, storage)) as restarted:
        response = send(restarted, "GET", f"/images/{item}", alice)
        assert response.content == png()
    assert filename.exists()
    assert not pending.exists()


def test_legacy_schema_keeps_existing_gallery(gallery):
    client, database, storage = gallery
    alice = account(client)
    item = add_photo(client, alice)
    with closing(sqlite3.connect(database)) as connection:
        connection.executescript("""
            ALTER TABLE users DROP COLUMN session_token;
            CREATE TABLE sessions (session_hash TEXT PRIMARY KEY, user_id INTEGER);
        """)
        with connection:
            connection.execute("INSERT INTO sessions VALUES ('legacy', ?)", (alice["userId"],))

    with TestClient(create_app(database, storage)) as restarted:
        assert send(restarted, "GET", "/images", alice).status_code == 401
        result = restarted.post(API + "/auth/login", json={"username": "alice", "password": PASSWORD})
        assert result.status_code == 200
        response = send(restarted, "GET", f"/images/{item}", result.json())
        assert response.content == png()


def test_invalid_json_and_path_have_clean_errors(gallery):
    client, _, _ = gallery
    alice = account(client)
    result = send(client, "PATCH", "/users/me/password", alice, content=b"{")
    assert result.status_code == 422
    assert isinstance(result.json()["detail"], str)
    result = send(client, "GET", "/images/not-a-number", alice)
    assert result.status_code == 422


def test_cli_image_workflow(gallery, tmp_path, monkeypatch, capsys):
    client, _, _ = gallery
    path = tmp_path / "upload.png"
    output = tmp_path / "download.png"
    path.write_bytes(png())
    answers = iter([
        "2", "alice", "1", "alice",
        "7", str(path), "Фото", "Описание",
        "8", "1", "Сосны", "0",
        "1", "Сосны", "", "", "", "",
        "2", "1", str(output),
        "9", "1", "нет", "9", "1", "да",
        "6", "0",
    ])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    monkeypatch.setattr("getpass.getpass", lambda prompt: PASSWORD)
    GalleryCLI(client).run()
    text = capsys.readouterr().out
    for message in ("Аккаунт создан", "Вход выполнен", "Изображение загружено",
                    "Метаданные изменены", "Сосны", "Удаление отменено",
                    "Изображение удалено", "Вы вышли"):
        assert message in text
    assert output.read_bytes() == png()


def test_cli_timeout_and_retry(monkeypatch, capsys):
    attempts = 0

    def server(request):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ReadTimeout("test timeout")
        return httpx.Response(200, json={"token": "token", "userId": 1})

    answers = iter(("1", "alice", "1", "alice", "0"))
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    monkeypatch.setattr("getpass.getpass", lambda prompt: PASSWORD)
    with httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(server)) as client:
        GalleryCLI(client).run()
    text = capsys.readouterr().out
    assert "Сервер не ответил за 30 секунд" in text
    assert "Вход выполнен" in text
