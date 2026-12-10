import hashlib
import logging
import os
import secrets
import shutil
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Path as PathParam, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from python_multipart.exceptions import MultipartParseError
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request as FormRequest

from .auth import (
    MAX_ID, USERNAME, auth_error, check_current_session, check_password, get_db,
    password_hasher, require_session, signed_body, verify_password,
)
from .database import connect, page_of, prepare_database, transaction, utc_now, write_history
from .storage import (
    MAX_IMAGE_SIZE, SIGNATURES, discard_pending, image_mime, image_path, new_filename,
    original_filename, recover_pending,
)


API = "/api/v1"
IMAGE_COLUMNS = """id, original_name, title, description, mime_type,
                   size_bytes, sha256, created_at, updated_at"""
HISTORY_COLUMNS = "id, action, object_type, object_id, result, created_at, client_ip"
ACTION_TYPES = {
    "logout": "user", "change_password": "user",
    "list_images": "image", "get_image": "image", "upload_image": "image",
    "edit_image": "image", "remove_image": "image",
    "list_history": "history", "delete_history": "history",
}
ACTION_NAMES = {"get_image": "view_image", "remove_image": "delete_image",
                "list_history": "view_history"}
logger = logging.getLogger(__name__)


class Credentials(BaseModel):
    username: str
    password: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class ImageChange(BaseModel):
    title: str | None = None
    description: str | None = None


def title_text(value):
    title = value.strip()
    if not title:
        raise HTTPException(422, "Укажите название изображения")
    return title


def utc_cutoff(value):
    if value.tzinfo is None or value.utcoffset() is None:
        raise HTTPException(422, "Укажите часовой пояс для даты и времени")
    return value.astimezone(timezone.utc).isoformat()


def reject(message):
    return HTTPException(404, message)


def client_ip(request):
    if request.client:
        return request.client.host
    return None


def record(connection, request, user_id, action, object_type, object_id=None, result="success"):
    write_history(connection, user_id, action, object_type, object_id, result, client_ip(request))


def record_rejection(request):
    user_id = getattr(request.state, "user_id", None)
    if user_id is None:
        return
    endpoint = request.scope.get("endpoint")
    name = getattr(endpoint, "__name__", "")
    if name not in ACTION_TYPES:
        return

    object_id = None
    identifier = str(request.path_params.get("image_id", ""))
    if identifier.isascii() and identifier.isdecimal() and len(identifier) <= 19:
        value = int(identifier)
        if 1 <= value <= MAX_ID:
            object_id = value
    try:
        with closing(connect(request.app.state.database)) as connection:
            with connection:
                action = ACTION_NAMES.get(name, name)
                record(connection, request, user_id, action, ACTION_TYPES[name], object_id, "rejected")
    except sqlite3.Error:
        logger.warning("Не удалось записать отклонённую операцию в историю.")


async def json_fields(request, model):
    content = await signed_body(request)
    try:
        return model.model_validate_json(content)
    except ValidationError:
        raise HTTPException(422, "Проверьте поля и формат JSON") from None


async def upload_fields(request):
    content_type = request.headers.get("Content-Type", "")
    if content_type.split(";", 1)[0].strip().lower() != "multipart/form-data":
        raise HTTPException(415, "Ожидается форма multipart/form-data")

    content = await signed_body(request)

    async def receive():
        return {"type": "http.request", "body": content}

    form_request = FormRequest(request.scope, receive)
    async with form_request.form(max_files=1, max_fields=2) as form:
        upload = form.get("file")
        title = form.get("title")
        description = form.get("description", "")
        if not isinstance(upload, UploadFile) or not upload.filename:
            raise HTTPException(422, "Выберите файл изображения")
        if not isinstance(title, str):
            raise HTTPException(422, "Укажите название изображения")
        if not isinstance(description, str):
            raise HTTPException(422, "Введите описание текстом")
        title = title_text(title)
        name = original_filename(upload.filename)
        mime_type = image_mime(name)
        if mime_type is None or upload.content_type != mime_type:
            raise HTTPException(415, "Тип файла и расширение должны соответствовать JPEG или PNG")
        binary = await upload.read(MAX_IMAGE_SIZE + 1)
        if len(binary) > MAX_IMAGE_SIZE:
            raise HTTPException(413, "Размер изображения превышает 10 МиБ")
        if not binary.startswith(SIGNATURES[mime_type]):
            raise HTTPException(415, "Сигнатура файла не соответствует его формату")
    return name, title, description, mime_type, binary


def owned_image(connection, owner_id, image_id):
    image = connection.execute(
        "SELECT * FROM images WHERE id = ? AND owner_id = ?", (image_id, owner_id)
    ).fetchone()
    if image is None:
        raise reject("Изображение не найдено")
    return image


def image_result(connection, image_id):
    row = connection.execute(
        f"SELECT {IMAGE_COLUMNS} FROM images WHERE id = ?", (image_id,)
    ).fetchone()
    return dict(row)


def save_upload(connection, request, session, fields):
    name, title, description, mime_type, binary = fields
    storage = request.app.state.storage
    stored_name = new_filename(name)
    final = storage / stored_name
    pending = storage / (".upload-" + stored_name)
    temporary = pending / "image"
    checksum = hashlib.sha256(binary).hexdigest()
    owner_id = session["id"]

    with transaction(connection):
        check_current_session(connection, session)
        pending.mkdir()
        if final.exists():
            discard_pending(pending)
            raise OSError("Совпали служебные имена файлов")
        try:
            now = utc_now()
            cursor = connection.execute(
                """INSERT INTO images
                   (owner_id, original_name, stored_name, title, description, mime_type,
                    size_bytes, sha256, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (owner_id, name, stored_name, title, description, mime_type,
                 len(binary), checksum, now, now),
            )
            image_id = cursor.lastrowid
            temporary.write_bytes(binary)
            temporary.replace(final)
            record(connection, request, owner_id, "upload_image", "image", image_id)
            result = image_result(connection, image_id)
            connection.commit()
        except BaseException:
            final.unlink(missing_ok=True)
            discard_pending(pending)
            raise
        discard_pending(pending)
    return result


def delete_image_file(connection, request, session, image_id):
    storage = request.app.state.storage
    owner_id = session["id"]
    with transaction(connection):
        check_current_session(connection, session)
        image = owned_image(connection, owner_id, image_id)
        final = image_path(storage, image["stored_name"])
        if final is None or not final.is_file():
            raise OSError("Файл изображения недоступен")
        pending = storage / (".delete-" + final.name)
        backup = pending / "image"
        pending.mkdir()
        removed = False
        try:
            shutil.copyfile(final, backup)
            connection.execute("DELETE FROM images WHERE id = ?", (image_id,))
            record(connection, request, owner_id, "delete_image", "image", image_id)
            final.unlink()
            removed = True
            connection.commit()
        except BaseException:
            if removed:
                backup.replace(final)
            discard_pending(pending)
            raise
        discard_pending(pending)


def create_app(database_path=None, storage_path=None):
    base = Path(__file__).resolve().parent.parent / "data"
    database = Path(database_path or os.getenv("GALLERY_DB", base / "gallery.sqlite3"))
    storage = Path(storage_path or os.getenv("GALLERY_STORAGE", base / "images"))

    @asynccontextmanager
    async def lifespan(app):
        prepare_database(database)
        storage.mkdir(parents=True, exist_ok=True)
        with closing(connect(database)) as connection:
            with transaction(connection):
                recover_pending(connection, storage)
        yield

    app = FastAPI(title="Галерея", lifespan=lifespan)
    app.state.database = database
    app.state.storage = storage

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, error):
        await run_in_threadpool(record_rejection, request)
        return JSONResponse({"detail": error.detail}, error.status_code, headers=error.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, error):
        await run_in_threadpool(record_rejection, request)
        fields = error.errors()[0]["loc"]
        field = str(fields[-1])
        if fields[0] == "body" and not isinstance(fields[-1], str):
            field = "JSON"
        return JSONResponse({"detail": f"Проверьте поле «{field}»"}, 422)

    async def internal_failure(request, error):
        logger.error("Ошибка операции (%s).", type(error).__name__)
        await run_in_threadpool(record_rejection, request)
        return JSONResponse({"detail": "Сервер не смог выполнить операцию"}, 500)

    @app.exception_handler(MultipartParseError)
    async def invalid_form(request, error):
        await run_in_threadpool(record_rejection, request)
        return JSONResponse({"detail": "Проверьте формат multipart/form-data"}, 400)

    app.add_exception_handler(sqlite3.Error, internal_failure)
    app.add_exception_handler(OSError, internal_failure)

    @app.post(API + "/auth/register", status_code=201)
    def register(data: Credentials, request: Request, connection=Depends(get_db)):
        if not USERNAME.fullmatch(data.username):
            raise HTTPException(422, "Имя: 3–32 латинские буквы, цифры или _")
        check_password(data.password)
        password_hash = password_hasher.hash(data.password)
        with transaction(connection):
            existing = connection.execute(
                "SELECT id FROM users WHERE username = ?", (data.username,)
            ).fetchone()
            if existing is not None:
                raise HTTPException(409, "Имя пользователя уже занято")
            cursor = connection.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (data.username, password_hash, utc_now()),
            )
            user_id = cursor.lastrowid
            record(connection, request, user_id, "register", "user", user_id)
        return {"id": user_id, "username": data.username}

    @app.post(API + "/auth/login")
    def login(data: Credentials, request: Request, connection=Depends(get_db)):
        user = connection.execute(
            "SELECT id, password_hash FROM users WHERE username = ? AND is_active = 1",
            (data.username,),
        ).fetchone()
        message = "Неверное имя пользователя или пароль"
        if user is None:
            raise HTTPException(401, message)
        if not verify_password(data.password, user["password_hash"]):
            with connection:
                record(connection, request, user["id"], "login", "user", result="rejected")
            raise HTTPException(401, message)

        token = secrets.token_hex(32).upper()
        with transaction(connection):
            cursor = connection.execute(
                """UPDATE users SET session_token = ?
                   WHERE id = ? AND is_active = 1 AND password_hash = ?""",
                (token, user["id"], user["password_hash"]),
            )
            if cursor.rowcount != 1:
                raise HTTPException(401, message)
            record(connection, request, user["id"], "login", "user")
        return {"token": token, "userId": user["id"]}

    @app.post(API + "/auth/logout", status_code=204)
    def logout(request: Request, session=Depends(require_session), connection=Depends(get_db)):
        user_id = session["id"]
        with transaction(connection):
            check_current_session(connection, session)
            connection.execute("UPDATE users SET session_token = NULL WHERE id = ?", (user_id,))
            record(connection, request, user_id, "logout", "user")
        return Response(status_code=204)

    def update_password(request, connection, session, change):
        user_id = session["id"]
        user = check_current_session(connection, session)
        old_hash = user["password_hash"]
        if not verify_password(change.current_password, old_hash):
            raise HTTPException(400, "Неверный текущий пароль")
        check_password(change.new_password)
        new_hash = password_hasher.hash(change.new_password)
        with transaction(connection):
            user = check_current_session(connection, session)
            if user["password_hash"] != old_hash:
                raise auth_error()
            connection.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id)
            )
            record(connection, request, user_id, "change_password", "user", user_id)

    @app.patch(API + "/users/me/password", status_code=204)
    async def change_password(request: Request, session=Depends(require_session), connection=Depends(get_db)):
        change = await json_fields(request, PasswordChange)
        await run_in_threadpool(update_password, request, connection, session, change)
        return Response(status_code=204)

    @app.get(API + "/history")
    def list_history(
        request: Request, action: str | None = None, result: str | None = None,
        before: datetime | None = None, page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=100),
        session=Depends(require_session), connection=Depends(get_db),
    ):
        user_id = session["id"]
        conditions = ["user_id = ?"]
        values = [user_id]
        if action is not None:
            conditions.append("action = ?")
            values.append(action)
        if result is not None:
            conditions.append("result = ?")
            values.append(result)
        if before is not None:
            conditions.append("created_at < ?")
            values.append(utc_cutoff(before))

        with transaction(connection):
            check_current_session(connection, session)
            response = page_of(connection, "action_history", HISTORY_COLUMNS, conditions,
                               values, "created_at DESC, id DESC", page, page_size)
            record(connection, request, user_id, "view_history", "history")
        return response

    @app.delete(API + "/history")
    def delete_history(
        request: Request, before: datetime | None = None, session=Depends(require_session),
        connection=Depends(get_db),
    ):
        user_id = session["id"]
        query = "DELETE FROM action_history WHERE user_id = ?"
        values = [user_id]
        if before is not None:
            query += " AND created_at < ?"
            values.append(utc_cutoff(before))
        with transaction(connection):
            check_current_session(connection, session)
            deleted = connection.execute(query, values).rowcount
            record(connection, request, user_id, "delete_history", "history")
        return {"deleted": deleted}

    @app.post(API + "/images", status_code=201)
    async def upload_image(request: Request, session=Depends(require_session), connection=Depends(get_db)):
        fields = await upload_fields(request)
        return await run_in_threadpool(save_upload, connection, request, session, fields)

    @app.get(API + "/images")
    def list_images(
        request: Request, search: str | None = None, date_from: date | None = None,
        date_to: date | None = None, sort: Literal["created_at", "title"] = "created_at",
        order: Literal["asc", "desc"] = "desc", page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=100), session=Depends(require_session),
        connection=Depends(get_db),
    ):
        user_id = session["id"]
        conditions = ["owner_id = ?"]
        values = [user_id]
        if search:
            conditions.append("title LIKE ?")
            values.append(f"%{search}%")
        if date_from:
            conditions.append("created_at >= ?")
            values.append(date_from.isoformat())
        if date_to:
            conditions.append("substr(created_at, 1, 10) <= ?")
            values.append(date_to.isoformat())
        order_by = f"{sort} {order.upper()}, id DESC"

        with transaction(connection):
            check_current_session(connection, session)
            response = page_of(connection, "images", IMAGE_COLUMNS, conditions, values,
                               order_by, page, page_size)
            record(connection, request, user_id, "list_images", "image")
        return response

    @app.get(API + "/images/{image_id}")
    def get_image(
        request: Request, image_id: int = PathParam(ge=1, le=MAX_ID),
        session=Depends(require_session), connection=Depends(get_db),
    ):
        user_id = session["id"]
        with transaction(connection):
            check_current_session(connection, session)
            image = owned_image(connection, user_id, image_id)
            path = image_path(storage, image["stored_name"])
            if path is None or not path.is_file():
                raise reject("Изображение не найдено")
            binary = path.read_bytes()
            record(connection, request, user_id, "view_image", "image", image_id)
        return Response(binary, media_type=image["mime_type"])

    def update_image(request, connection, session, image_id, change):
        user_id = session["id"]
        with transaction(connection):
            check_current_session(connection, session)
            image = owned_image(connection, user_id, image_id)
            title = image["title"]
            description = image["description"]
            if change.title is not None:
                title = title_text(change.title)
            if change.description is not None:
                description = change.description
            if change.title is None and change.description is None:
                raise HTTPException(422, "Укажите название или описание")
            connection.execute(
                "UPDATE images SET title = ?, description = ?, updated_at = ? WHERE id = ?",
                (title, description, utc_now(), image_id),
            )
            record(connection, request, user_id, "edit_image", "image", image_id)
            return image_result(connection, image_id)

    @app.patch(API + "/images/{image_id}")
    async def edit_image(
        request: Request, image_id: int = PathParam(ge=1, le=MAX_ID),
        session=Depends(require_session), connection=Depends(get_db),
    ):
        change = await json_fields(request, ImageChange)
        return await run_in_threadpool(update_image, request, connection, session, image_id, change)

    @app.delete(API + "/images/{image_id}", status_code=204)
    def remove_image(
        request: Request, image_id: int = PathParam(ge=1, le=MAX_ID),
        session=Depends(require_session), connection=Depends(get_db),
    ):
        delete_image_file(connection, request, session, image_id)
        return Response(status_code=204)

    return app


app = create_app()
