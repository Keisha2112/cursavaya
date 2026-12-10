import re
import secrets
from contextlib import closing

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request

from .database import connect
from .signing import SIGNED_BODY_METHODS, request_signature
from .storage import MAX_IMAGE_SIZE


MAX_REQUEST_SIZE = MAX_IMAGE_SIZE + 1024 * 1024
MAX_ID = 2**63 - 1
USERNAME = re.compile(r"[A-Za-z0-9_]{3,32}")
SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")
password_hasher = PasswordHasher()


def get_db(request: Request):
    with closing(connect(request.app.state.database)) as connection:
        yield connection


def auth_error():
    return HTTPException(401, "Требуется авторизация")


def check_password(password):
    if not 8 <= len(password) <= 128:
        raise HTTPException(422, "Пароль должен содержать от 8 до 128 символов")


def verify_password(password, password_hash):
    if len(password) > 128:
        return False
    try:
        return password_hasher.verify(password_hash, password)
    except (InvalidHashError, VerificationError):
        return False


async def signed_body(request):
    if request.method not in SIGNED_BODY_METHODS:
        return b""
    if hasattr(request.state, "signed_body"):
        return request.state.signed_body

    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > MAX_REQUEST_SIZE:
            raise HTTPException(413, "Тело запроса слишком большое")
        content.extend(chunk)

    request.state.signed_body = bytes(content)
    return request.state.signed_body


def active_session(request: Request, connection=Depends(get_db)):
    identifier = request.headers.get("X-User-Id", "").strip()
    if not re.fullmatch(r"[0-9]{1,19}", identifier):
        raise auth_error()
    user_id = int(identifier)
    if not 1 <= user_id <= MAX_ID:
        raise auth_error()
    session = connection.execute(
        """SELECT id, session_token FROM users
           WHERE id = ? AND is_active = 1 AND session_token IS NOT NULL""",
        (user_id,),
    ).fetchone()
    if session is None:
        raise auth_error()
    return session


async def check_signature(request: Request, session=Depends(active_session)):
    signature = request.headers.get("Authorization", "").strip()
    if not SHA256_HEX.fullmatch(signature):
        raise auth_error()

    body = await signed_body(request)
    expected = request_signature(
        request.method, request.scope["path"], request.scope["query_string"],
        body, session["session_token"],
    )
    if not secrets.compare_digest(bytes.fromhex(signature), expected):
        raise auth_error()


def require_session(
    request: Request,
    session=Depends(active_session),
    signature=Depends(check_signature),
):
    request.state.user_id = session["id"]
    return session


def check_current_session(connection, session):
    row = connection.execute(
        """SELECT password_hash FROM users WHERE id = ? AND session_token = ? AND is_active = 1""",
        (session["id"], session["session_token"]),
    ).fetchone()
    if row is None:
        raise auth_error()
    return row
