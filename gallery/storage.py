import logging
import re
import shutil
from pathlib import Path
from uuid import uuid4


MAX_IMAGE_SIZE = 10 * 1024 * 1024
MIME_BY_SUFFIX = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
SIGNATURES = {"image/png": b"\x89PNG\r\n\x1a\n", "image/jpeg": b"\xff\xd8\xff"}
STORED_NAME = re.compile(r"[0-9a-f]{32}\.(png|jpg|jpeg)")
PENDING_NAME = re.compile(r"\.(upload|delete)-([0-9a-f]{32}\.(?:png|jpg|jpeg))")
logger = logging.getLogger(__name__)


def original_filename(filename):
    return filename.replace("\\", "/").rsplit("/", 1)[-1]


def image_mime(filename):
    suffix = Path(filename).suffix.lower()
    return MIME_BY_SUFFIX.get(suffix)


def new_filename(original_name):
    return uuid4().hex + Path(original_name).suffix.lower()


def image_path(storage, name):
    if not STORED_NAME.fullmatch(name):
        return None
    path = storage / name
    if path.is_symlink():
        return None
    return path


def discard_pending(folder):
    try:
        if folder.is_dir():
            shutil.rmtree(folder)
    except OSError:
        logger.warning("Не удалось убрать служебную копию изображения.")


def recover_pending(connection, storage):
    # При перезапуске SQLite определяет, была ли завершена операция с файлом.
    for folder in storage.iterdir():
        entry = PENDING_NAME.fullmatch(folder.name)
        if entry is None or folder.is_symlink() or not folder.is_dir():
            continue
        operation, name = entry.groups()
        final = image_path(storage, name)
        if final is None:
            continue
        exists = connection.execute(
            "SELECT 1 FROM images WHERE stored_name = ?", (name,)
        ).fetchone()
        backup = folder / "image"
        if operation == "upload" and exists is None:
            final.unlink(missing_ok=True)
        if operation == "delete" and exists and not final.exists():
            backup.replace(final)
        discard_pending(folder)
