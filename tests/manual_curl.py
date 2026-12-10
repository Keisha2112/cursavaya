"""Локальный стенд для положительных сценариев curl из отчёта."""
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn

from gallery.app import create_app
from gallery.auth import check_signature


def skip_signature():
    # Только этот стенд подменяет сверку подписи. Активную сессию ищет сервер.
    pass


def main():
    with TemporaryDirectory(prefix="gallery-curl-") as directory:
        root = Path(directory)
        app = create_app(root / "gallery.sqlite3", root / "images")
        app.dependency_overrides[check_signature] = skip_signature
        uvicorn.run(app, host="127.0.0.1", port=8011, access_log=False)


if __name__ == "__main__":
    main()
