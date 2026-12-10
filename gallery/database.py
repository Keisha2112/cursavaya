import sqlite3
from contextlib import contextmanager, closing
from datetime import datetime, timezone


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    session_token TEXT
);
CREATE TABLE IF NOT EXISTS images (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS action_history (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id INTEGER,
    result TEXT NOT NULL,
    created_at TEXT NOT NULL,
    client_ip TEXT
);
CREATE INDEX IF NOT EXISTS image_owner_date ON images(owner_id, created_at);
CREATE INDEX IF NOT EXISTS history_user_date ON action_history(user_id, created_at);
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def connect(path):
    connection = sqlite3.connect(path, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def transaction(connection):
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        yield


def prepare_database(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(connect(path)) as connection:
        connection.executescript(SCHEMA)
        with transaction(connection):
            columns = connection.execute("PRAGMA table_info(users)")
            names = []
            for column in columns:
                names.append(column["name"])
            if "session_token" not in names:
                connection.execute("ALTER TABLE users ADD COLUMN session_token TEXT")
            connection.execute("DROP TABLE IF EXISTS sessions")


def write_history(connection, user_id, action, object_type, object_id, result, client_ip):
    connection.execute(
        """INSERT INTO action_history
           (user_id, action, object_type, object_id, result, created_at, client_ip)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (user_id, action, object_type, object_id, result, utc_now(), client_ip),
    )


def page_of(connection, table, columns, conditions, params, order_by, page, page_size):
    where = " AND ".join(conditions)
    total = connection.execute(
        f"SELECT COUNT(*) FROM {table} WHERE {where}", params
    ).fetchone()[0]

    items = []
    offset = (page - 1) * page_size
    if offset < total:
        rows = connection.execute(
            f"""SELECT {columns} FROM {table} WHERE {where}
                ORDER BY {order_by} LIMIT ? OFFSET ?""",
            params + [page_size, offset],
        )
        for row in rows:
            items.append(dict(row))
    return {"items": items, "total": total, "page": page}
