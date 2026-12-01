"""SQLite-хранилище: агенты, задачи, результаты."""
import aiosqlite

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    id          TEXT PRIMARY KEY,
    hostname    TEXT NOT NULL DEFAULT '',
    username    TEXT NOT NULL DEFAULT '',
    os          TEXT NOT NULL DEFAULT '',
    version     TEXT NOT NULL DEFAULT '',
    pid         INTEGER NOT NULL DEFAULT 0,
    ip          TEXT NOT NULL DEFAULT '',
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    cmd         TEXT NOT NULL,
    args        TEXT NOT NULL DEFAULT 'null',
    status      TEXT NOT NULL DEFAULT 'new',
    output      TEXT,
    error       TEXT,
    created_at  INTEGER NOT NULL,
    picked_at   INTEGER,
    done_at     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tasks_agent_status ON tasks(agent_id, status, created_at);
"""


async def connect() -> aiosqlite.Connection:
    db = await aiosqlite.connect(config.DB_PATH)
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA foreign_keys = ON")
    await db.execute("PRAGMA journal_mode = WAL")
    return db


async def init() -> None:
    conn = await connect()
    try:
        await conn.executescript(SCHEMA)
        await conn.commit()
    finally:
        await conn.close()


async def hunt(query: str, params=()):
    """Выполнить изменяющий запрос (открывает своё соединение)."""
    db = await connect()
    try:
        await db.execute(query, params)
        await db.commit()
    finally:
        await db.close()


async def fetchall(query: str, params=()) -> list[aiosqlite.Row]:
    db = await connect()
    try:
        async with db.execute(query, params) as cur:
            return list(await cur.fetchall())
    finally:
        await db.close()


async def fetchone(query: str, params=()) -> aiosqlite.Row | None:
    rows = await fetchall(query, params)
    return rows[0] if rows else None
