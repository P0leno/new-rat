"""SQLite: одно общее соединение на процесс (WAL, busy_timeout) — без гонки за соединение на каждый запрос."""
import aiosqlite

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    id          TEXT PRIMARY KEY,
    token       TEXT NOT NULL,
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

_conn: aiosqlite.Connection | None = None


async def connect() -> aiosqlite.Connection:
    conn = await aiosqlite.connect(config.DB_PATH)
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA foreign_keys = ON")
    await conn.execute("PRAGMA journal_mode = WAL")
    await conn.execute("PRAGMA busy_timeout = 5000")
    return conn


async def open() -> aiosqlite.Connection:
    global _conn
    if _conn is None:
        await init()
        _conn = await connect()
    return _conn


async def close() -> None:
    global _conn
    if _conn is not None:
        await _conn.close()
        _conn = None


async def init() -> None:
    conn = await connect()
    try:
        await conn.executescript(SCHEMA)
        # миграция старых БД: per-agent токен появился после M0
        async with conn.execute("PRAGMA table_info(agents)") as cur:
            cols = {row[1] for row in await cur.fetchall()}
        if "token" not in cols:
            await conn.execute("ALTER TABLE agents ADD COLUMN token TEXT NOT NULL DEFAULT ''")
        await conn.commit()
    finally:
        await conn.close()


async def execute(query: str, params=()) -> None:
    conn = await open()
    await conn.execute(query, params)
    await conn.commit()


async def fetchall(query: str, params=()) -> list[aiosqlite.Row]:
    conn = await open()
    async with conn.execute(query, params) as cur:
        return list(await cur.fetchall())


async def fetchone(query: str, params=()) -> aiosqlite.Row | None:
    conn = await open()
    async with conn.execute(query, params) as cur:
        return await cur.fetchone()
