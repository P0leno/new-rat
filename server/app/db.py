"""SQLite: одно общее соединение на процесс (WAL, busy_timeout) — без гонки за соединение на каждый запрос."""
import asyncio
from contextlib import asynccontextmanager

from pathlib import Path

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
    note        TEXT NOT NULL DEFAULT '',
    flag        TEXT NOT NULL DEFAULT '',
    base_url    TEXT NOT NULL DEFAULT '',
    country     TEXT NOT NULL DEFAULT '',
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
CREATE INDEX IF NOT EXISTS idx_agents_seen ON agents(last_seen);
CREATE TABLE IF NOT EXISTS modules (
    module_id   TEXT PRIMARY KEY,
    version     TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'exe',
    size        INTEGER NOT NULL,
    chunk_size  INTEGER NOT NULL,
    chunks      INTEGER NOT NULL,
    tree_hash   TEXT NOT NULL,
    manifest    BLOB NOT NULL,
    name        TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chunks (
    module_id   TEXT NOT NULL REFERENCES modules(module_id) ON DELETE CASCADE,
    n           INTEGER NOT NULL,
    hash        TEXT NOT NULL,
    data        BLOB NOT NULL,
    PRIMARY KEY (module_id, n)
);
CREATE TABLE IF NOT EXISTS peers (
    module_id   TEXT NOT NULL REFERENCES modules(module_id) ON DELETE CASCADE,
    n           INTEGER NOT NULL,
    agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    good        INTEGER NOT NULL DEFAULT 0,
    bad         INTEGER NOT NULL DEFAULT 0,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (module_id, n, agent_id)
);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id    TEXT NOT NULL,
    cmd         TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS loot (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id, id);
CREATE INDEX IF NOT EXISTS idx_loot_agent ON loot(agent_id, id);
CREATE INDEX IF NOT EXISTS idx_loot_id ON loot(id);
CREATE TABLE IF NOT EXISTS parts (
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,
    body        TEXT NOT NULL,
    PRIMARY KEY (task_id, idx)
);
"""

_conn: aiosqlite.Connection | None = None
lock = asyncio.Lock()


async def connect() -> aiosqlite.Connection:
    Path(config.DB_PATH).parent.mkdir(parents=True, exist_ok=True)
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
        for col, ddl in (("token", "TEXT NOT NULL DEFAULT ''"),
                         ("note", "TEXT NOT NULL DEFAULT ''"),
                         ("flag", "TEXT NOT NULL DEFAULT ''"),
                         ("base_url", "TEXT NOT NULL DEFAULT ''"),
                         ("country", "TEXT NOT NULL DEFAULT ''")):
            if col not in cols:
                await conn.execute(f"ALTER TABLE agents ADD COLUMN {col} {ddl}")
        # kind модуля появился в M3
        async with conn.execute("PRAGMA table_info(modules)") as cur:
            mcols = {row[1] for row in await cur.fetchall()}
        if "kind" not in mcols:
            await conn.execute("ALTER TABLE modules ADD COLUMN kind TEXT NOT NULL DEFAULT 'exe'")
        await conn.commit()
    finally:
        await conn.close()


async def execute(query: str, params=()) -> None:
    async with lock:
        conn = await open()
        await conn.execute(query, params)
        await conn.commit()


async def fetchall(query: str, params=()) -> list[aiosqlite.Row]:
    async with lock:
        conn = await open()
        async with conn.execute(query, params) as cur:
            return list(await cur.fetchall())


async def fetchone(query: str, params=()) -> aiosqlite.Row | None:
    async with lock:
        conn = await open()
        async with conn.execute(query, params) as cur:
            return await cur.fetchone()


@asynccontextmanager
async def transaction():
    """Многошаговая транзакция под общей блокировкой: никто не вклинится и не коммитнет чужое.
    Отдаётся соединение; коммит/откат делается здесь."""
    async with lock:
        conn = await open()
        await conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            await conn.commit()
        except BaseException:
            await conn.rollback()
            raise
