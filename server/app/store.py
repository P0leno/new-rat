"""Работа с сущностями: агенты, постановка задач, забор результатов."""
import json
import secrets
import time

from . import config, db


def new_id() -> str:
    return secrets.token_hex(8)


async def register(data: dict, ip: str) -> dict:
    """Регистрация/обновление агента. Возвращает запись агента."""
    now = int(time.time())
    agent_id = str(data.get("id") or new_id())
    row = await db.fetchone("SELECT * FROM agents WHERE id = ?", (agent_id,))
    values = (
        agent_id,
        str(data.get("hostname", ""))[:128],
        str(data.get("username", ""))[:128],
        str(data.get("os", ""))[:64],
        str(data.get("version", ""))[:32],
        int(data.get("pid") or 0),
        ip,
    )
    if row is None:
        await db.hunt(
            "INSERT INTO agents (id, hostname, username, os, version, pid, ip, first_seen, last_seen)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            values + (now, now),
        )
    else:
        await db.hunt(
            "UPDATE agents SET hostname=?, username=?, os=?, version=?, pid=?, ip=?, last_seen=? WHERE id=?",
            values[1:] + (now, agent_id),
        )
    return {"id": agent_id, "new": row is None}


async def touch(agent_id: str) -> None:
    await db.hunt("UPDATE agents SET last_seen=? WHERE id=?", (int(time.time()), agent_id))


async def get_agent(agent_id: str):
    return await db.fetchone("SELECT * FROM agents WHERE id = ?", (agent_id,))


async def list_agents(online_after: int, limit: int = 50, offset: int = 0):
    return await db.fetchall(
        "SELECT * FROM agents ORDER BY last_seen DESC LIMIT ? OFFSET ?",
        (limit, offset),
    )


async def count_agents() -> int:
    row = await db.fetchone("SELECT COUNT(*) AS n FROM agents")
    return int(row["n"]) if row else 0


async def enqueue(agent_id: str, cmd: str, args=None) -> str:
    task_id = new_id()
    await db.hunt(
        "INSERT INTO tasks (id, agent_id, cmd, args, created_at) VALUES (?,?,?,?,?)",
        (task_id, agent_id, cmd, json.dumps(args), int(time.time())),
    )
    return task_id


async def next_task(agent_id: str) -> dict | None:
    """Атомарно выдаёт самую старую новую задачу агента."""
    db_conn = await db.connect()
    try:
        await db_conn.execute("BEGIN IMMEDIATE")
        async with db_conn.execute(
            "SELECT id, cmd, args FROM tasks WHERE agent_id=? AND status='new' ORDER BY created_at LIMIT 1",
            (agent_id,),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            await db_conn.commit()
            return None
        await db_conn.execute(
            "UPDATE tasks SET status='picked', picked_at=? WHERE id=?",
            (int(time.time()), row["id"]),
        )
        await db_conn.commit()
        return {"id": row["id"], "cmd": row["cmd"], "args": json.loads(row["args"])}
    finally:
        await db_conn.close()


async def get_task(task_id: str):
    return await db.fetchone("SELECT * FROM tasks WHERE id = ?", (task_id,))


async def save_result(task_id: str, output, error: str | None) -> None:
    text = None
    if output is not None:
        text = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
    await db.hunt(
        "UPDATE tasks SET status=?, output=?, error=?, done_at=? WHERE id=?",
        ("error" if error else "done", text, error, int(time.time()), task_id),
    )


async def history(agent_id: str, limit: int = 10):
    return await db.fetchall(
        "SELECT * FROM tasks WHERE agent_id=? ORDER BY done_at DESC NULLS LAST LIMIT ?",
        (agent_id, limit),
    )


def is_online(last_seen: int) -> bool:
    return int(time.time()) - last_seen < 15
