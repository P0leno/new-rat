"""Проверка API: самодостаточно — поднимает сервер на свободном порту с временной БД."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import config, db, store  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def start_server(port: int, db_path: Path, err_path: Path) -> subprocess.Popen:
    env = dict(
        os.environ,
        BOT_TOKEN="", ADMIN_IDS="", HOST_SECRET="test-secret",
        BIND_HOST="127.0.0.1", BIND_PORT=str(port), DB_PATH=str(db_path),
        TASK_TTL_SEC="1",
    )
    err = open(err_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, "-u", "-m", "app"], cwd=str(ROOT), env=env,
        stdout=subprocess.DEVNULL, stderr=err,  # в файл, чтобы пайп не заполнялся логами
    )
    base = f"http://127.0.0.1:{port}"
    async with aiohttp.ClientSession() as s:
        for _ in range(120):  # импорт приложения ~5 с — ждём до 30 с
            try:
                async with s.get(base + "/healthz") as resp:
                    if resp.status == 200:
                        return proc
            except aiohttp.ClientError:
                pass
            if proc.poll() is not None:
                raise RuntimeError(err_path.read_text(errors="replace")[-2000:])
            await asyncio.sleep(0.25)
    proc.kill()
    raise RuntimeError("server did not start")


def h(**extra):
    return {"X-Secret": "test-secret", **extra}


async def call(session, method, path, **kw):
    headers = kw.pop("headers", h())
    async with session.request(method, BASE + path, headers=headers, **kw) as resp:
        body = await resp.text()
        return resp.status, body


async def main():
    async with aiohttp.ClientSession() as s:
        async with s.request("GET", BASE + "/api/agents") as resp:  # без секрета
            assert resp.status == 401, resp.status
            assert "json" in resp.headers.get("Content-Type", ""), resp.headers

        status, body = await call(s, "POST", "/api/register",
                                  json={"id": "test01", "hostname": "box", "username": "u", "os": "windows/amd64",
                                        "version": "t", "pid": 1})
        assert status == 200, body
        reg = await call(s, "POST", "/api/register", json={"id": "test01", "pid": "x"})
        assert reg[0] == 200, reg  # повторная регистрация — 200, pid не число не мешает
        reg2 = await call(s, "POST", "/api/register", json={"id": "test02"})
        assert reg2[0] == 200, reg2
        keys = {"test01": json.loads(reg[1])["token"], "test02": json.loads(reg2[1])["token"]}
        assert keys["test01"] != json.loads(body)["token"], "токен должен обновляться при регистрации"

        # битый JSON — 400 JSON
        status, body = await call(s, "POST", "/api/register", data=b"{oops", headers=h(**{"Content-Type": "application/json"}))
        assert status == 400 and "invalid json" in body, (status, body)

        # задачи ходят только со своим X-Key
        status, body = await call(s, "GET", "/api/task/test01")  # глобальным секретом
        assert status == 200 and '"task": null' in body, body
        status, _ = await call(s, "GET", "/api/task/test01", headers={"X-Key": "wrong"})  # без X-Secret
        assert status == 401, status

        status, agents = await call(s, "GET", "/api/agents")
        assert status == 200 and '"test01"' in agents

        # ставим задачу и забираем своим ключом
        task_id = await store.enqueue("test01", "shell", "echo hi")
        k1 = {"X-Key": keys["test01"]}
        status, body = await call(s, "GET", "/api/task/test01", headers=k1)
        assert status == 200 and task_id in body, body

        # результат чужой задачей — 403, своей — 200
        status, body = await call(s, "POST", "/api/result/test02", json={"task_id": task_id, "output": "x"}, headers={"X-Key": keys["test02"]})
        assert status == 403, (status, body)
        status, body = await call(s, "POST", "/api/result/test01", json={"task_id": task_id, "output": "hi"}, headers=k1)
        assert status == 200, body
        status, body = await call(s, "POST", "/api/result/test01", json={"task_id": task_id, "output": "hi"}, headers=k1)
        assert status == 200, body
        # перевыдача зависшей задачи после TTL
        task_id2 = await store.enqueue("test01", "pwd")
        status, body = await call(s, "GET", "/api/task/test01", headers=k1)
        assert task_id2 in body, body
        await db.execute("UPDATE tasks SET picked_at = 1 WHERE id = ?", (task_id2,))
        status, body = await call(s, "GET", "/api/task/test01", headers=k1)
        assert task_id2 in body, body

        # сборка: не http(s) — 400
        status, body = await call(s, "GET", "/api/build?url=ftp://x")
        assert status == 400, (status, body)

        # лимит тела — 413 JSON
        big = b"x" * (9 * 1024 * 1024)
        status, body = await call(s, "POST", "/api/register", data=big, headers=h(**{"Content-Type": "application/json"}))
        assert status == 413 and "Content Too Large" in body, (status, body[:200])
        await db.close()  # поток aiosqlite держит процесс
        print("api ok")


if __name__ == "__main__":
    tmp = tempfile.TemporaryDirectory()
    BASE = os.getenv("BASE")
    proc = None
    try:
        if not BASE:  # BASE задан — сервер и БД уже подняты снаружи
            DB_PATH = Path(tmp.name) / "test.db"
            PORT = int(os.getenv("PORT", "0")) or free_port()
            BASE = f"http://127.0.0.1:{PORT}"
            config.DB_PATH = DB_PATH  # локальные store/db должны смотреть в ту же БД
            proc = asyncio.run(start_server(PORT, DB_PATH, Path(tmp.name) / "server.err"))
        asyncio.run(main())
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=5)
        tmp.cleanup()
