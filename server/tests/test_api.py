"""Проверка API: самодостаточно — поднимает сервер на свободном порту с временной БД."""
import asyncio
import base64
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
        TASK_TTL_SEC="1", REG_PER_MIN="500",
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
    raw = kw.pop("raw", False)
    headers = kw.pop("headers", h())
    async with session.request(method, BASE + path, headers=headers, **kw) as resp:
        body = await (resp.read() if raw else resp.text())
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

        # версия базовых фич
        status, agents = await call(s, "GET", "/api/agents")
        assert status == 200 and '"version"' in agents

        # лимит тела — 413 JSON
        big = b"x" * (9 * 1024 * 1024)
        status, body = await call(s, "POST", "/api/register", data=big, headers=h(**{"Content-Type": "application/json"}))
        assert status == 413 and "Content Too Large" in body, (status, body[:200])

        # заметка к ПК
        status, body = await call(s, "POST", "/api/agents/test01/note", json={"note": "<b>x</b>", "flag": "vip"})
        assert status == 200, body
        status, body = await call(s, "GET", "/api/agents")
        assert "&lt;b" not in body
        assert next(a for a in json.loads(body)["agents"] if a["id"] == "test01")["note"] == "<b>x</b>"

        # модули: загрузка, мета, чанки, подпись/дерево, announce/битый чанк
        from app import modules as mod
        blob = bytes(range(256)) * 600  # 153600 Б = 3 чанка
        status, body = await call(s, "POST", "/api/modules?name=test&version=1.0", data=blob, headers={"X-Secret": "test-secret"})
        assert status == 200, body
        man = json.loads(body)
        module_id = man["module_id"]

        # kind: dll принимается, мусор — 400, в мете kind подписан
        status, body = await call(s, "POST", "/api/modules?name=d&kind=dll", data=b"MZx")
        assert status == 200, body
        dll_id = json.loads(body)["module_id"]
        status, body = await call(s, "GET", f"/api/swarm/meta/{dll_id}")
        assert json.loads(body)["manifest"]["kind"] == "dll"
        status, body = await call(s, "POST", "/api/modules?kind=sys", data=b"MZx")
        assert status == 400, (status, body)
        status, body = await call(s, "POST", "/api/modules?kind=reflect", data=b"MZx")
        assert status == 200, body
        status, body = await call(s, "GET", "/api/modules")
        assert dll_id in body and "dll" in body
        status, body = await call(s, "GET", f"/api/swarm/meta/{module_id}")
        assert status == 200
        meta = json.loads(body)
        hashes = json.loads(base64.b64decode(meta["manifest"]["hashes"]))
        assert meta["manifest"]["chunks"] == 3 and len(hashes) == 3
        status, body = await call(s, "GET", f"/api/swarm/chunk/{module_id}/1", raw=True)
        assert status == 200 and len(body) > 0
        assert mod.blake3.blake3(body).hexdigest() == hashes[1]
        status, body = await call(s, "GET", f"/api/swarm/chunk/{module_id}/99")
        assert status == 404
        # announce и serve — своим ключом
        # мусорные index/total не дают 500
        bad = await store.enqueue("test01", "screenshot")
        status, body = await call(s, "POST", "/api/result/test01", json={"task_id": bad, "index": "x", "total": "y", "output": "m"}, headers=k1)
        assert status == 200, (status, body)
        status, body = await call(s, "POST", f"/api/swarm/announce/test01", json={"module_id": module_id, "chunks": [0, 1, 2]}, headers=k1)
        assert status == 200 and json.loads(body)["accepted"] == 3, body
        status, body = await call(s, "POST", f"/api/swarm/serve/test01", headers=k1)
        assert status == 200
        status, body = await call(s, "GET", f"/api/swarm/meta/{module_id}")
        peers = json.loads(body)["peers"].get("0", [])
        assert any(p.get("id") == "test01" for p in peers), peers
        # base отправляется при serve и попадает в узлы
        await call(s, "POST", "/api/swarm/serve/test01?base=http://seed:9/", headers=k1)
        status, body = await call(s, "GET", f"/api/swarm/meta/{module_id}")
        assert any(p.get("base") == "http://seed:9/" for p in json.loads(body)["peers"].get("0", []))
        # метрика плохого сида
        await call(s, "GET", f"/api/swarm/chunk/{module_id}/0?bad=1&agent=test01", raw=True)
        # модуль-каталог и удаление
        status, body = await call(s, "GET", "/api/modules")
        assert module_id in body
        status, body = await call(s, "DELETE", f"/api/modules/{module_id}")
        assert status == 200
        status, body = await call(s, "GET", f"/api/swarm/meta/{module_id}")
        assert status == 404

        # скриншот частями: две части с index, потом — done и склейка
        shot = await store.enqueue("test01", "screenshot")
        status, body = await call(s, "POST", "/api/result/test01", json={"task_id": shot, "index": 0, "total": 2, "output": '{"name":"s.png","w":2,"h":2}'}, headers=k1)
        assert status == 200 and not json.loads(body)["complete"], body
        status, body = await call(s, "POST", "/api/result/test01", json={"task_id": shot, "index": 1, "total": 2, "output": "aGVsbG8="}, headers=k1)
        assert status == 200 and json.loads(body)["complete"], body
        t = await store.get_task(shot)
        assert t["status"] == "done", t["status"]
        assert await store.parts(shot) == ['{"name":"s.png","w":2,"h":2}', "aGVsbG8="]

        # index/total вне лимита — 400
        bad2 = await store.enqueue("test01", "screenshot")
        status, body = await call(s, "POST", "/api/result/test01", json={"task_id": bad2, "index": 999999, "total": 5}, headers=k1)
        assert status == 400, (status, body)

        # последний exe: 404 без сборки или 200 с байтами
        status, body = await call(s, "GET", "/api/agent/latest", raw=True)
        assert status in (200, 404), status

        # конкурентность: 20 параллельных регистраций и задач не теряются
        async def reg(i):
            return (await call(s, "POST", "/api/register", json={"id": f"c{i:02d}"}))[0]
        assert all(x == 200 for x in await asyncio.gather(*[reg(i) for i in range(20)]))
        status, body = await call(s, "GET", "/api/agents?limit=200")
        assert sum(f'"c{i:02d}"' in body for i in range(20)) == 20

        # одиночный агент: 200/404
        status, body = await call(s, "GET", "/api/agents/test01")
        assert status == 200 and "test01" in body
        status, _b = await call(s, "GET", "/api/agents/nope")
        assert status == 404

        # события: запись и чтение
        await store.add_event("test01", "pwd")
        assert (await store.events("test01"))[0]["cmd"] == "pwd"

        # лут: запись и чтение
        await store.add_loot("test01", "браузеры", "logins=3")
        rows = await store.loot("test01")
        assert rows and rows[0]["summary"] == "logins=3"

        # только http(s) для ссылки модуля (проверка через build уже была выше)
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
