import asyncio

import aiohttp

BASE = __import__("os").getenv("BASE", "http://127.0.0.1:8099")
SECRET = "test-secret"


def h(**extra):
    return {"X-Secret": SECRET, **extra}


async def call(session, method, path, **kw):
    async with session.request(method, BASE + path, headers=h(), **kw) as resp:
        body = await resp.text()
        return resp.status, body


async def main():
    async with aiohttp.ClientSession() as s:
        async with s.request("GET", BASE + "/api/agents") as resp:  # без секрета
            assert resp.status == 401, resp.status
        status, body = await call(s, "POST", "/api/register",
                                  json={"id": "test01", "hostname": "box", "username": "u", "os": "windows/amd64",
                                        "version": "t", "pid": 1})
        assert status == 200, body
        status, body = await call(s, "GET", "/api/task/test01")
        assert status == 200 and '"task": null' in body, body
        status, agents = await call(s, "GET", "/api/agents")
        assert status == 200 and '"test01"' in agents
        print("api ok")


asyncio.run(main())
