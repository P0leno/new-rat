"""Модули: нарезка на чанки 64 КБ, хэши BLAKE3, дерево Меркла и подпись Ed25519.

Манифест (JSON) подписывается; агент проверяет подпись и дерево, затем качает чанки
у сид-бордов (docs/SWARM.md). Ключ сервера создаётся при первом обращении.
"""
import base64
import hashlib
import json
import secrets
import time

import blake3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import config, db

CHUNK_SIZE = 64 * 1024


class ModuleError(Exception):
    pass


class BadChunk(ModuleError):
    """Чанк не сошёлся по хэшу — сид-борд отметается."""


def _key() -> Ed25519PrivateKey:
    path = config.SWARM_KEY
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.write_bytes(raw)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def public_key() -> bytes:
    return _key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def tree_hash(hashes: list[str]) -> str:
    """Корень дерева Меркла над хэшами чанков (порядок листьев значим)."""
    level = [bytes.fromhex(h) for h in hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [blake3.blake3(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


def _manifest_bytes(m: dict) -> bytes:
    return json.dumps({k: v for k, v in m.items() if k != "sig"}, separators=(",", ":"), sort_keys=True).encode()


def verify_manifest(m: dict) -> None:
    """Проверка подписи и целостности полей манифеста."""
    try:
        sig = base64.b64decode(m["sig"])
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(m["pub"]))
        hashes = json.loads(base64.b64decode(m["hashes"]))
    except (KeyError, ValueError) as exc:
        raise ModuleError(f"manifest: {exc}") from exc
    if pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) != public_key():
        raise ModuleError("manifest: чужой ключ")
    try:
        pub.verify(sig, _manifest_bytes(m))
    except Exception as exc:
        raise ModuleError("manifest: подпись не сходится") from exc
    if len(hashes) != m.get("chunks") or tree_hash(hashes) != m.get("tree_hash"):
        raise ModuleError("manifest: дерево хэшей не сходится")


async def store_module(name: str, blob: bytes, version: str, kind: str = "exe") -> dict:
    if not blob:
        raise ModuleError("пустой модуль")
    module_id = secrets.token_hex(8)
    hashes = [blake3.blake3(blob[i:i + CHUNK_SIZE]).hexdigest() for i in range(0, len(blob), CHUNK_SIZE)]
    manifest = {
        "module_id": module_id,
        "name": name,
        "version": version,
        "kind": kind,
        "size": len(blob),
        "chunk_size": CHUNK_SIZE,
        "chunks": len(hashes),
        "tree_hash": tree_hash(hashes),
    }
    manifest["pub"] = base64.b64encode(public_key()).decode()
    manifest["sig"] = base64.b64encode(_key().sign(_manifest_bytes(manifest))).decode()
    # целостность при чтении: дерево из hashes должно дать tree_hash
    manifest["hashes"] = base64.b64encode(json.dumps(hashes).encode()).decode()
    conn = await db.open()
    try:
        await conn.execute("BEGIN IMMEDIATE")
        await conn.execute(
            "INSERT INTO modules (module_id, version, size, chunk_size, chunks, tree_hash, manifest, name, created_at, kind)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (module_id, version, len(blob), CHUNK_SIZE, len(hashes), manifest["tree_hash"],
             json.dumps(manifest).encode(), name, int(time.time()), kind),
        )
        for i, h in enumerate(hashes):
            await conn.execute(
                "INSERT INTO chunks (module_id, n, hash, data) VALUES (?,?,?,?)",
                (module_id, i, h, blob[i * CHUNK_SIZE:(i + 1) * CHUNK_SIZE]),
            )
        await conn.commit()
    finally:
        await conn.rollback()
    return manifest_with_hashes(manifest, hashes)


def manifest_with_hashes(m: dict, hashes: list[str]) -> dict:
    out = {k: v for k, v in m.items() if k != "hashes"}
    out["hashes"] = hashes
    return out


async def get_module(module_id: str):
    return await db.fetchone("SELECT * FROM modules WHERE module_id = ?", (module_id,))


async def list_modules() -> list:
    return await db.fetchall("SELECT module_id, name, version, kind, size, chunks, created_at FROM modules ORDER BY created_at DESC")


async def delete_module(module_id: str) -> bool:
    if await get_module(module_id) is None:
        return False
    await db.execute("DELETE FROM modules WHERE module_id = ?", (module_id,))
    return True


async def meta(module_id: str) -> dict | None:
    row = await get_module(module_id)
    if row is None:
        return None
    m = json.loads(row["manifest"])
    peers = await db.fetchall(
        "SELECT n, agent_id, good, bad FROM peers WHERE module_id = ? AND good > 0"
        " ORDER BY bad ASC, good DESC LIMIT 500",
        (module_id,),
    )
    by_chunk: dict[str, list[str]] = {}
    for p in peers:
        by_chunk.setdefault(str(p["n"]), []).append(p["agent_id"])
    return {"manifest": m, "peers": by_chunk, "server_has": True}


async def chunk(module_id: str, n: int) -> tuple[bytes, str] | None:
    row = await db.fetchone("SELECT data, hash FROM chunks WHERE module_id = ? AND n = ?", (module_id, n))
    return (bytes(row["data"]), row["hash"]) if row else None


async def announce(agent_id: str, module_id: str, indices: list[int]) -> int:
    """Агент заявляет, что держит чанки. Возвращает число принятых."""
    if await get_module(module_id) is None:
        return 0
    now = int(time.time())
    conn = await db.open()
    try:
        for n in indices[:10000]:
            await conn.execute(
                "INSERT INTO peers (module_id, n, agent_id, good, updated_at) VALUES (?,?,?,1,?)"
                " ON CONFLICT(module_id, n, agent_id) DO UPDATE SET good=good+1, updated_at=excluded.updated_at",
                (module_id, int(n), agent_id, now),
            )
        await conn.commit()
    finally:
        await conn.rollback()
    return len(indices[:10000])


async def bad_peer(module_id: str, n: int, agent_id: str) -> None:
    await db.execute(
        "INSERT INTO peers (module_id, n, agent_id, bad, updated_at) VALUES (?,?,?,1,?)"
        " ON CONFLICT(module_id, n, agent_id) DO UPDATE SET bad=bad+1, updated_at=excluded.updated_at",
        (module_id, n, agent_id, int(time.time())),
    )


def sha256(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()
