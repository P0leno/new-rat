"""Проверка расшифровки tdata на синтетической «фабрике» (обратные шифры)."""
import os
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import tdata as T  # noqa: E402

PASS = "qwerty"


prepare_encrypted = T.write_encrypted


def write_tdf(path: Path, body: bytes, version: int = 2) -> None:
    md5 = T.hashlib.md5(body + struct.pack("<I", len(body)) + struct.pack("<I", version) + T.TDF_MAGIC).digest()
    path.write_bytes(T.TDF_MAGIC + struct.pack("<I", version) + body + md5)


def qstr(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def build_tdata(root: Path, passcode: str = "") -> bytes:
    """Собирает tdata; возвращает настоящий MTP-ключ аккаунта."""
    salt = os.urandom(32)
    local_key = os.urandom(256)
    pass_key = T.create_local_key(salt, passcode.encode())
    write_tdf(root / "key_datas", qstr(salt) + qstr(prepare_encrypted(local_key, pass_key))
              + qstr(prepare_encrypted(struct.pack("<ii", 1, 0), local_key)))

    acc_salt = os.urandom(16)
    acc_pass_key = T.create_local_key(acc_salt, passcode.encode())
    mtp_key = os.urandom(256)
    blocks = b"".join(struct.pack("<II", bid, len(b)) + b for bid, b in
                      [(1, prepare_encrypted(b"11111", acc_pass_key)), (2, prepare_encrypted(mtp_key, acc_pass_key))])
    acc = acc_salt + qstr(blocks) + qstr(prepare_encrypted(mtp_key, local_key))
    write_tdf(root / ("a" * 16), acc)
    return mtp_key


def main() -> None:
    # без пароля
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        mtp = build_tdata(root)
        res = T.unlock(str(root))
        assert res.count == 1 and len(res.accounts) == 1
        assert res.accounts[0].key_enc == mtp, "MTP-ключ не совпал"
        assert res.accounts[0].info_enc, "info не расшифрован"

    # с паролем, неверный — ошибка
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        mtp = build_tdata(root, PASS)
        assert T.unlock(str(root), PASS).accounts[0].key_enc == mtp
        try:
            T.unlock(str(root), "wrong")
        except T.TdataError:
            pass
        else:
            raise AssertionError("неверный пароль принят")

    # битый md5
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        build_tdata(root)
        p = root / "key_datas"
        raw = bytearray(p.read_bytes())
        raw[-1] ^= 0xFF
        p.write_bytes(raw)
        try:
            T.read_key_datas(str(root))
        except T.TdataError:
            pass
        else:
            raise AssertionError("битый md5 принят")
    print("tdata ok")


main()
