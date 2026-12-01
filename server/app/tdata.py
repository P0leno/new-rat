"""Расшифровка tdata Telegram Desktop (актуальный формат tdesktop).

Источник схемы — opentele (td/storage.py, td/tdesktop.py, td/account.py). Покрытие:
нет пароля / локальный пароль (PBKDF2-SHA512, 100k итераций) / MTP-ключ.
Главное — извлечение 256-байтного MTP-ключа сессии; JSON-конфиги tdata — не цель.

Файлы tdata: magic "TDF$", версия u32, тело, md5-хвост 16.
Шифр — IGE-AES-256; ключ/IV для IGE — prepareAES_oldmtp(16-байтный «key128»).
"""

import hashlib
import os
import struct
from dataclasses import dataclass

TDF_MAGIC = b"TDF$"
HEADER = 8  # magic + version
TAIL = 16   # md5


class TdataError(Exception):
    pass


# ---------- AES-IGE ----------

def _ige_crypt(key: bytes, iv: bytes, data: bytes, decrypt: bool) -> bytes:
    """Точно по tgcrypto ige256.c: при дешифровке iv1/iv2 переставлены."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    if len(data) % 16 or len(iv) != 32:
        raise TdataError("IGE: длины")
    if decrypt:
        iv1, iv2 = iv[16:], iv[:16]
        op = Cipher(algorithms.AES(key), _ecb()).decryptor()
    else:
        iv1, iv2 = iv[:16], iv[16:]
        op = Cipher(algorithms.AES(key), _ecb()).encryptor()
    out = bytearray()
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        buf = op.update(bytes(a ^ b for a, b in zip(chunk, iv1)))
        out += bytes(a ^ b for a, b in zip(buf, iv2))
        iv1, iv2 = bytes(out[i:i + 16]), chunk
    return bytes(out)


def _ecb():
    from cryptography.hazmat.primitives.ciphers import modes
    return modes.ECB()


# ---------- tdesktop-крипта (auth.py) ----------

def prepare_aes_oldmtp(auth_key: bytes, msg_key: bytes) -> tuple[bytes, bytes]:
    """aesKey/aesIv из 256-байтного authKey и 16-байтного key128 (send=False, x=8)."""
    if len(auth_key) != 256 or len(msg_key) != 16:
        raise TdataError("prepareAES_oldmtp: длины")
    x = 8
    a = hashlib.sha1(msg_key + auth_key[x:x + 32]).digest()
    b = hashlib.sha1(auth_key[x + 32:x + 48] + msg_key + auth_key[x + 48:x + 64]).digest()
    c = hashlib.sha1(auth_key[x + 64:x + 96] + msg_key).digest()
    d = hashlib.sha1(msg_key + auth_key[x + 96:x + 128]).digest()
    aes_key = a[:8] + b[8:20] + c[4:16]
    aes_iv = a[8:20] + b[:8] + c[16:20] + d[:8]
    return aes_key, aes_iv


def aes_encrypt_local(src: bytes, auth_key: bytes, key128: bytes) -> bytes:
    k, iv = prepare_aes_oldmtp(auth_key, key128)
    return _ige_crypt(k, iv, src, False)


def aes_decrypt_local(src: bytes, auth_key: bytes, key128: bytes) -> bytes:
    k, iv = prepare_aes_oldmtp(auth_key, key128)
    return _ige_crypt(k, iv, src, True)


def write_encrypted(plain: bytes, auth_key: bytes) -> bytes:
    """Реверс decrypt_local: [size u32][данные][выравнивание], key128 = sha1(блок)[:16]."""
    body = struct.pack("<I", len(plain) + 4) + plain  # size — весь буфер с шапкой
    if len(body) & 0x0F:
        body += b"\0" * (16 - len(body) % 16)
    key128 = hashlib.sha1(body).digest()[:16]
    return key128 + aes_encrypt_local(body, auth_key, key128)


def decrypt_local(encrypted: bytes, auth_key: bytes) -> bytes:
    """key128(16) — SHA1-хэш блока, служит и для IGE-ключа, и для проверки."""
    if len(encrypted) <= 16 or len(encrypted) & 0x0F:
        raise TdataError("DecryptLocal: размер")
    key128, data = encrypted[:16], encrypted[16:]
    dec = aes_decrypt_local(data, auth_key, key128)
    if hashlib.sha1(dec).digest()[:16] != key128:
        raise TdataError("DecryptLocal: неверный ключ")
    (size,) = struct.unpack("<I", dec[:4])
    if size < 4 or size > len(dec):
        raise TdataError("DecryptLocal: размер данных")
    return dec[4:size]  # size включает 4-байтную шапку


def create_local_key(salt: bytes, passcode: bytes = b"") -> bytes:
    """td.Storage.CreateLocalKey: PBKDF2-SHA512, 100k (1 если пароль пуст)."""
    inner = hashlib.sha512(salt)
    inner.update(passcode)
    inner.update(salt)
    iters = 1 if not passcode else 100_000
    return hashlib.pbkdf2_hmac("sha512", inner.digest(), salt, iters, 256)


# ---------- файлы ----------

def read_file(path: str) -> tuple[int, bytes]:
    """ReadFile: magic/version, проверка md5-хвоста. Возвращает (версия, тело)."""
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) < HEADER + TAIL:
        raise TdataError("файл короток")
    if raw[:4] != TDF_MAGIC:
        raise TdataError("нет magic TDF$")
    version = struct.unpack("<I", raw[4:8])[0]
    body, tail = raw[HEADER:-TAIL], raw[-TAIL:]
    want = hashlib.md5(body + struct.pack("<I", len(body)) + struct.pack("<I", version) + TDF_MAGIC).digest()
    if want != tail:
        raise TdataError("md5 файла не сходится")
    return version, body


def read_string(data: bytes, off: int) -> tuple[bytes, int]:
    """QDataStream::operator>> для QByteArray: u32 длина (0xFFFFFFFF=null) + данные."""
    (n,) = struct.unpack("<I", data[off:off + 4])
    off += 4
    if n == 0xFFFFFFFF:
        return b"", off
    if off + n > len(data):
        raise TdataError("строку не дочитать")
    return data[off:off + n], off + n


# ---------- аккаунт ----------

@dataclass
class Account:
    index: int
    salt: bytes
    key128: bytes
    key_enc: bytes
    info_enc: bytes
    code: bytes = b""
    passcode: bytes = b""
    user_id: int = 0
    dc_id: int = 0


def _deobfuscate(raw: bytes, key128: bytes) -> bytes:
    if len(key128) != 4 or len(raw) < 4:
        raise TdataError("деобфускация: длины")
    filler = hashlib.sha1(key128 + raw[:4]).digest()
    return raw[4:] if len(raw) == 4 else bytes(
        b ^ filler[i % 20] for i, b in enumerate(raw[4:]))


def read_account(path: str, pk: bytes, index: int = 0) -> Account:
    """Файл-аккаунт (16-hex): salt(16) + keyEnc + infoEnc, оба — QDataStream-строки.
    keyEnc расшифровывается сальт-ключом (create_local_key(salt, passcode)).
    Внутри keyEnc — обфусцированные блоки [id u32][len u32][data] (1 = код-пароль, прочие см. выше)."""
    _, data = read_file(path)
    if len(data) < 20:
        raise TdataError("аккаунт короток")
    salt = data[:16]
    blocks_enc, off = read_string(data, 16)
    info_enc, _ = read_string(data, off)
    blocks = blocks_enc  # в файле блоки уже расшifrованы; шифруется только содержимое блоков
    acc = Account(index=index, salt=salt, key128=b"", key_enc=b"", info_enc=info_enc)
    off = 0
    while off + 8 <= len(blocks):
        bid, blen = struct.unpack("<II", blocks[off:off + 8])
        off += 8
        blob = blocks[off:off + blen]
        off += blen
        if bid == 1:
            acc.code = blob
        elif bid == 2:
            acc.key_enc = blob  # MTP-ключ (шифр), расшифровывается паролем
    return acc


def read_key_datas(tdata: str) -> tuple[bytes, bytes, bytes]:
    """key_datas: salt, keyEncrypted, infoEncrypted. Числа — raw QByteArray-строки.
    Иногда файл дополнительно завёрнут в TDF$ — поддерживаем оба варианта."""
    for name in ("key_datas", "key_data", "key_data1"):
        path = os.path.join(tdata, name)
        if os.path.isfile(path):
            with open(path, "rb") as f:
                raw = f.read()
            if raw[:4] == TDF_MAGIC:
                data = read_file(path)[1]
            else:
                data = raw
            salt, off = read_string(data, 0)
            key_enc, off = read_string(data, off)
            info_enc, _ = read_string(data, off)
            return salt, key_enc, info_enc
    raise TdataError("нет key_datas")


def accounts(tdata: str, passcode: bytes = b"") -> list[Account]:
    out: list[Account] = []
    for i, name in enumerate(sorted(os.listdir(tdata))):
        if len(name) != 16 or any(c not in "0123456789abcdefABCDEF" for c in name):
            continue
        try:
            path = os.path.join(tdata, name)
            _, raw = read_file(path)
            pk = create_local_key(raw[:16], passcode)
            out.append(read_account(path, pk, i))
        except TdataError:
            continue
    return out


# ---------- полная расшифровка ----------

@dataclass
class Unlocked:
    accounts: list[Account]
    local_key: bytes
    count: int


def unlock(tdata: str, passcode: str = "") -> Unlocked:
    salt, key_enc, info_enc = read_key_datas(tdata)
    passcode_key = create_local_key(salt, passcode.encode("utf-8"))
    local_key = decrypt_local(key_enc, passcode_key)
    info = decrypt_local(info_enc, local_key)
    (count,) = struct.unpack("<i", info[:4])
    if count < 0 or count > 1000:
        raise TdataError(f"странное число аккаунтов в инфо: {count}")
    accs = accounts(tdata, passcode.encode("utf-8"))
    for a in accs:
        pk = create_local_key(a.salt, passcode.encode("utf-8"))
        a.code = decrypt_local(a.code, pk) if a.code else b""  # провизионный код
        a.key_enc = decrypt_local(a.key_enc, pk)  # 256-байтный MTP-ключ
        if a.info_enc:
            try:
                a.info_enc = decrypt_local(a.info_enc, local_key)
                off = 4 + 4 * count + 4  # count, индексы, активный
                a.user_id = struct.unpack("<q", a.info_enc[off:off + 8])[0]
                a.dc_id = struct.unpack("<i", a.info_enc[off + 8:off + 12])[0]
            except (TdataError, struct.error):
                a.info_enc = b""
    return Unlocked(accounts=accs, local_key=local_key, count=count)
