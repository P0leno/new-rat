"""Запуск сервера: python -m app  (из папки server)"""
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from .main import run  # noqa: E402

if __name__ == "__main__":
    run()
