"""Лёгкие проверки чистых функций бота: pretty на всех ветках не падает."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import bot  # noqa: E402


def main() -> None:
    cases = [
        None, "", "plain", "[1,2]", '{"a":1}',
        '[{"pid":1,"name":"x","title":"t"}]', '[{"laddr":"1:2","raddr":"3:4","pid":5}]',
        '[{"name":"f","dir":true}]', '[{"path":"C:/a","size":1}]',
        '{"modules":[]}', '{"modules":[{"id":"a","version":"1","chunks":0,"size":0}]}',
        '{"words":[{"word":"w","count":1}],"secrets":["p"]}', '{"running":true,"path":"a","bytes":1,"tail":"t"}',
        '{"hardware":{},"processes":[{"name":"a"}],"connections":[]}', '{"files":{"p":["x"]},"env":{"K":"v"}}',
        '{"pps":1,"target":"t","mode":"udp","spoof":false,"elapsed":1,"threads":1}',
        '{"running":false}', '{"signed":true}', "",
    ]
    for c in cases:
        out = bot.Bot.pretty(c)
        assert isinstance(out, str), c
    print("bot ok")


if __name__ == "__main__":
    main()
