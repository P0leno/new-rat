# Сборка, запуск, публикация

## Требования

* Go 1.22+ (кросс-сборка под Windows работает с macOS/Windows/Linux)
* Python 3.11+

## Сервер

```bash
cd server
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env        # вписать BOT_TOKEN, ADMIN_IDS, HOST_SECRET
.venv/bin/python -m app
```

`BOT_TOKEN` — от @BotFather, `ADMIN_IDS` — свой TG id, `HOST_SECRET` — случайная строка (`openssl rand -hex 24`).

## Агент

Сборка вручную:

```bash
cd agent
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../server/data/build/agent.exe ./cmd/agent
```

Или из бота: кнопка «Собрать агент» → приходит zip с `agent.exe`, `config.json` и `state.dat`. Распаковать рядом все три файла и запустить `agent.exe`.

## Публикация

`PUBLIC_URL` в `.env` должен указывать на адрес, доступный жертве (порт 8080 по https за реверс-прокси → `https://домен`), иначе агент не постучится.

## Заметки

* Сейчас агент — для локальных тестов: `config.json` лежит рядом с exe.
* Ограничение размера тела запроса — 8 МиБ (файлы через base64; M1 расширит).

## Проверка API

```bash
cd server && BASE=http://127.0.0.1:8099 .venv/bin/python tests/test_api.py
```
