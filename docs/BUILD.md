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

* Сейчас агент — для локальных тестов: `config.json` ищется рядом с exe, в `%APPDATA%\newrat`, в `%ProgramData%\newrat`; state и лог пишутся в `%APPDATA%\newrat\`.
* Ограничение размера тела запроса — 8 МиБ (файлы через base64; M1 расширит).

## Проверка API

Самодостаточно: тест сам поднимает сервер на свободном порту с временной БД.

```bash
cd server && .venv/bin/python tests/test_api.py
```

Если сервер и БД уже подняты снаружи, задайте `BASE` (и `PORT` для запуска) — тест их не трогает.

## Модули

Модули кладутся на сервер ботом: `/module <имя> [версия]`, затем прислать файл. Сервер сам
режет его на чанки 64 КБ, строит дерево BLAKE3 и подписывает манифест Ed25519
(ключ — `server/data/swarm_ed25519.key`, создаётся сам; pub кладётся в zip рядом с exe).
`/modules` — список, `/mdelete <id>` — удалить.

Агент скачивает чанки через `cmd=module {"module_id": "..."}`, проверяет подпись/дерево и
держится сид-бордом.

## Исполнение модулей (M3)

Вид модуля задаётся при загрузке: `/module <имя> [ver] [exe|dll]` (по умолчанию `exe`) и
подписывается в манифесте. Запуск — кнопкой «▶️ Запустить модуль» или командой
`module_run {"module_id": "..."}`:

* `exe` — процесс из `%TEMP%`, stdout/stderr собираются (до 64 КБ, таймаут 5 мин), код выхода в ответ;
* `dll` — `LoadLibrary` и экспорт `Run()` (без рефлективного маппинга — это M5).

Неподписанный/битый модуль не запускается: подпись и дерево проверяются до выполнения.

## Установка на жертве (M2)

При первом запуске агент копирует себя в `%ProgramData%\Microsoft\Crypto\RSA\<GUID>`,
ставит атрибуты hidden+system, прописывает автозапуск (Run-ключ, задача «при входе»,
служба `WindowsDriverFoundation`, WMI-подписка на winlogon), запускает копию и завершается.
Если прав мало — пробует `ShellExecute runas` (UAC один раз).

В покое агент спит 30–90 мин ±30% и просыпается по задаче (сервер держит задачу до `TASK_TTL_SEC`).
Для отладки: `install: true` в `config.json` — остаться на месте, без переноса и автозапуска,
и опрашивать сервер каждые 2 с.
