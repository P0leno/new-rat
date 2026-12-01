# new-rat

Модульный RAT под Windows (x64, Win10/11) с управлением через Telegram. Стейдж-0 «заглушка» → модули (кейлоггер, кражи, инжект, L3-ботнет), раздача модулей роем (чанки + Ed25519).

* `docs/PLAN.md` — план, `docs/SWARM.md` — мультихостинг, `docs/BUILD.md` — сборка/эксплуатация
* `docs/HANDOFF.md` — состояние, `docs/WINDOWS_TEST.md` — ручная проверка

## Архитектура

Telegram → сервер (Python, aiohttp + aiogram, SQLite) → агент (Go). Модули — чанки 64 КБ с деревом BLAKE3 и подписью Ed25519; скачавшие модуль агенты становятся сид-бордами (встроенный раздатчик `/c/`). Опрос 2 с, в покое сон 30–90 мин ±30% с пробуждением по задаче.

## Сервер

```bash
cd server
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env    # BOT_TOKEN, ADMIN_IDS, HOST_SECRET
.venv/bin/python -m app
```

## Агент

Собирается из бота («📦 Собрать агент»; GUI-подсистема, UPX/garble при наличии) или вручную — `docs/BUILD.md`.

## Команды

`/help` — полный список. Кратко:

| Где | Что |
|---|---|
| Меню | ПК, статус, сборка, добыча, модули, помеченные |
| Карточка ПК | Shell, Инфо, Файлы, Процессы, Сбор данных, Система, История, События |
| Файлы | PWD, LS, скачать/загрузить, поиск по маске, документы, буфер |
| Сбор | Браузеры, Креды, TG-сессия, Кошельки, Игры (Steam/Discord), VPN, «Всё» |
| Система | Клавиши, Слова, Сети, kill, скрин, железо, профиль, сон/питание, конфиг, обновить/переустановить, модули, URL, сообщение, буфер |
| Текст | `/module <имя> [ver] [exe|dll|reflect]` + файл, `/module_url`, `/tdata [пароль]`, `/flood …`, `/flood_stop`, `/find`, `/export`, `/cleanup`, `/loot`, `/flagged` |

## Проверка

```bash
cd server && .venv/bin/python tests/test_api.py && .venv/bin/python tests/test_tdata.py && .venv/bin/python tests/test_bot.py
cd agent && GOOS=windows go vet -unsafeptr=false ./... && go test ./internal/blake3/
```

## Статус

M0–M7 + автономные блоки: персистентность, шина модулей и рой, кейлоггер/стеммер, рефлективный инжект, кражи (TG tdata-разбор, браузеры, кошельки, Steam/Discord, VPN, документы), DDoS, лут, harvest, self-heal, служба, авто-обновление, UI-разделы. Диагностика — кросс-сборка; ручной прогон — `docs/WINDOWS_TEST.md`.
