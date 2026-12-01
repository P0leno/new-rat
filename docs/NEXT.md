# NEXT — по M0-ревью (сделать первым)

Ревью прошло, находки ниже. Сделать аккуратно, каждый пункт можно отдельным комком.

## P0

1. **Имя бинаря в zip** — всегда `agent.exe`, независимо от OS сборщика (`builder.agent_name` → константа для zip).
2. **Конфиг/состояние на Windows** — `LoadConfig`/`statePath`: сначала рядом с exe, если не пишется — `%APPDATA%\newrat\`; путь к state через temp+Rename (атомарно). **`config.json` поиск**: exe-dir → APPDATA → `%ProgramData%`.
3. **Запись state только после успешной регистрации**, не во время генерации id.
4. **register** — upsert (уже так в рабочей копии, проверить), pid через try/int; вернуть 500 не вместо 200.
5. **Логи агента в файл** (`%APPDATA%\newrat\agent.log`, ротация) — сейчас лог уходит в никуда при `-mwindows`.

## P1 — задачи/гонки

6. **Перевыдача зависших**: `picked` старше `TASK_TTL_SEC` → `new` (уже заготовлено в `store.next_task`).
7. **Ownership**: агент шлёт свой per-agent `token` из register в заголовке `X-Key`; `POST /api/result/{agent_id}` сверяет `task.agent_id` (заготовлено в `api.py`). Обновить агент: хранить token в state, слать `X-Key`.
8. Одно общее соединение SQLite для процесса + `busy_timeout` (в рабочей копии).
9. **Ошибки shell** — показывать оператору (код выхода в ответ), не превращать в молчание 30с.

## P1 — бот

10. `on_path` и `on_download` регистрируются в роутере (сейчас только `on_shell`/`on_upload` снаружи, `on_path`/`on_download` потеряны).
11. Текстовые фильтры: `F.text & ~F.text.startswith("/")`, документы — `F.document`. Стикеры не должны давать «Это не документ».
12. `cq.answer()` в начале каждого callback; если `cq.message is None` — слать новое, не `edit_text`.
13. Экранировать HTML (`ip`, `username`, `hostname`) во всех выводах.

## P1 — файлы/лимиты

14. Агент: `filepath.Base(name)` при upload, санитизация; `Stat` перед чтением download, лимит 4 МиБ; UTF-8-осознанная обрезка вывода shell.
15. Сервер: JSON-ошибки (middleware уже), 413 на превышении тела; `TASK_TTL_SEC` применять.
16. `/api/build?url` — только http/https (сделано).

## P2

17. `handle` — `defer recover()`, dial-timeout, джиттер бэкоффа.
18. `client_ip` — последний адрес XFF (сделано: последний).
19. В тестах — отдельная БД (не боевая).
