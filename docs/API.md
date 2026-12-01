# API

Базовые правила: JSON, коды 200/400/401/403/404/409/413/429/500, ошибки — `{"error"}`.

## Авторизация

* `X-Secret` — общий секрет хоста (`HOST_SECRET`): регистрация, всё админское.
* `X-Key` — персональный токен агента (из `/api/register`): только его `/api/task/<id>`,
  `/api/result/<id>`, `/api/swarm/announce/<id>`, `/api/swarm/serve/<id>`, `/api/swarm/chunk/…`.
* `/healthz` — без авторизации.

## Агент

| Метод | Путь | Что |
|---|---|---|
| POST | /api/register | `{id?, hostname, username, os, version, pid}` → `{id, token}`; upsert, новый токен |
| GET | /api/task/{agent_id} | `{task}` или `{task:null}`; перевыдаёт зависшие по TTL |
| POST | /api/result/{agent_id} | `{task_id, output/error}`; части: `{index,total,output}` |
| GET | /api/agent/latest | байты exe + `X-Version` (404 без сборки) |
| GET | /api/build?url= | zip агента (http/https) |

## Рой/модули (админ)

| Метод | Путь | Что |
|---|---|---|
| POST | /api/modules?name=&version=&kind=| тело-бинарь → `{module_id, pub, tree_hash, chunks}` |
| GET | /api/modules | каталог |
| DELETE | /api/modules/{id} | удалить |
| GET | /api/swarm/meta/{id} | подписанный манифест + `peers` (id, base) |
| GET | /api/swarm/chunk/{id}/{n} | чанк; `?bad=1&agent=` — отметить плохого сида |
| POST | /api/swarm/announce/{agent_id} | `{module_id, chunks:[int]}` |
| POST | /api/swarm/serve/{agent_id}?base= | отметка сида и его адрес |

## Админ

| Метод | Путь | Что |
|---|---|---|
| GET | /api/agents?limit=&offset=&online=&flag= | список |
| GET | /api/agents/{id}/tasks | история |
| POST | /api/agents/{id}/note | `{note, flag}` |

## Ограничения

* Тело 8 МиБ, чанки результатов ≤ `MAX_PARTS` (5000), регистрации ≤ `REG_PER_MIN` (429).
* Гео IP — опционально (`GEO`), внешний ip-api.com.
