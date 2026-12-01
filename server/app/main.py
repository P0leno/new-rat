"""Точка входа сервера: API + Telegram-бот в одном процессе."""
import asyncio
import logging

from aiogram import Bot as TG, Dispatcher
from aiohttp import web

from . import api, bot as botmod, config, db, store

log = logging.getLogger("main")


async def prune_loop() -> None:
    while True:
        await asyncio.sleep(6 * 3600)
        try:
            n = await store.prune()
            if n:
                log.info("чистка: удалено задач %d", n)
        except Exception:
            log.exception("чистка")


async def serve_api() -> web.AppRunner:
    app = api.make_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, config.BIND_HOST, config.BIND_PORT, ssl_context=api.ssl_ctx())
    await site.start()
    log.info("api on %s:%s (tls=%s)", config.BIND_HOST, config.BIND_PORT, bool(api.ssl_ctx()))
    return runner


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not config.HOST_SECRET:
        raise SystemExit("HOST_SECRET не задан")
    if not config.PUBLIC_URL.startswith(("http://", "https://")):
        log.warning("PUBLIC_URL без http(s): %s", config.PUBLIC_URL)
    if "127.0.0.1" in config.PUBLIC_URL:
        log.warning("PUBLIC_URL=%s — снаружи до сервера не достучаться", config.PUBLIC_URL)
    try:
        await db.init()
    except OSError as exc:
        raise SystemExit(f"БД недоступна: {config.DB_PATH}: {exc}")
    runner = await serve_api()
    cleaner = asyncio.create_task(prune_loop())

    tg = TG(config.BOT_TOKEN) if config.BOT_TOKEN else None
    dp = None
    if tg is not None:
        ui = botmod.Bot(tg)
        dp = Dispatcher()
        dp.include_router(botmod.build_router(ui))
        api.register_bot(ui)

    try:
        if dp is not None:
            await dp.start_polling(tg)
        else:
            await asyncio.Event().wait()
    finally:
        log.info("остановка")
        if dp is not None:
            try:
                await dp.stop_polling()
            except Exception:
                log.exception("stop_polling")
        cleaner.cancel()
        await runner.cleanup()
        await db.close()


def run() -> None:
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        pass
