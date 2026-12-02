"""
AI Crypto Shield — FastAPI application factory.
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from app.config import BASE_DIR, settings
from app.database import close_db, init_db
from app.api.v1 import accounts, agents_api, auth, checks, chain_api, network_api, privacy_api, risk, shield, system, wallets, ws

limiter = Limiter(key_func=get_remote_address, default_limits=[f"{settings.RATE_LIMIT_PER_MINUTE}/minute"])


@asynccontextmanager
async def lifespan(app: FastAPI):
    import asyncio

    await init_db()
    sync_task = None
    if settings.seed_peers_list:
        from chain.p2p import manager
        from app.services.chain_service import get_chain_service
        for p in settings.seed_peers_list:
            manager.add(p, "out")
        peers = list(settings.seed_peers_list)

        async def _sync_loop():
            svc = get_chain_service()
            while True:
                for p in svc.peer_urls():
                    await svc.sync_from_peer(p)
                await asyncio.sleep(5)

        sync_task = asyncio.create_task(_sync_loop())

    # Автоматический view-change по таймауту (только при включённом консенсусе)
    async def _view_loop():
        from app.services.chain_service import get_chain_service
        while True:
            await asyncio.sleep(3)
            try:
                svc = get_chain_service()
                cons = svc.consensus()
                if not cons.enabled:
                    continue
                tip = svc.chain.best_block()
                if not cons.should_view_change(tip.height):
                    continue
                nxt = cons.current_round(tip.height) + 1
                if not cons.is_proposer(tip.height, nxt):
                    continue
                cons.advance_round(tip.height)
                from chain.p2p import manager
                await manager.broadcast_block(tip.to_dict(), k=16)
                vote = cons.own_vote(tip.height, tip.hash(), nxt, "prevote")
                if vote:
                    await cons.broadcast(vote, svc.peer_urls())
            except Exception:
                continue

    view_task = asyncio.create_task(_view_loop())
    # Предобучение классификатора (для холодного старта)
    try:
        from ml.tx_classifier import TransactionClassifier
        from pathlib import Path
        model_path = Path(settings.MODELS_DIR) / "tx_classifier.json"
        clf = TransactionClassifier()
        if not clf.load(model_path):
            clf.train_on_synthetic_data(2000)
            clf.save(model_path)
    except Exception:
        pass
    yield
    if sync_task:
        sync_task.cancel()
    if view_task:
        view_task.cancel()
    await close_db()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.VERSION,
        description=(
            "AI-Powered Cryptocurrency Security Shield — защита крипто-активов "
            "от ИИ-угроз: оценка риска транзакций, детекция фишинга, аудит "
            "контрактов, поведенческая аутентификация, мониторинг аномалий."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # Rate limiting
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    app.add_middleware(SlowAPIMiddleware)

    # CORS
    _origins = settings.cors_origins_list
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_origins,
        allow_credentials=("*" not in _origins),
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > 2_000_000:
            return JSONResponse(status_code=413, content={"detail": "payload too large (max 2MB)"})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=()"
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response

    # Роутеры
    prefix = settings.API_PREFIX
    app.include_router(system.router, prefix=prefix)
    app.include_router(auth.router, prefix=prefix)
    app.include_router(risk.router, prefix=prefix)
    app.include_router(checks.phishing_router, prefix=prefix)
    app.include_router(checks.audit_router, prefix=prefix)
    app.include_router(checks.anomaly_router, prefix=prefix)
    app.include_router(checks.behavioral_router, prefix=prefix)
    app.include_router(shield.router, prefix=prefix)
    app.include_router(wallets.router, prefix=prefix)
    app.include_router(accounts.alerts_router, prefix=prefix)
    app.include_router(accounts.keys_router, prefix=prefix)
    app.include_router(ws.router, prefix=prefix)
    app.include_router(chain_api.router, prefix=prefix)
    app.include_router(privacy_api.router, prefix=prefix)
    app.include_router(agents_api.router, prefix=prefix)
    app.include_router(network_api.router, prefix=prefix)

    # Дашборд
    dash_dir = BASE_DIR / "dashboard"
    if dash_dir.exists():
        app.mount("/static", StaticFiles(directory=str(dash_dir)), name="static")

        @app.get("/", include_in_schema=False)
        async def dashboard():
            return FileResponse(str(dash_dir / "index.html"))

        @app.get("/about", include_in_schema=False)
        async def landing():
            return FileResponse(str(dash_dir / "landing.html"))

    # Обработчик ошибок
    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error" if settings.is_production else str(exc)},
        )

    return app


app = create_app()
