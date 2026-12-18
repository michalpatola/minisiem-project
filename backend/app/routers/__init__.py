"""
Pakiet routerów REST API systemu miniSIEM (`app/routers/`).

Zbiera i nadaje czytelne aliasy (`auth_router`, `siem_router`), aby `app/main.py`
mógł łatwo podpiąć oba moduły metodą `app.include_router(...)`.
"""
from app.routers.auth import router as auth_router
from app.routers.siem import router as siem_router

__all__ = [
    "auth_router",
    "siem_router",
]
