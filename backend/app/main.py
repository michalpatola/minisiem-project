"""
Główny moduł aplikacji FastAPI dla systemu miniSIEM.

Gotowe w starterze (Zero-Edit Boot):
- Automatyczna inicjalizacja tabel SQLAlchemy 2.0 w cyklu życia `lifespan`.
- Konfiguracja polityki CORS zezwalająca na przesyłanie ciasteczek `HttpOnly` (`allow_credentials=True`).
- Rejestracja routera uwierzytelniania (`auth_router`) oraz routera domenowego (`siem_router`).
"""
from contextlib import asynccontextmanager  # Pozwala zdefiniować asynchroniczny menedżer cyklu życia aplikacji
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware  # Obsługa nagłówków CORS dla zapytań z innego portu (frontend:5500 -> API:8000)

from app.core.config import CORS_ORIGINS
from app.database import engine, Base
# Import `app.models` ładuje definicje klas ORM (User, Host itd.) do `Base.metadata`
# ZANIM `lifespan` wywoła `Base.metadata.create_all(bind=engine)`.
import app.models  # noqa: F401 - rejestracja metadanych wszystkich modeli w Base.metadata
from app.routers import auth_router, siem_router


# Funkcja `lifespan` uruchamia kod przed `yield` przy starcie serwera Uvicorn,
# a kod po `yield` (gdyby istniał) przy jego zamykaniu.
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Automatyczne utworzenie brakujących tabel w bazie SQLite przy starcie backendu.
    Base.metadata.create_all(bind=engine)
    yield


# Główna instancja aplikacji FastAPI — metadane (`title`, `description`, `version`)
# są widoczne w automatycznej dokumentacji Swagger UI pod adresem `/docs`.
app = FastAPI(
    title="miniSIEM REST API",
    description=(
        "System monitorowania telemetrii maszyn (LOCAL / SSH), przyrostowego pobierania "
        "i archiwizacji logów w Apache Parquet oraz korelacji zdarzeń w bibliotece pandas."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# Middleware CORS (Cross-Origin Resource Sharing):
# Frontend działa na porcie 5500, a backend na 8000 — dla przeglądarki są to różne źródła (origins).
# Bez tego middleware przeglądarka zablokowałaby odpowiedzi Fetch API z backendu.
app.add_middleware(
    CORSMiddleware,
    # Jawna biała lista dozwolonych adresów (nie można użyć "*" razem z `allow_credentials=True`).
    allow_origins=CORS_ORIGINS,
    # Dodatkowo zezwalamy na dowolny lokalny port na localhost/127.0.0.1 w środowisku dev.
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    # Zezwolenie na przesyłanie ciasteczek sesyjnych `HttpOnly` (`credentials: "include"` w JS).
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Podpięcie modułowych routerów z katalogu `app/routers/`:
# - `auth_router`: ścieżki `/api/auth/*` (rejestracja, logowanie, wylogowanie, profil `/me`),
# - `siem_router`: ścieżki domenowe `/api/hosts*`, `/api/iocs*`, `/api/alerts`, telemetria i logi.
app.include_router(auth_router)
app.include_router(siem_router)


# Prosty publiczny endpoint kontrolny (healthcheck) pod adresem głównym `http://127.0.0.1:8000/`.
@app.get("/", tags=["Health"])
def root() -> dict:
    """Endpoint kontrolny stanu serwera (zwraca podstawową mapę tras w JSON)."""
    return {
        "status": "online",
        "service": "miniSIEM REST API",
        "docs_url": "/docs",
        "endpoints": {
            "auth": "/api/auth",
            "hosts": "/api/hosts",
            "iocs": "/api/iocs",
            "alerts": "/api/alerts",
        },
    }
