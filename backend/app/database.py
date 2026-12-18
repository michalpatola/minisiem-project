"""
Konfiguracja bazy danych SQLite z wykorzystaniem SQLAlchemy 2.0.

Cyberbezpieczeństwo i architektura:
- Zastosowanie ORM (Object-Relational Mapping) automatycznie parametryzuje zapytania SQL,
  stanowiąc podstawową linię obrony przed wstrzykiwaniem kodu SQL (SQL Injection - CWE-89).
- `check_same_thread: False` jest wymogiem SQLite w środowiskach wielowątkowych/asynchronicznych
  takich jak FastAPI (gdzie jedno zapytanie HTTP może być obsługiwane w osobnym wątku puli).
"""
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from app.core.config import DATABASE_URL

# Silnik bazy danych (Engine) — zarządza pulą połączeń fizycznych do pliku `siem.db`.
# Dla SQLite wyłączamy domyślną blokadę wątku (`check_same_thread: False`), bo FastAPI
# uruchamia synchroniczne endpointy `def` w puli wątków roboczych.
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
)

# SQLite z powodów historycznych ma domyślnie WYŁĄCZONE sprawdzanie kluczy obcych (FOREIGN KEY).
# Listener `connect` włącza `PRAGMA foreign_keys=ON` dla każdego nowo otwieranego połączenia,
# dzięki czemu ograniczenia `ForeignKey(..., ondelete="CASCADE")` działają również po stronie silnika SQLite.
if DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

# Fabryka sesji bazodanowych (`SessionLocal()` tworzy nową sesję dla pojedynczego żądania HTTP):
# - `autocommit=False` — zmiany zapisują się w bazie dopiero po jawnym `db.commit()` (bezpieczne transakcje),
# - `autoflush=False` — kontrolujemy moment wysłania buforowanych operacji SQL do bazy.
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


# Nowoczesna klasa bazowa modeli w SQLAlchemy 2.0 (`DeclarativeBase`).
# Każda klasa modelu ORM (`User`, `Host`, ...) dziedziczy po `Base`,
# co automatycznie dopisuje jej definicję tabeli do rejestru `Base.metadata`.
class Base(DeclarativeBase):
    pass
