"""
Pakiet modeli bazodanowych SQLAlchemy 2.0.

Import modułów `user` oraz `siem` ma efekt uboczny w postaci zarejestrowania
wszystkich klas ORM (dziedziczących po `Base`) w obiekcie `Base.metadata`.
Dzięki temu `Base.metadata.create_all(bind=engine)` w `main.py` i `seed.py`
automatycznie tworzy wszystkie 6 tabel (`users`, `hosts`, `log_sources`,
`log_archives`, `ip_registry`, `alerts`) w bazie SQLite.
"""
from app.models.user import User
from app.models.siem import Alert, Host, IPRegistry, LogArchive, LogSource

# `__all__` określa kompletny publiczny interfejs pakietu `app.models`.
__all__ = [
    "User",
    "Host",
    "LogSource",
    "LogArchive",
    "IPRegistry",
    "Alert",
]
