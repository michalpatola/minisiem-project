"""
Pakiet modeli bazodanowych SQLAlchemy 2.0.

Import modułów `user` oraz `siem` ma efekt uboczny w postaci zarejestrowania
wszystkich klas ORM (dziedziczących po `Base`) w obiekcie `Base.metadata`.
Dzięki temu `Base.metadata.create_all(bind=engine)` w `main.py` i `seed.py`
wie, jakie tabele ma utworzyć w bazie SQLite.
"""
from app.models.user import User
from app.models.siem import Host

# `__all__` określa publiczny interfejs pakietu `app.models` (w Etapie 1 dopiszemy tu nowe modele).
__all__ = ["User", "Host"]
