"""
Model bazy danych reprezentujący użytkownika aplikacji (`User`).

Wersja dla miniSIEM:
- Zachowuje pełną zgodność z modułem uwierzytelniania z Laboratorium 03 (`auth.py`, `dependencies.py`).
- Rozszerza model o kolumnę `role` (`"ADMIN"` | `"ANALYST"`, domyślnie `"ANALYST"`),
  która służy do kontroli dostępu RBAC (Role-Based Access Control) na endpointach w `routers/siem.py`.
"""
from sqlalchemy import Integer, String
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class User(Base):
    """Tabela `users` przechowująca konta operatorów systemu miniSIEM."""

    # Nazwa fizycznej tabeli w bazie danych SQLite.
    __tablename__ = "users"

    # Klucz główny (autoinkrementowany identyfikator liczbowy) z indeksem.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # Unikalny login użytkownika (max 50 znaków); indeks przyspiesza wyszukiwanie przy logowaniu.
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    # Skrót hasła wygenerowany funkcją bcrypt (nigdy nie przechowujemy hasła jawnego!).
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    # Rola RBAC: domyślnie najniższe uprawnienia ("ANALYST" — zasada najmniejszego uprzywilejowania).
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="ANALYST")  # ADMIN | ANALYST
