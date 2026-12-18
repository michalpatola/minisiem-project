"""
Skrypt pomocniczy inicjalizujący bazę danych SQLite (siem.db),
konta startowe ('admin' z rolą ADMIN oraz 'analyst' z rolą ANALYST)
oraz lokalny wpis hosta.

Skrypt jest idempotentny — można go uruchamiać wielokrotnie bez ryzyka
utworzenia duplikatów (przed dodaniem każdego rekordu sprawdza, czy już istnieje).

Uruchomienie w katalogu backend/:
    python seed.py
"""
import platform  # Rozpoznanie systemu operacyjnego (Windows / Linux / macOS)
import socket  # Odczyt nazwy sieciowej (hostname) bieżącej maszyny
from sqlalchemy import inspect, select, text

from app.database import engine, SessionLocal, Base
# Sam import pakietu `app.models` jest kluczowy mimo nieużywania nazwy wprost:
# rejestruje wszystkie klasy ORM w `Base.metadata`, dzięki czemu `create_all` utworzy ich tabele.
import app.models  # noqa: F401 - rejestracja metadanych wszystkich modeli
from app.models.user import User
from app.models.siem import Host
from app.core.security import hash_password

# Lista kont domyślnych w formacie krotek: (login, hasło_jawne_do_zahaszowania, rola_RBAC).
# Hasła nie trafiają do bazy w postaci jawnej — niżej są haszowane algorytmem bcrypt.
DEFAULT_USERS: list[tuple[str, str, str]] = [
    ("admin", "Admin123!", "ADMIN"),
    ("analyst", "Analyst123!", "ANALYST"),
]


def detect_local_os() -> str:
    """Mapuje nazwę systemu z `platform.system()` na wartości słownikowe projektu."""
    sys_name = platform.system().upper()
    if "WINDOWS" in sys_name:
        return "WINDOWS"
    # Na macOS `platform.system()` zwraca "Darwin" (nazwa jądra systemu).
    if "DARWIN" in sys_name:
        return "MACOS"
    return "LINUX"


def run_seed() -> None:
    """Tworzy brakujące tabele i wypełnia bazę minimalnymi danymi startowymi."""
    # Tworzy w SQLite wszystkie tabele zdefiniowane w modelach dziedziczących po `Base`
    # (jeśli tabela już istnieje, SQLAlchemy jej nie nadpisuje ani nie kasuje danych).
    Base.metadata.create_all(bind=engine)

    # Prosta migracja wsteczna: jeśli baza `siem.db` powstała ze starszego schematu (bez kolumny `role`
    # w tabeli `users`), dopisuje brakującą kolumnę z domyślną rolą 'ANALYST'.
    user_cols = {col["name"] for col in inspect(engine).get_columns("users")}
    if "role" not in user_cols:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'ANALYST'"))

    # Otwieramy sesję bazodanową w menedżerze kontekstu `with` — po wyjściu sesja zamknie się automatycznie.
    with SessionLocal() as db:
        # 1. Inicjalizacja kont startowych ('admin' i 'analyst')
        for username, plain_password, role in DEFAULT_USERS:
            # Zapytanie w nowym stylu SQLAlchemy 2.0 (`select()` + `db.scalars().first()`).
            existing_user = db.scalars(
                select(User).where(User.username == username)
            ).first()

            if not existing_user:
                # Konto nie istnieje -> tworzymy nowy obiekt ORM z hasłem zahaszowanym przez bcrypt.
                user_obj = User(
                    username=username,
                    hashed_password=hash_password(plain_password),
                    role=role,
                )
                db.add(user_obj)
                print(
                    f"[OK] Utworzono konto startowe: '{username}' "
                    f"(hasło: '{plain_password}', rola: '{role}')"
                )
            else:
                # Konto już istnieje -> pilnujemy tylko, żeby rola zgadzała się ze specyfikacją.
                if existing_user.role != role:
                    existing_user.role = role
                print(f"[INFO] Konto '{username}' (rola: '{role}') już istnieje w bazie.")

        # 2. Inicjalizacja wpisu maszyny lokalnej (tryb LOCAL), jeśli jeszcze żadnej nie dodano
        existing_local = db.scalars(
            select(Host).where(Host.connection_mode == "LOCAL")
        ).first()

        if not existing_local:
            local_host = Host(
                # Nazwa komputera z systemu operacyjnego (lub wartość zapasowa "localhost-node").
                hostname=socket.gethostname() or "localhost-node",
                ip_address="127.0.0.1",
                os_type=detect_local_os(),
                connection_mode="LOCAL",
                ssh_user=None,  # Dla maszyny lokalnej nie używamy SSH
                ssh_port=22,
                is_active=True,
            )
            db.add(local_host)
            print(f"[OK] Dodano maszynę lokalną: {local_host.hostname} ({local_host.os_type}, LOCAL)")

        # Zatwierdzenie (commit) całej transakcji w pliku `siem.db`.
        db.commit()


if __name__ == "__main__":
    run_seed()
