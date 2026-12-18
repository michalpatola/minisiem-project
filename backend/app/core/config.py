"""
Konfiguracja aplikacji miniSIEM (app/core/config.py).

Centralne miejsce odczytu wszystkich ustawień z lokalnego pliku `backend/.env`
(z bezpiecznymi wartościami domyślnymi w razie braku zmiennej).

Bezpieczeństwo (OWASP A02:2025):
- Zmienne środowiskowe są wczytywane z lokalnego pliku `.env` (wykluczonego w `.gitignore`).
- Poświadczenia SSH (klucz prywatny lub hasło) nigdy nie są zapisywane w bazie SQLite
  ani w kodzie źródłowym.
"""
import os  # Odczyt zmiennych środowiskowych systemu przez `os.getenv`
from pathlib import Path  # Obiektowa, niezależna od systemu operacyjnego obsługa ścieżek plików
from dotenv import load_dotenv  # Ładuje pary KLUCZ=WARTOŚĆ z pliku `.env` do `os.environ`

# Wyznaczenie katalogu głównego backendu (`backend/`):
# `__file__` to `backend/app/core/config.py`, więc:
# parents[0] = `backend/app/core`, parents[1] = `backend/app`, parents[2] = `backend`.
BACKEND_DIR: Path = Path(__file__).resolve().parents[2]

# Wczytanie zmiennych z `backend/.env` do pamięci procesu (jeśli plik istnieje).
load_dotenv(BACKEND_DIR / ".env")

# Katalog archiwum plików Apache Parquet (`backend/storage/`).
# `.resolve()` zamienia ścieżkę na bezwzględną i kanoniczną (wymagane do ochrony Path Traversal w `LogAnalyzer`).
# `mkdir(parents=True, exist_ok=True)` tworzy katalog automatycznie przy pierwszym uruchomieniu.
STORAGE_DIR: Path = (BACKEND_DIR / "storage").resolve()
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

# Parametry tokenów JWT (używane przez `app/core/security.py`):
# - `SECRET_KEY`: klucz prywatny do podpisu HMAC-SHA256 (w `.env` min. 32 znaki),
# - `ALGORITHM`: algorytm podpisu (domyślnie HS256),
# - `ACCESS_TOKEN_EXPIRE_MINUTES`: czas ważności tokena w minutach (claim `exp`).
SECRET_KEY: str = os.getenv(
    "SECRET_KEY",
    "dev-only-minisiem-jwt-key-change-in-dotenv-min-32-bytes",
)
ALGORITHM: str = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

# Ścieżka połączenia do bazy danych SQLite (domyślnie plik `siem.db` w bieżącym katalogu `backend/`).
DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./siem.db")

# Parametry połączeń zdalnych SSH (`paramiko` / `RemoteClient`):
# Wyrażenie `os.getenv(...) or None` zamienia pusty napis `""` z pliku `.env` na `None`,
# dzięki czemu `paramiko` nie próbuje np. otwierać pustej ścieżki jako pliku klucza.
SSH_DEFAULT_USER: str = os.getenv("SSH_DEFAULT_USER", "vagrant")
SSH_KEY_FILE: str | None = os.getenv("SSH_KEY_FILE") or None
SSH_PASSWORD: str | None = os.getenv("SSH_PASSWORD") or None
SSH_TIMEOUT: int = int(os.getenv("SSH_TIMEOUT", "10"))

# Progi ostrzegawcze (w %) dla telemetrii zasobów hostów:
# Przekroczenie któregokolwiek progu zmienia status maszyny z `"OK"` na `"WARNING"`.
TELEMETRY_WARN_CPU: float = float(os.getenv("TELEMETRY_WARN_CPU", "85.0"))
TELEMETRY_WARN_RAM: float = float(os.getenv("TELEMETRY_WARN_RAM", "85.0"))
TELEMETRY_WARN_DISK: float = float(os.getenv("TELEMETRY_WARN_DISK", "90.0"))

# Dozwolone źródła CORS (białą listę wymaga polityka przeglądarki przy `allow_credentials=True`).
CORS_ORIGINS: list[str] = [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:5501",
    "http://127.0.0.1:5501",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
