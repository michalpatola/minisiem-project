"""
Serwis archiwizacji dowodowej Apache Parquet oraz wielowarstwowej korelacji SOC w `pandas` (`LogAnalyzer`).

Rola w architekturze miniSIEM (warstwa Archive + Correlate):
- Najpierw trwale zapisuje surowe, znormalizowane zdarzenia jako plik kolumnowy `.parquet`
  w bezpiecznym katalogu `STORAGE_DIR` (materiał dowodowy przed jakąkolwiek analizą).
- Następnie wczytuje ten plik do ramki `pandas.DataFrame` i wykonuje wielowarstwową korelację
  incydentów z bazą SQLite (`IPRegistry` oraz historia tabeli `Alert`).

Szczegółowe wymagania bezpieczeństwa i reguły detekcji incydentów znajdują się w dokumencie
`miniSIEM_specyfikacja.md` (Sekcja 3.3, Etap 3 oraz Etap 4).
"""
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd  # Analiza tabelaryczna i ruchome okna czasowe (`groupby().rolling()`)
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR  # Bezwzględna, zkanonizowana ścieżka katalogu `backend/storage/`

# Obowiązkowy schemat 6 kolumn każdego pliku `.parquet` — spójny z wyjściem `LogCollector.collect_host_logs`.
EXPECTED_COLUMNS: list[str] = [
    "timestamp",    # Czas zdarzenia w UTC (`datetime`)
    "source_ip",    # Źródłowy adres IP (lub np. "LOCAL_CONSOLE" dla zdarzeń lokalnych)
    "alert_type",   # Pierwotny kod zdarzenia z kolektora ("FAILED_LOGIN", "INVALID_USER", "SUDO_USAGE", "WIN_FAILED_LOGIN")
    "target_user",  # Atakowane konto (dane niezaufane — mogą zawierać próby XSS!)
    "message",      # Krótki opis czytelny dla analityka w tabeli alertów
    "raw_log",      # Pełny oryginalny wpis logu jako dowód (otwierany w modalu `<dialog>`)
]

# Stałe progowe reguł korelacji SOC (Etap 4) - nie trzymamy ich w backend/.env, bo dotyczą konfiguracji aplikacji, a nie urządzeń:
# Reguła 1 (Brute-Force): min. 5 nieudanych prób z jednego IP w ruchomym oknie 5 minut -> CRITICAL.
BRUTE_FORCE_THRESHOLD: int = 5
BRUTE_FORCE_WINDOW_MINUTES: int = 5
# Reguła 2 (Ochrona kont uprzywilejowanych): porównywane bez rozróżniania wielkości liter; >= 3 próby w 5 min -> CRITICAL.
PRIVILEGED_USERS: set[str] = {"root", "admin", "administrator"}
PRIVILEGED_ATTEMPT_THRESHOLD: int = 3
# Reguła 3 (Korelacja międzyhostowa / Lateral Movement): aktywność tego samego IP na innym hoście w 30 min -> CRITICAL + auto-ban.
CROSS_HOST_WINDOW_MINUTES: int = 30
# Wartości oznaczające zdarzenia bez źródła sieciowego — odrzucane przed korelacją IP,
# żeby nie zaśmiecały `ip_registry` i nie wywoływały fałszywych alarmów sieciowych.
IGNORED_LOCAL_SOURCES: set[str] = {"", "-", "LOCAL", "LOCAL_CONSOLE"}


class LogAnalyzer:
    """Zarządza archiwami Apache Parquet w `STORAGE_DIR` oraz korelacją incydentów w `pandas`."""

    # Obecnie nazwa pliku jest składana przez sam backend, ale ze względów bezpieczeństwa i tak restrykcyjnie walidujemy jego nazwę.
    @staticmethod
    def resolve_safe_storage_path(filename: str) -> Path:
        """
        Ochrona przed Path Traversal (OWASP A01:2025) dla plików archiwum Parquet.

        Jak działa mechanizm weryfikacji:
        1. Odrzuca puste nazwy, typy inne niż napis oraz znak NUL (`\\x00`).
        2. Wyznacza kanoniczną (bezwzględną, pozbawioną `..` i dowiązań) ścieżkę katalogu
           `STORAGE_DIR` oraz docelowego pliku `(storage_root / cleaned).resolve()`.
        3. Sprawdza `candidate.is_relative_to(storage_root)` oraz `candidate.parent == storage_root`,
           co blokuje zarówno wyjście w górę (`../../.env`), ścieżki bezwzględne (`C:\\Windows\\...`,
           `/etc/passwd`), jak i zapis do nieoczekiwanych podkatalogów.
        W razie naruszenia zgłasza `ValueError`.
        """
        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("Nazwa pliku archiwum Parquet nie może być pusta.")

        cleaned = filename.strip()
        if "\x00" in cleaned:
            raise ValueError("Nazwa pliku archiwum zawiera niedozwolony znak NUL.")

        storage_root = STORAGE_DIR.resolve()
        candidate = (storage_root / cleaned).resolve()

        # `is_relative_to(storage_root)` zwraca False, jeśli `..` lub ścieżka absolutna wyprowadziły plik poza katalog.
        # Warunek `candidate == storage_root` blokuje podanie samej kropki `"."`.
        # is_relative_to() sprawdza, czy plik jest podanym katalogiem (stąd drugi warunek) lub znajduje się dowolnie
        # głęboko pod podanym katalogiem.
        if not candidate.is_relative_to(storage_root) or candidate == storage_root:
            raise ValueError(
                f"Niedozwolona ścieżka pliku archiwum (próba wyjścia poza STORAGE_DIR): {filename!r}"
            )

        # Wymuszamy płaską strukturę katalogu `backend/storage/` (candidate musi być BEZPOŚREDNIM dzieckiem storage_root).
        if candidate.parent != storage_root:
            raise ValueError(
                f"Plik archiwum musi znajdować się bezpośrednio w katalogu STORAGE_DIR: {filename!r}"
            )

        return candidate

    @staticmethod
    def save_logs_to_parquet(records: list[dict], host_id: int) -> tuple[str, int]:
        """
        Zapisuje niepustą listę znormalizowanych zdarzeń do skompresowanego pliku kolumnowego
        Apache Parquet (`pyarrow`, kompresja `snappy`, `index=False`) w katalogu `STORAGE_DIR`.

        - Dla pustej listy zwraca `("", 0)` bez tworzenia pustego pliku na dysku.
        - Wymusza dokładny schemat 6 kolumn z `EXPECTED_COLUMNS` oraz spójne typy
          (`timestamp` jako UTC `datetime64[ns, UTC]`, pozostałe 5 kolumn jako napisy `str`),
          dzięki czemu analiza w `pandas` (Etap 4) otrzymuje zawsze przewidywalną strukturę.
        - Generuje nazwę `logs_host{host_id}_{UTC_timestamp}.parquet` i przepuszcza ją
          przez `resolve_safe_storage_path` przed zapisem.
        Zwraca krotkę `(filename, record_count)`.
        """
        if not records:
            return "", 0

        # Budujemy ramkę danych i sprawdzamy, czy każdy wymagany klucz kontraktu jest obecny.
        df = pd.DataFrame(records)
        missing_columns = [col for col in EXPECTED_COLUMNS if col not in df.columns]
        if missing_columns:
            raise ValueError(
                f"Rekordy przekazywane do Parquet nie zawierają wymaganych kolumn: {', '.join(missing_columns)}"
            )

        # Wybieramy dokładnie 6 kolumn w ustalonej kolejności kontraktu (bez dodatkowych pól śmieciowych).
        df = df[EXPECTED_COLUMNS].copy()
        # Konwersja kolumny czasu do typu świadomego UTC (niezbędne pod `.rolling("5min", on="timestamp")` w Etapie 4).
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        # Normalizacja wszystkich kolumn tekstowych do typu `str` (eliminuje kolumny typu `null` przy brakach danych).
        # astype(str) wymusza typ tekstowy na pozostałych (nie N/A) kolumnach
        for text_col in ("source_ip", "alert_type", "target_user", "message", "raw_log"):
            df[text_col] = df[text_col].fillna("").astype(str)

        # Upewniamy się, że katalog archiwum istnieje (na wypadek ręcznego usunięcia `backend/storage/`).
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)

        now_utc = datetime.now(timezone.utc)
        filename = f"logs_host{host_id}_{now_utc.strftime('%Y%m%dT%H%M%SZ')}.parquet"
        target_path = LogAnalyzer.resolve_safe_storage_path(filename)

        # Zabezpieczenie przed nadpisaniem istniejącego dowodu przy dwóch pobraniach w obrębie tej samej sekundy.
        # Polega ona na dopisaniu mikrosekundy zapisu po znaku _ do nazwy pliku parquet.
        if target_path.exists():
            filename = f"logs_host{host_id}_{now_utc.strftime('%Y%m%dT%H%M%S_%fZ')}.parquet"
            target_path = LogAnalyzer.resolve_safe_storage_path(filename)

        # Zapis kolumnowy w formacie Apache Parquet (`snappy` daje szybki zapis i dużą kompresję tekstu logów).
        # index=False każe pandasowi pominąć automatyczną numerację wierszy (0, 1, 2, ...).
        df.to_parquet(target_path, engine="pyarrow", compression="snappy", index=False)
        return filename, int(len(df))

    @staticmethod
    def load_logs_from_parquet(filename: str) -> pd.DataFrame:
        """
        Weryfikuje ścieżkę pliku przez `resolve_safe_storage_path` (ochrona Path Traversal),
        sprawdza istnienie pliku i wczytuje archiwum `.parquet` do ramki `pd.DataFrame`.
        """
        # Walidujemy nazwę pliku, żeby uniemożliwić odczyt plików spoza backend/storage!
        target_path = LogAnalyzer.resolve_safe_storage_path(filename)
        if not target_path.is_file():
            raise FileNotFoundError(f"Nie znaleziono pliku archiwum Parquet: {filename}")

        df = pd.read_parquet(target_path, engine="pyarrow")
        if df.empty:
            # Chcemy zwrócić dataframe z samymi nazwami kolumn, żeby ta funkcja zawsze zwracała ten sam typ obiektu
            return pd.DataFrame(columns=EXPECTED_COLUMNS)

        # Upewniamy się po odczycie, że kolumna `timestamp` zachowuje strefę UTC gotową do korelacji w `pandas`.
        if "timestamp" in df.columns:
            df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

        return df

    @staticmethod
    def analyze_parquet(db: Session, host_id: int, filename: str) -> list:
        """
        TODO (Etap 4 — Wielowarstwowa korelacja SOC w `pandas`):
        Analizuje zapisany plik `.parquet` zgodnie z regułami Etapu 4 w `miniSIEM_specyfikacja.md`:
        - filtrowanie `IGNORED_LOCAL_SOURCES` i korelacja reputacji IP z `IPRegistry`,
        - detekcja `BRUTE_FORCE` w ruchomym oknie czasowym (`BRUTE_FORCE_WINDOW_MINUTES`, `BRUTE_FORCE_THRESHOLD`),
        - ochrona kont uprzywilejowanych (`PRIVILEGED_USERS`, `PRIVILEGED_ATTEMPT_THRESHOLD`),
        - korelacja międzyhostowa (`CROSS_HOST_WINDOW_MINUTES`) z automatyczną blokadą IP (`BANNED`).
        Zwraca listę obiektów ORM `Alert` gotowych do zapisu w bazie danych.
        """
        _ = (
            db,
            host_id,
            filename,
            BRUTE_FORCE_THRESHOLD,
            BRUTE_FORCE_WINDOW_MINUTES,
            PRIVILEGED_USERS,
            PRIVILEGED_ATTEMPT_THRESHOLD,
            CROSS_HOST_WINDOW_MINUTES,
            IGNORED_LOCAL_SOURCES,
        )
        return []
