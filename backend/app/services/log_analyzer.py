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
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pandas as pd  # Analiza tabelaryczna i ruchome okna czasowe (`groupby().rolling()`)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR  # Bezwzględna, zkanonizowana ścieżka katalogu `backend/storage/`
from app.models.siem import Alert, IPRegistry, utc_now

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
# Kody zdarzeń liczone jako nieudane próby logowania w Regułach 1 i 2 (`SUDO_USAGE` nie jest próbą logowania).
FAILED_LOGIN_TYPES: set[str] = {"FAILED_LOGIN", "INVALID_USER", "WIN_FAILED_LOGIN"}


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

    # =========================================================================
    # ETAP 4: FUNKCJE POMOCNICZE KORELACJI SOC
    # =========================================================================

    @staticmethod
    def _prepare_events(df: pd.DataFrame) -> pd.DataFrame:
        """
        Przygotowuje ramkę do korelacji adresów IP:
        - odrzuca zdarzenia bez źródła sieciowego (`IGNORED_LOCAL_SOURCES`),
        - usuwa podwójne wpisy tej samej próby SSH: dla nieistniejącego konta `sshd` zapisuje najpierw
          `Invalid user bob from ...`, a po odrzuceniu hasła `Failed password for invalid user bob from ...`.
          Bez tego już 3 próby dawałyby 6 zdarzeń i fałszywy `BRUTE_FORCE`,
        - sortuje wiersze chronologicznie (wymóg `.rolling(..., on="timestamp")`).
        Pominięte wiersze nie giną, bo komplet zdarzeń jest już zapisany w pliku `.parquet`.
        """
        # `~` to negacja maski logicznej w pandas: zostawiamy wiersze, które NIE należą do zbioru.
        source_ips = df["source_ip"].str.strip()
        events = df[~source_ips.str.upper().isin(IGNORED_LOCAL_SOURCES)].copy()
        # Zapisujemy adres bez spacji, żeby `groupby("source_ip")` nie rozbił jednego IP na dwie grupy.
        events["source_ip"] = source_ips.loc[events.index]

        # Obie linie jednej próby mają ten sam port źródłowy (`... from <ip> port 54328`), więc po nim poznajemy,
        # że dotyczą tego samego połączenia. Kotwica `$` dopuszcza tylko port dopisany przez `sshd` na końcu linii,
        # a nie tekst z loginu podanego przez atakującego (np. `bob port 999`). Brak portu daje pusty napis.
        ports = events["raw_log"].str.extract(r"\bport (\d+)(?: ssh2)?\s*$", expand=False).fillna("")
        connections = list(zip(events["source_ip"], events["target_user"], ports, strict=True))
        # `INVALID_USER` pomijamy tylko wtedy, gdy to samo połączenie ma również `FAILED_LOGIN`.
        # Samo `INVALID_USER` (np. skaner, który nie wysłał hasła) nadal liczy się jako próba.
        # Wpisów bez portu (`connection[2] == ""`) nie łączymy, bo nie wiadomo, czy to jedno połączenie.
        failed_connections = {
            connection
            for connection, alert_type in zip(connections, events["alert_type"], strict=True)
            if alert_type == "FAILED_LOGIN" and connection[2]
        }
        is_duplicate = [
            alert_type == "INVALID_USER" and connection in failed_connections
            for connection, alert_type in zip(connections, events["alert_type"], strict=True)
        ]
        events = events[~pd.Series(is_duplicate, index=events.index, dtype=bool)]

        # `ignore_index=True` nadaje nową numerację 0, 1, 2, ..., dzięki czemu każdy wiersz ma unikalny indeks.
        # `kind="stable"` zachowuje kolejność z dziennika dla zdarzeń o identycznym czasie.
        return events.sort_values("timestamp", ignore_index=True, kind="stable")

    @staticmethod
    def _find_attack_series(ip_attempts: pd.DataFrame, threshold: int) -> list[tuple[pd.DataFrame, int]]:
        """
        Wyszukuje serie prób z jednego IP, w których w ruchomym oknie 5 minut wystąpiło co najmniej `threshold` prób.
        Zwraca listę krotek `(wiersze_serii, największa_liczba_prób_w_oknie)`.

        Przykład dla progu 5: próby o 10:00, 10:01, 10:02, 10:03, 10:04 i 18:00 dają jedną serię
        (pierwsze 5 wierszy), a próba z 18:00 zostaje pojedynczym zdarzeniem.
        """
        if ip_attempts.empty:
            return []

        window = pd.Timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
        # Pomocnicza kolumna liczbowa: suma jedynek w oknie to liczba prób w tym oknie.
        # `rolling` liczy dla każdego wiersza okno 5 minut kończące się na jego czasie.
        rolling_sum = ip_attempts.assign(attempt=1).rolling(window, on="timestamp")["attempt"].sum()
        # `rolling` z parametrem `on` może zmienić indeks wyniku na czas, dlatego przywracamy numery wierszy.
        counts = pd.Series(rolling_sum.to_numpy(), index=ip_attempts.index)

        # `hits` to wiersze, przy których próg był już osiągnięty.
        hits = ip_attempts[counts >= threshold]
        # Przerwa dłuższa niż okno rozpoczyna nową serię (`cumsum` numeruje je kolejno 0, 1, 2, ...).
        series_ids = (hits["timestamp"].diff() > window).cumsum()

        series: list[tuple[pd.DataFrame, int]] = []
        for _, series_hits in hits.groupby(series_ids):
            # Do serii należą też próby sprzed osiągnięcia progu, które mieściły się w pierwszym oknie.
            start = series_hits["timestamp"].iloc[0] - window
            end = series_hits["timestamp"].iloc[-1]
            in_series = (ip_attempts["timestamp"] > start) & (ip_attempts["timestamp"] <= end)
            series.append((ip_attempts[in_series], int(counts.loc[series_hits.index].max())))
        return series

    @staticmethod
    def _get_or_create_ioc(db: Session, source_ip: str) -> IPRegistry:
        """
        Zwraca wpis adresu z Rejestru Reputacji IP i odświeża jego `last_seen`.
        Nowy adres dostaje automatycznie status `UNKNOWN`.
        """
        ioc = db.scalars(select(IPRegistry).where(IPRegistry.ip_address == source_ip)).first()
        if ioc is None:
            ioc = IPRegistry(ip_address=source_ip, status="UNKNOWN")
            db.add(ioc)
        ioc.last_seen = utc_now()
        return ioc

    @staticmethod
    def _find_cross_host_event(
        db: Session, host_id: int, source_ip: str, ip_events: pd.DataFrame
    ) -> pd.Series | None:
        """
        Zwraca najnowsze zdarzenie z paczki, które dzieli maks. 30 minut od alertu z tego samego IP
        na INNEJ maszynie (`Alert.host_id != host_id`), albo `None`, jeśli takiego nie ma.

        Porównujemy czasy zdarzeń, a nie czas kliknięcia „Pobierz i analizuj logi”, i to w obie strony,
        bo logi maszyny zaatakowanej jako pierwsza mogą zostać pobrane jako drugie.
        """
        window = timedelta(minutes=CROSS_HOST_WINDOW_MINUTES)
        stmt = select(Alert.timestamp).where(
            Alert.source_ip == source_ip,
            Alert.host_id != host_id,
            Alert.timestamp >= ip_events["timestamp"].iloc[0].to_pydatetime() - window,
            Alert.timestamp <= ip_events["timestamp"].iloc[-1].to_pydatetime() + window,
        )
        # SQLite nie przechowuje strefy czasowej, więc `utc=True` przywraca ją przed porównaniem.
        other_times = pd.to_datetime(list(db.scalars(stmt).all()), utc=True)
        if other_times.empty:
            return None

        is_close = ip_events["timestamp"].apply(lambda ts: bool((abs(other_times - ts) <= window).any()))
        matching = ip_events[is_close]
        return None if matching.empty else matching.iloc[-1]

    @staticmethod
    def _build_alert(
        host_id: int,
        event: pd.Series,
        severity: str,
        alert_type: str | None = None,
        message: str | None = None,
    ) -> Alert:
        """
        Buduje obiekt ORM `Alert` na podstawie wiersza ramki (`raw_log` przepisujemy bez zmian jako dowód).
        Bez podanego `alert_type` i `message` zachowuje pierwotny kod i opis z kolektora.
        """
        return Alert(
            host_id=host_id,
            timestamp=event["timestamp"].to_pydatetime(),
            alert_type=alert_type or event["alert_type"],
            source_ip=event["source_ip"],
            target_user=event["target_user"][:100],
            severity=severity,
            message=(message or event["message"])[:500],
            raw_log=event["raw_log"],
        )

    # =========================================================================
    # ETAP 4: SILNIK KORELACJI SOC
    # =========================================================================

    @staticmethod
    def analyze_parquet(db: Session, host_id: int, filename: str) -> list[Alert]:
        """
        Analizuje zapisany plik `.parquet` i zwraca listę obiektów ORM `Alert` gotowych do zapisu w bazie.

        Dla każdego sieciowego adresu `source_ip`:
        1. Reputacja: `TRUSTED` nie generuje alertów, `UNKNOWN` daje `WARNING`, a `BANNED` od razu `CRITICAL`.
        2. Reguła 3 (`CROSS_HOST_ATTACK`): aktywność na innej maszynie w 30 minut -> `CRITICAL` + status `BANNED`.
        3. Reguła 1 (`BRUTE_FORCE`): min. 5 nieudanych prób w ruchomym oknie 5 minut -> `CRITICAL`.
        4. Reguła 2 (`PRIVILEGED_ACCOUNT_ATTACK`): min. 3 próby na konta uprzywilejowane w 5 minut -> `CRITICAL`.
        5. Zdarzenia spoza wykrytych serii dostają osobne alerty z poziomem wynikającym z reputacji.

        Seria prób daje jeden zbiorczy alert zamiast osobnego wiersza dla każdej próby.
        Metoda nie wykonuje `db.commit()` - zmiany w `ip_registry` i alerty zapisuje razem endpoint.
        """
        events = LogAnalyzer._prepare_events(LogAnalyzer.load_logs_from_parquet(filename))

        alerts: list[Alert] = []
        # `groupby` dzieli ramkę na osobne części dla każdego IP, więc próby różnych adresów nigdy się nie sumują.
        for source_ip, ip_events in events.groupby("source_ip"):
            ioc = LogAnalyzer._get_or_create_ioc(db, source_ip)
            if ioc.status == "TRUSTED":
                continue

            # Korelację międzyhostową sprawdzamy przed resztą reguł, bo ban podnosi poziom pozostałych alertów.
            cross_host_event = LogAnalyzer._find_cross_host_event(db, host_id, source_ip, ip_events)
            if cross_host_event is not None and ioc.status != "BANNED":
                ioc.status = "BANNED"
                reason = "Automatyczna blokada: atak na więcej niż jedną maszynę"
                # Notatkę administratora zachowujemy, a powód blokady dopisujemy za nią (limit kolumny to 255 znaków).
                ioc.notes = (f"{ioc.notes} | {reason}" if ioc.notes else reason)[:255]

            severity = "CRITICAL" if ioc.status == "BANNED" else "WARNING"

            attempts = ip_events[ip_events["alert_type"].isin(FAILED_LOGIN_TYPES)]
            is_privileged = attempts["target_user"].str.strip().str.lower().isin(PRIVILEGED_USERS)
            privileged_attempts = attempts[is_privileged]

            brute_force_series = LogAnalyzer._find_attack_series(attempts, BRUTE_FORCE_THRESHOLD)
            privileged_series = LogAnalyzer._find_attack_series(privileged_attempts, PRIVILEGED_ATTEMPT_THRESHOLD)

            # Numery wierszy ujętych już w alertach zbiorczych - nie tworzymy dla nich osobnych alertów.
            brute_force_ids = {row_id for series_events, _ in brute_force_series for row_id in series_events.index}
            privileged_ids = {row_id for series_events, _ in privileged_series for row_id in series_events.index}
            # Próba na konto uprzywilejowane nie może zniknąć w zbiorczym `BRUTE_FORCE`, dlatego pomijamy ją
            # tylko wtedy, gdy obejmuje ją zbiorczy `PRIVILEGED_ACCOUNT_ATTACK`.
            covered = (brute_force_ids - set(privileged_attempts.index)) | privileged_ids

            # Pojedyncze zdarzenia poniżej progów korelacji.
            for row_id, event in ip_events.iterrows():
                if row_id in covered:
                    continue
                if row_id in privileged_attempts.index:
                    alerts.append(
                        LogAnalyzer._build_alert(
                            host_id,
                            event,
                            severity,
                            "PRIVILEGED_ACCOUNT_ATTACK",
                            f"Próba logowania na konto uprzywilejowane '{event['target_user']}' z IP {source_ip}",
                        )
                    )
                else:
                    alerts.append(LogAnalyzer._build_alert(host_id, event, severity))

            # Alerty zbiorcze: czas, konto i `raw_log` pochodzą z ostatniej próby w serii (`iloc[-1]`).
            for series_events, count in privileged_series:
                alerts.append(
                    LogAnalyzer._build_alert(
                        host_id,
                        series_events.iloc[-1],
                        "CRITICAL",
                        "PRIVILEGED_ACCOUNT_ATTACK",
                        f"Wykryto atak na konta uprzywilejowane: liczba nieudanych prób logowania "
                        f"w oknie {BRUTE_FORCE_WINDOW_MINUTES} min: {count} (IP {source_ip})",
                    )
                )
            for series_events, count in brute_force_series:
                alerts.append(
                    LogAnalyzer._build_alert(
                        host_id,
                        series_events.iloc[-1],
                        "CRITICAL",
                        "BRUTE_FORCE",
                        f"Wykryto atak Brute-Force: liczba nieudanych prób logowania "
                        f"w oknie {BRUTE_FORCE_WINDOW_MINUTES} min: {count} (IP {source_ip})",
                    )
                )
            if cross_host_event is not None:
                alerts.append(
                    LogAnalyzer._build_alert(
                        host_id,
                        cross_host_event,
                        "CRITICAL",
                        "CROSS_HOST_ATTACK",
                        f"Wykryto atak międzyhostowy: IP {source_ip} zaatakowało więcej niż jedną maszynę "
                        f"w ciągu {CROSS_HOST_WINDOW_MINUTES} min (adres ma status BANNED)",
                    )
                )

        return alerts
