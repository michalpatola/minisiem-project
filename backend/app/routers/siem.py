"""
Główny router domenowy systemu miniSIEM (`app/routers/siem.py`).

Łączy wszystkie zasoby biznesowe aplikacji pod wspólnym prefiksem `/api`:
- `/api/hosts*` — CRUD monitorowanych maszyn (gotowy wzorzec referencyjny z RBAC),
- `/api/iocs*` — CRUD Rejestru Reputacji IP (do implementacji w Etapie 1),
- `/api/hosts/{host_id}/telemetry` — bieżące metryki zasobów (Etap 2),
- `/api/hosts/{host_id}/logs` — 6-krokowy potok pobierania, Parquet i korelacji (Etapy 3–4),
- `/api/alerts` — odczyt i filtrowanie alertów bezpieczeństwa (Etap 4).

Kontrakty tras, schematów wejścia/wyjścia, kodów HTTP oraz autoryzacji znajdują się
w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.4 oraz Etapy 1–4).
"""
from datetime import timezone
from typing import Literal

import paramiko
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.dependencies import get_current_user, get_db
from app.models.siem import Alert, Host, IPRegistry, LogArchive, LogSource, utc_now
from app.models.user import User
from app.schemas.siem import (
    AlertResponse,
    HostCreate,
    HostResponse,
    HostUpdate,
    IOCCreate,
    IOCResponse,
    IOCUpdate,
    LogFetchResponse,
    TelemetryResponse,
)
from app.services.log_analyzer import LogAnalyzer
from app.services.log_collector import LogCollector

# Prefiks `/api` jest automatycznie doklejany przed każdą trasą w tym pliku (np. `/hosts` -> `/api/hosts`).
router = APIRouter(prefix="/api")


# =====================================================================
# 1. WZORZEC GOTOWY: Zarządzanie monitorowanymi maszynami (/api/hosts)
#    Zwróć uwagę na kontrolę dostępu (wzorzec z Wykładu 03 — OWASP A01):
#    - każda trasa wymaga aktywnej sesji: Depends(get_current_user) -> 401 Unauthorized (brak sesji),
#    - operacje POST / PUT / DELETE dodatkowo weryfikują rolę NA SAMYM POCZĄTKU funkcji
#      (PRZED wyszukaniem obiektu w bazie!):
#      if current_user.role != "ADMIN": raise HTTPException(403, ...) -> 403 Forbidden (brak uprawnień).
#    Dlaczego przed szukaniem w bazie? Żeby konto ANALYST nie mogło zgadywać istniejących ID (404 vs 403).
#    Zastosuj ten sam wzorzec w pozostałych endpointach poniżej!
# =====================================================================

# Wrapper decyduje jak funkcja Pythona ma się wykonać, gdy backend otrzyma zapytanie pod konkretny
# endpoint i konkretną metodę HTTP.
# Funkcja ta działa na danych od przeglądarki przetworzonych wstępnie przez FastAPI
# i zwraca typ danych podany w response_model (znowu automatyczna konwersja przez FastAPI).
@router.get(
    "/hosts",
    response_model=list[HostResponse],
    status_code=status.HTTP_200_OK,
    tags=["Hosts"],
    summary="Pobranie listy monitorowanych maszyn",
)
def list_hosts(
    db: Session = Depends(get_db),
    # Wymagamy zalogowania (ADMIN lub ANALYST — obie role mogą podglądać maszyny).
    current_user: User = Depends(get_current_user),
) -> list[Host]:
    # Budujemy zapytanie SQLAlchemy 2.0: `SELECT * FROM hosts ORDER BY id ASC`.
    stmt = select(Host).order_by(Host.id.asc())
    # `db.scalars(stmt).all()` zwraca obiekty ORM `Host`, które FastAPI serializuje wg `HostResponse`.
    return list(db.scalars(stmt).all())


# Depends(funkcja) to mechanizm wstrzykiwania zależności w FastAPI.
# Mówi frameworkowi, żeby odpalił funkcję pomocniczą z Depends, zanim uruchomi ten endpoint.
# Wynik funkcji pomocniczej przekazuje jako argument do funkcji głównej.
@router.post(
    "/hosts",
    response_model=HostResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Hosts"],
    summary="Dodanie nowej maszyny do monitorowania",
)
def create_host(
    payload: HostCreate,  # FastAPI automatycznie waliduje JSON wg schematu `HostCreate` (błąd -> HTTP 422)
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Host: # RBAC - Role Based Access Control
    # 1. Weryfikacja uprawnień RBAC (BFLA — Broken Function Level Authorization): tylko ADMIN może dodawać maszyny.
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    # 2. Sprawdzenie duplikatu — blokujemy dodanie dokładnie tej samej kombinacji IP + port + tryb połączenia.
    duplicate_stmt = select(Host).where(
        Host.ip_address == payload.ip_address,
        Host.ssh_port == payload.ssh_port,
        Host.connection_mode == payload.connection_mode,
    )
    if db.scalars(duplicate_stmt).first(): # jeżeli zapytanie SQL zwróci niepusty wynik
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maszyna o podanym adresie IP, porcie i trybie połączenia już istnieje.",
        )

    # 3. Utworzenie nowego rekordu ORM ze znormalizowanymi wartościami tekstowymi.
    host = Host(
        hostname=payload.hostname.strip(),
        ip_address=payload.ip_address.strip(),
        os_type=payload.os_type.upper(),
        connection_mode=payload.connection_mode.upper(),
        ssh_user=payload.ssh_user.strip() if payload.ssh_user else None,
        ssh_port=payload.ssh_port,
        is_active=payload.is_active,
    )
    db.add(host)       # Dodanie do sesji (przygotowanie INSERT) - używa się tylko przy wstawianiu nowych rekordów
    db.commit()        # Zapis transakcji w SQLite
    db.refresh(host)   # Odczyt wygenerowanych pól (`id`, `created_at`) z bazy
    return host


@router.put(
    "/hosts/{host_id}",
    response_model=HostResponse,
    status_code=status.HTTP_200_OK,
    tags=["Hosts"],
    summary="Aktualizacja parametrów monitorowanej maszyny",
)
def update_host(
    host_id: int,         # Parametr ścieżki URL (FastAPI konwertuje go na int)
    payload: HostUpdate,  # Wszystkie pola opcjonalne — aktualizujemy tylko te przekazane (nie-None)
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Host:
    # 1. Najpierw kontrola roli ADMIN (403 Forbidden), dopiero potem zapytanie do bazy.
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    # 2. Pobranie maszyny po kluczu głównym (`db.get` to najszybszy sposób wyszukiwania po PK w SQLAlchemy 2.0).
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    # 3. Częściowa aktualizacja: zmieniamy tylko pola rzeczywiście przesłane w JSON.
    if payload.hostname is not None:
        host.hostname = payload.hostname.strip()
    if payload.ip_address is not None:
        host.ip_address = payload.ip_address.strip()
    if payload.os_type is not None:
        host.os_type = payload.os_type.upper()
    if payload.connection_mode is not None:
        host.connection_mode = payload.connection_mode.upper()
    if payload.ssh_user is not None:
        # Jeśli wysłano pusty napis "", zamieniamy go na None (brak nadpisania `SSH_DEFAULT_USER`).
        host.ssh_user = payload.ssh_user.strip() or None
    if payload.ssh_port is not None:
        host.ssh_port = payload.ssh_port
    if payload.is_active is not None:
        host.is_active = payload.is_active

    # nie ma tu db.add, bo zrobiliśmy przedtem: host = db.get(Host, host_id)
    db.commit()
    db.refresh(host)
    return host


@router.delete(
    "/hosts/{host_id}",
    status_code=status.HTTP_204_NO_CONTENT,  # Standard REST dla DELETE bez treści w body odpowiedzi
    tags=["Hosts"],
    summary="Usunięcie maszyny wraz z powiązanymi źródłami, archiwami i alertami",
)
def delete_host(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    # 1. Kontrola roli ADMIN przed sprawdzeniem, czy zasób istnieje.
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    # 2. Odszukanie rekordu maszyny.
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    # 3. Usunięcie maszyny — dzięki kaskadom (Etap 1) i `PRAGMA foreign_keys=ON` automatycznie
    #    zostaną usunięte też jej `LogSource`, `LogArchive` oraz `Alert`.
    db.delete(host)
    db.commit()
    # Zwracamy pusty obiekt `Response` ze statusem 204 (FastAPI wymaga braku body przy 204).
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# =====================================================================
# 2. Rejestr reputacji adresów IP (/api/iocs — Etap 1)
#    Zabezpieczenia OWASP A01:2025 (RBAC / ochrona przed BFLA):
#    - Każda trasa wymaga aktywnej sesji przez `Depends(get_current_user)` (brak sesji -> 401).
#    - Operacje modyfikujące (`POST`, `PUT`, `DELETE`) weryfikują `current_user.role != "ADMIN"`
#      NA SAMYM POCZĄTKU (przed zapytaniem do bazy), dzięki czemu konto `ANALYST` zawsze dostaje
#      `403 Forbidden` (również dla nieistniejącego ID — brak możliwości enumeracji zasobów).
# =====================================================================

@router.get(
    "/iocs",
    response_model=list[IOCResponse],
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Pobranie listy wpisów z rejestru adresów IP",
)
def list_iocs(
    db: Session = Depends(get_db),
    # Odczyt dozwolony dla obu zalogowanych ról (ADMIN oraz ANALYST).
    current_user: User = Depends(get_current_user),
) -> list[IPRegistry]:
    # Sortujemy od ostatnio widzianych/zmodyfikowanych wpisów (malejąco po `last_seen`, a przy remisie po `id`).
    _ = current_user # nie jest nam już potrzebny (służył jedynie jako strażnik uwierzytelnienia)
    stmt = select(IPRegistry).order_by(IPRegistry.last_seen.desc(), IPRegistry.id.desc())
    return list(db.scalars(stmt).all())


@router.post(
    "/iocs",
    response_model=IOCResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["IP Registry (IoC)"],
    summary="Dodanie nowego adresu IP do rejestru (TRUSTED / BANNED / UNKNOWN)",
)
def create_ioc(
    payload: IOCCreate,  # Walidacja formatu IP (`ipaddress`), `Literal` statusu i `max_length=255` notatki -> 422
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IPRegistry:
    # 1. Kontrola uprawnień RBAC — tylko ADMIN może dodawać wpisy do rejestru reputacji IP.
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    # 2. Sprawdzenie unikalności adresu IP (kolumna `ip_address` ma ograniczenie `unique=True`).
    existing = db.scalars(
        select(IPRegistry).where(IPRegistry.ip_address == payload.ip_address)
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Adres IP {payload.ip_address} już istnieje w rejestrze reputacji.",
        )

    # 3. Utworzenie nowego rekordu `IPRegistry` z bieżącym znacznikiem czasu UTC.
    ioc = IPRegistry(
        ip_address=payload.ip_address,
        status=payload.status,
        notes=payload.notes.strip() if payload.notes else None,
        last_seen=utc_now(),
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc


@router.put(
    "/iocs/{ioc_id}",
    response_model=IOCResponse,
    status_code=status.HTTP_200_OK,
    tags=["IP Registry (IoC)"],
    summary="Aktualizacja statusu lub notatki dla adresu IP",
)
def update_ioc(
    ioc_id: int,
    payload: IOCUpdate,  # Częściowa aktualizacja (`status` i/lub `notes`), walidowana przez Pydantic v2
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IPRegistry:
    # 1. Weryfikacja roli ADMIN przed wyszukaniem wpisu w bazie (chroni przed BFLA i enumeracją ID).
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    # 2. Pobranie wpisu po kluczu głównym (404 Not Found, jeśli ID nie istnieje).
    ioc = db.get(IPRegistry, ioc_id)
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono wpisu w rejestrze IP o ID={ioc_id}.",
        )

    # 3. Aktualizacja przekazanych pól oraz odświeżenie znacznika `last_seen` na bieżący czas UTC.
    if payload.status is not None:
        ioc.status = payload.status
    if payload.notes is not None:
        ioc.notes = payload.notes.strip() or None
    ioc.last_seen = utc_now()

    db.commit()
    db.refresh(ioc)
    return ioc


@router.delete(
    "/iocs/{ioc_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["IP Registry (IoC)"],
    summary="Usunięcie wpisu z rejestru adresów IP",
)
def delete_ioc(
    ioc_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    # 1. Weryfikacja roli ADMIN przed wyszukaniem rekordu w bazie.
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Brak uprawnień administratora (wymagana rola ADMIN).",
        )

    # 2. Pobranie i usunięcie wpisu z tabeli `ip_registry`.
    ioc = db.get(IPRegistry, ioc_id)
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono wpisu w rejestrze IP o ID={ioc_id}.",
        )

    db.delete(ioc)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# =====================================================================
# 3. Telemetria (Etap 2), potok ETL logów (Etapy 3–4) oraz alerty (Etap 4)
#    Autoryzacja `Depends(get_current_user)` (401 bez sesji) jest egzekwowana na każdej trasie.
# =====================================================================

@router.get(
    "/hosts/{host_id}/telemetry",
    response_model=TelemetryResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie bieżących metryk zasobów maszyny (CPU, RAM, Dysk, Uptime)",
)
def get_host_telemetry(
    host_id: int,
    db: Session = Depends(get_db),
    # Odczyt telemetrii dozwolony dla obu zalogowanych ról (ADMIN i ANALYST); brak sesji -> 401.
    current_user: User = Depends(get_current_user),
) -> dict:
    """
    Pobiera na żądanie bieżącą telemetrię maszyny (`LOCAL` przez `psutil` albo `SSH` przez `RemoteClient`).
    Błędy połączenia sieciowego/SSH zwracane są kontrolowanie jako `503 Service Unavailable`,
    a błędy odczytu/parsowania po stronie zdalnego hosta jako `502 Bad Gateway` (bez awarii serwera).
    """
    _ = current_user

    # 1. Odszukanie maszyny po ID (404 Not Found, jeśli nie istnieje).
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    # 2. Delegacja odczytu do serwisu `LogCollector` z przechwyceniem błędów komunikacji zdalnej.
    #    Uwaga (`from exc`): jawne wiązanie łańcucha wyjątków spełnia dobrą praktykę Pythona i regułę Ruff B904.
    try:
        return LogCollector.collect_host_telemetry(host)
    except (ConnectionError, TimeoutError, paramiko.SSHException) as exc:
        # HTTP 503 Service Unavailable — nie udało się nawiązać połączenia z maszyną docelową:
        #   * VM jest wyłączona (np. `vagrant halt`), ma złe IP lub zamknięty port SSH (ConnectionRefused / timeout),
        #   * odrzucone uwierzytelnienie SSH (zły login, zły klucz `SSH_KEY_FILE` lub złe hasło w `.env`),
        #   * błąd protokołu SSH lub zerwanie sesji w trakcie komunikacji (`paramiko.SSHException`).
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Maszyna '{host.hostname}' ({host.ip_address}) jest niedostępna: {exc}",
        ) from exc  # rzucenie HTTPException jest bezpośrednim skutkiem rzucenia jednego z trzech uprzednio wymienionych wyjątków
    except RuntimeError as exc:
        # HTTP 502 Bad Gateway — sesja SSH się udała, ale zdalny host zwrócił błędną / niekompletną odpowiedź:
        #   * puste wyjście komendy (np. błąd wykonania po stronie zdalnego systemu lub brak narzędzia),
        #   * źle ustawiony `os_type` (np. Linux oznaczony jako `WINDOWS` -> polecenie zwraca błąd zamiast metryk),
        #   * brak wymaganych pól (`CPU`, `RAM`, `DISK`, `UPTIME`), wartości nieliczbowe lub uszkodzony JSON,
        #   * nieobsługiwany tryb `connection_mode` spoza `LOCAL` / `SSH`.
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Błąd odczytu telemetrii z maszyny '{host.hostname}': {exc}",
        ) from exc


# GET powinno być używane tylko jako operacja read-only (ze względów bezpieczeństwa).
# Używamy tu POST zamiast GET, ponieważ ta operacja zmienia stan serwera:
#  1. zapisuje nowy plik .parquet na dysku w backend/storage/,
#  2. dodaje wpis w tabeli log_archives,
#  3. tworzy/aktualizuje znacznik last_fetch w log_sources,
#  4. dopisuje wpisy do ip_registry i nowe alerty do tabeli alerts.
# Poza tym nie jest idempotentna, bo logi pobieramy przyrostowo!
@router.post(
    "/hosts/{host_id}/logs",
    response_model=LogFetchResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Uruchomienie przyrostowego pobrania logów, archiwizacji Parquet i korelacji pandas",
)
def collect_and_analyze_logs(
    host_id: int,
    db: Session = Depends(get_db),
    # Wymuszenie aktywnej sesji (ADMIN lub ANALYST) — brak sesji zwraca 401 Unauthorized.
    current_user: User = Depends(get_current_user),
) -> LogFetchResponse:
    """
    Orkiestracja 6-etapowego potoku ETL i korelacji SOC dla wybranej maszyny:
    - Krok 1 (Etap 3): pobranie obiektu `Host` (404 jeśli brak) oraz odczyt lub utworzenie rekordu
      `LogSource` przechowującego znacznik ostatniego odczytu (`last_fetch`).
    - Krok 2 (Etap 3): przyrostowy odczyt zdarzeń przez `LogCollector.collect_host_logs(...)`
      z kontrolowaną obsługą błędów SSH/OS (HTTP 503 przy braku połączenia, HTTP 502 przy błędzie odczytu).
    - Krok 3 (Etap 3): jeśli pobrano >= 1 rekord, NAJPIERW trwały zapis dowodu w pliku `.parquet`
      (`LogAnalyzer.save_logs_to_parquet`), rejestracja w `LogArchive`, aktualizacja `LogSource.last_fetch`
      i `db.commit()` — materiał dowodowy zostaje utrwalony przed uruchomieniem analizy.
    - Kroki 4–5 (Etap 4): korelacja zapisanego pliku przez `LogAnalyzer.analyze_parquet(db, host.id, filename)`.
    - Krok 6 (Etap 4): zapis alertów i zmian w `ip_registry` w SQLite oraz zwrot podsumowania `LogFetchResponse`.
      Gdy analiza się nie powiedzie, cofamy `last_fetch`, żeby następne pobranie objęło te same zdarzenia.
    """
    _ = current_user

    # KROK 1: Pobranie maszyny (404 Not Found dla nieistniejącego `host_id`).
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    # Pobranie stanu przyrostowego `LogSource` dla tej maszyny (relacja 1:1);
    # przy pierwszym uruchomieniu tworzymy nowy wpis z `last_fetch=None`.
    # Każdy host ma co najwyżej jeden pasujący wpis w LogSource.
    log_source = db.scalars(
        select(LogSource).where(LogSource.host_id == host.id)
    ).first() # first() zwróci pierwszy (jedyny) pasujący wpisy albo None jeśli wynik jest pusty
    if log_source is None:
        log_source = LogSource(host_id=host.id, log_type="security", last_fetch=None)
        # db.add sprawdza klasę argumentu i stąd wie, do jakiej tabeli ma wpisać rekord (dzięki __tablename__ w models/siem.py)
        db.add(log_source)
        # `flush()` nadaje obiektowi ID w bieżącej transakcji bez zamykania jej przed odczytem logów.
        db.flush()

    # KROK 2: Przyrostowe pobranie zdarzeń od czasu `log_source.last_fetch`.
    # Zapamiętujemy czas UTC PRZED startem odczytu, aby nie zgubić zdarzeń,
    # które pojawią się na monitorowanej maszynie w trakcie wykonywania zapytania SSH / PowerShella.
    fetch_started_at = utc_now()
    try:
        records = LogCollector.collect_host_logs(host, last_fetch=log_source.last_fetch)
    except (ConnectionError, TimeoutError, paramiko.SSHException) as exc:
        # HTTP 503 Service Unavailable — nie udało się nawiązać lub utrzymać sesji SSH z maszyną docelową.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Maszyna '{host.hostname}' ({host.ip_address}) jest niedostępna: {exc}",
        ) from exc
    except RuntimeError as exc:
        # HTTP 502 Bad Gateway — błąd wykonania/uprawnień (np. brak uprawnień Administratora do dziennika
        # Security Windows albo brak grupy `systemd-journal` na Linuksie) lub błędny format odpowiedzi OS.
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Błąd pobierania logów z maszyny '{host.hostname}': {exc}",
        ) from exc

    # Brak nowych zdarzeń od ostatniego pobrania — nie tworzymy pustego pliku `.parquet`.
    if not records:
        db.commit()  # Utrwala ewentualnie nowo utworzony rekord `LogSource`.
        return LogFetchResponse(
            host_id=host.id,
            fetched_records=0,
            archive_file=None,
            alerts_created=0,
        )

    # KROK 3: Najpierw trwała archiwizacja dowodowa do Apache Parquet (przed jakąkolwiek analizą!).
    try:
        filename, record_count = LogAnalyzer.save_logs_to_parquet(records, host.id)
    except (ValueError, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Błąd zapisu archiwum Parquet dla maszyny '{host.hostname}': {exc}",
        ) from exc

    # Rejestracja zapisanego pliku w tabeli `log_archives`, która przechowuje metadane plików .parquet.
    archive = LogArchive(
        host_id=host.id,
        filename=filename,
        record_count=record_count,
    )
    db.add(archive)

    # Aktualizacja znacznika `last_fetch` na czas sprzed rozpoczęcia odczytu (lub czas najnowszego
    # pobranego zdarzenia, jeśli pojawiło się tuż po starcie pobierania albo zegar VM był minimalnie
    # do przodu). Dzięki użyciu `fetch_started_at` zamiast `utc_now()` po odczycie nie gubimy zdarzeń,
    # które napłynęły w trakcie trwania zapytania, a jednocześnie nie dublujemy już pobranych wpisów.
    newest_record_ts = max(
        rec["timestamp"]
        if rec["timestamp"].tzinfo is not None
        else rec["timestamp"].replace(tzinfo=timezone.utc)
        for rec in records
    )
    previous_fetch = log_source.last_fetch  # potrzebny do cofnięcia znacznika, gdyby analiza się nie powiodła
    # Po `rollback()` odczyt `host.hostname` wymagałby zapytania do bazy, która mogła właśnie zawieść.
    hostname = host.hostname
    log_source.last_fetch = max(fetch_started_at, newest_record_ts)
    # Zapisujemy archiwum i `last_fetch` w SQLite PRZED uruchomieniem silnika korelacji z Etapu 4.
    db.commit()

    # KROKI 4–6: Korelacja SOC na podstawie zapisanego pliku i zapis jej wyników.
    try:
        created_alerts = LogAnalyzer.analyze_parquet(db, host.id, filename)
        db.add_all(created_alerts)
        # Zatwierdzamy także przy zerowej liczbie alertów, bo analiza mogła zmienić `ip_registry`
        # (np. `last_seen` adresu `TRUSTED`).
        db.commit()
    except (ValueError, OSError, SQLAlchemyError) as exc:
        # `rollback()` wycofuje niepełne wyniki analizy, a archiwum z Kroku 3 zostaje, bo ma już własny commit.
        db.rollback()
        # Bez cofnięcia znacznika te zdarzenia nie zostałyby już nigdy przeanalizowane.
        try:
            log_source.last_fetch = previous_fetch
            db.commit()
        except SQLAlchemyError:
            # Baza nadal nie przyjmuje zapisu (np. jest zablokowana). Operator i tak ma dostać opisany błąd 500 niżej.
            db.rollback()
        # Podajemy tylko nazwę wyjątku, bo treść `SQLAlchemyError` zawiera zapytanie SQL razem z danymi z logów.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=(
                f"Logi maszyny '{hostname}' zapisano w archiwum {filename}, "
                f"ale analiza nie powiodła się ({type(exc).__name__})."
            ),
        ) from exc

    return LogFetchResponse(
        host_id=host.id,
        fetched_records=record_count,
        archive_file=filename,
        alerts_created=len(created_alerts),
    )


@router.get(
    "/alerts",
    response_model=list[AlertResponse],
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie listy alertów bezpieczeństwa z opcjonalnym filtrowaniem",
)
def list_alerts(
    # Parametry query stringu w URL: np. `/api/alerts?severity=CRITICAL&host_id=2`.
    # Domyślne `None` oznacza brak filtrowania po danym polu.
    # Query(...) z FastAPI to odpowiednik Field(...) z Pydantica, ale przeznaczony dla parametrów zapytania w adresie
    # URL (query string), czyli wszystkiego, co stoi po znaku ? w adresie.
    # `Literal` odrzuca kodem 422 każdy poziom spoza listy (w tym próby SQL Injection).
    severity: Literal["INFO", "WARNING", "CRITICAL"] | None = Query(
        default=None, description="Filtr poziomu: INFO, WARNING lub CRITICAL"
    ),
    host_id: int | None = Query(default=None, description="Filtr identyfikatora maszyny"),
    db: Session = Depends(get_db),
    # Wymuszenie aktywnej sesji (ADMIN lub ANALYST) — brak sesji zwraca 401 Unauthorized.
    current_user: User = Depends(get_current_user),
) -> list[Alert]:
    """
    Zwraca alerty posortowane od najnowszych, z opcjonalnym filtrem poziomu (`severity`) i maszyny (`host_id`).
    Podanie obu filtrów naraz łączy je przez AND, a brak pasujących alertów daje pustą listę.
    """
    _ = current_user

    # Przy tym samym czasie zdarzenia wyżej pokazujemy alert zapisany później (malejąco po `id`).
    stmt = select(Alert).order_by(Alert.timestamp.desc(), Alert.id.desc())
    # `where()` zwraca nowe zapytanie, dlatego wynik trzeba przypisać z powrotem do `stmt`.
    if severity is not None:
        stmt = stmt.where(Alert.severity == severity)
    if host_id is not None:
        stmt = stmt.where(Alert.host_id == host_id)
    return list(db.scalars(stmt).all())
