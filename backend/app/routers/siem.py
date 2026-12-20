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
import paramiko
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dependencies import get_current_user, get_db
from app.models.siem import Host, IPRegistry, utc_now
from app.models.user import User
from app.schemas.siem import (
    HostCreate,
    HostResponse,
    HostUpdate,
    IOCCreate,
    IOCResponse,
    IOCUpdate,
    TelemetryResponse,
)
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
# 3. TODO (Etapy 2–4): Telemetria, 6-etapowy potok ETL logów oraz odczyt alertów
#    Autoryzacja `Depends(get_current_user)` (401 bez sesji) jest już egzekwowana na każdej trasie.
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


@router.post(
    "/hosts/{host_id}/logs",
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Uruchomienie przyrostowego pobrania logów, archiwizacji Parquet i korelacji pandas",
)
def collect_and_analyze_logs(
    host_id: int,
    db: Session = Depends(get_db),
    # Wymuszenie aktywnej sesji (ADMIN lub ANALYST) — brak sesji zwraca 401 Unauthorized.
    current_user: User = Depends(get_current_user),
):
    """
    TODO (Etap 3 i Etap 4 — Orkiestracja 6-etapowego potoku ETL i korelacji SOC):
    Po dodaniu schematu podepnij `response_model=LogFetchResponse` i zrealizuj kolejno:
      - Krok 1 (Etap 3): pobierz `Host` (404 jeśli brak) oraz odczytaj lub utwórz rekord `LogSource` (znacznik ostatniego odczytu `last_fetch`).
      - Krok 2 (Etap 3): wywołaj `LogCollector.collect_host_logs(host, last_fetch, ssh_client)`
                         (błędy SSH przechwytuj w `try ... except` -> HTTP 502/503).
      - Krok 3 (Etap 3): jeśli pobrano >= 1 rekord, najpierw zapisz archiwum przez
                         `LogAnalyzer.save_logs_to_parquet(records, host.id)`, dodaj wpis `LogArchive`
                         i zaktualizuj `LogSource.last_fetch` na bieżący czas UTC.
      - Kroki 4–5 (Etap 4): wywołaj `LogAnalyzer.analyze_parquet(db, host.id, filename)`
                            (filtracja, reputacja `IPRegistry` oraz reguły korelacji SOC w `pandas`).
      - Krok 6 (Etap 4): zapisz wygenerowane obiekty `Alert` w bazie (`db.commit()`) i zwróć
                         `LogFetchResponse(host_id=..., fetched_records=..., archive_file=..., alerts_created=...)`.
    """
    _ = (host_id, db, current_user)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Potok pobierania i analizy logów oczekuje na implementację w Etapie 3 i 4 (routers/siem.py).",
    )


@router.get(
    "/alerts",
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie listy alertów bezpieczeństwa z opcjonalnym filtrowaniem",
)
def list_alerts(
    # Parametry query stringu w URL: np. `/api/alerts?severity=CRITICAL&host_id=2`.
    # Domyślne `None` oznacza brak filtrowania po danym polu.
    # Query(...) z FastAPI to odpowiednik Field(...) z Pydantica, ale przeznaczony dla parametrów zapytania w adresie
    # URL (query string), czyli wszystkiego, co stoi po znaku ? w adresie
    severity: str | None = Query(default=None, description="Filtr poziomu: INFO, WARNING lub CRITICAL"),
    host_id: int | None = Query(default=None, description="Filtr identyfikatora maszyny"),
    db: Session = Depends(get_db),
    # Wymuszenie aktywnej sesji (ADMIN lub ANALYST) — brak sesji zwraca 401 Unauthorized.
    current_user: User = Depends(get_current_user),
):
    """
    TODO (Etap 4):
    Zwróć listę alertów (`list[AlertResponse]`) posortowaną od najnowszych,
    z uwzględnieniem opcjonalnych filtrów `severity` oraz `host_id`.
    """
    _ = (severity, host_id, db, current_user)
    return []
