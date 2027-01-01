"""
Schematy walidacji i serializacji Pydantic v2 dla systemu miniSIEM (app/schemas/siem.py).
Deserializacja (na wejściu) - rozpakowanie JSON od przeglądarki do obiektu Pythona.
Walidacja (na wejściu) - sprawdzanie, czy dane są poprawne i bezpieczne.
Serializacja (na wyjściu) - spakowanie obiektu Pythona do JSON dla przeglądarki.

Dlaczego używamy osobnych schematów *Create, *Update i *Response?
- `*Create` — waliduje dane przy tworzeniu nowego zasobu (`POST`), wymaga pól obowiązkowych.
- `*Update` — pozwala na częściową aktualizację (`PUT`), więc wszystkie pola są opcjonalne (`... | None = None`).
- `*Response` — kontroluje dokładnie, jakie pola trafią w odpowiedzi JSON do klienta.
Schematy *Response są mniej restrykcyjne, bo odpowiadają za walidację danych z naszej własnej bazy.

Komplet 9 schematów zgodny z Sekcją 3.2 specyfikacji:
1. Maszyny: `HostCreate`, `HostUpdate`, `HostResponse`
2. Rejestr Reputacji IP (IoC - Indicators of Compromise): `IOCCreate`, `IOCUpdate`, `IOCResponse`
3. Telemetria, potok logów i alerty: `TelemetryResponse`, `LogFetchResponse`, `AlertResponse`
"""
import ipaddress  # Moduł standardowy Pythona do rygorystycznej walidacji adresów IPv4/IPv6
from datetime import datetime, timezone
from typing import Annotated, Literal  # `Literal` ogranicza wartości do białej listy; `Annotated` dokleja walidator do typu

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator


def _ensure_utc(value: datetime) -> datetime:
    """
    Dopina strefę czasową UTC do „naiwnych” obiektów `datetime` (`tzinfo is None`) odczytanych z SQLite.
    SQLite nie zapisuje strefy czasowej natywnie, więc bez tej konwersji FastAPI wysyła w JSON datę
    bez sufiksu `Z` (np. `"2027-01-01T22:25:00"`), przez co przeglądarkowe `new Date(...)` traktuje ją
    jako czas lokalny użytkownika i przy przeliczaniu do UTC przesuwa wynik o kolejną godzinę.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


# Typ wielokrotnego użytku dla wszystkich pól daty w schematach `*Response`:
# `AfterValidator(_ensure_utc)` gwarantuje, że każda data wychodząca z API ma jawne UTC (sufiks `Z` w JSON).
UtcDatetime = Annotated[datetime, AfterValidator(_ensure_utc)]


# =====================================================================
# 1. Schematy dla monitorowanych maszyn (Host)
# =====================================================================

class HostCreate(BaseModel):
    """Schemat wejściowy dodawania nowej maszyny (`POST /api/hosts`)."""

    # `...` = pole obowiązkowe (nie ma wartości domyślnej); ograniczenie długości chroni przed pustymi lub przesadnie długimi nazwami.
    # Field nakłada limity na pole, których przekroczenie kończy się kodem: 422 Unprocessable Entity
    hostname: str = Field(..., min_length=2, max_length=100)
    # Walidacja formatu IP odbywa się w metodzie `validate_ip_address` poniżej (odrzuca np. "127.0.0.1; whoami").
    ip_address: str
    # `Literal[...]` odrzuca kodem 422 każdą wartość spoza tej zamkniętej trójki (biała lista).
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] = "WINDOWS"
    connection_mode: Literal["LOCAL", "SSH"] = "LOCAL"
    ssh_user: str | None = Field(default=None, max_length=64)
    # Zakres portów TCP/UDP: od 1 (`ge=1`) do 65535 (`le=65535`).
    ssh_port: int = Field(default=22, ge=1, le=65535)
    is_active: bool = True

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """
        Waliduje i normalizuje adres IPv4/IPv6 (ochrona przed Command Injection — OWASP A05:2025).
        Gdy `ipaddress.ip_address(...)` dostanie błędny napis (np. "10.0.0.999" lub "127.0.0.1; whoami"),
        rzuca `ValueError`, co Pydantic i FastAPI automatycznie zamieniają na odpowiedź HTTP 422.
        """
        return str(ipaddress.ip_address(value.strip()))


class HostUpdate(BaseModel):
    """Schemat częściowej aktualizacji maszyny (`PUT /api/hosts/{host_id}`)."""

    # Wszystkie pola mają domyślną wartość `None`, dzięki czemu klient może wysłać tylko zmieniane pola.
    hostname: str | None = Field(default=None, min_length=2, max_length=100)
    ip_address: str | None = None
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] | None = None
    connection_mode: Literal["LOCAL", "SSH"] | None = None
    ssh_user: str | None = Field(default=None, max_length=64)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    is_active: bool | None = None

    # Dekorator field_validator odpala własną funkcję Pythona, gdy proste Field i Literal nie wystarczają.
    # classmethod sprawia, że metoda otrzymuje jako pierwszy argument samą klasę (cls) zamiast konkretnej instancji obiektu (self),
    # dzięki czemu można ją wywołać bez tworzenia obiektu (dzięki niemu funkcja staje się metodą klasową).
    # Dekoratory wykonują się od dołu do góry!
    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        # Jeśli pole `ip_address` nie zostało przekazane w żądaniu, pomijamy walidację.
        if value is None:
            return None
        return str(ipaddress.ip_address(value.strip()))


class HostResponse(BaseModel):
    """Schemat odpowiedzi JSON dla pojedynczej maszyny zwracanej przez `/api/hosts`."""

    id: int
    hostname: str
    ip_address: str
    os_type: str
    connection_mode: str
    ssh_user: str | None
    ssh_port: int
    is_active: bool
    created_at: UtcDatetime

    # Domyślnie Pydantic potrafi zamieniać na JSON zwykłe słowniki,
    # natomiast nasze endpointy zwracają obiekty ORM SQLAlchemy, które przechowują dane w atrybutach,
    # a nie pod kluczami słownika.
    # from_attributes=True pozwala Pydanticowi odczytywać pola wprost z atrybutów obiektu ORM
    # i automatycznie przefiltrować je do odpowiedzi JSON. Bez tego FastAPI rzuciłoby błąd 500
    # przy zwrocie obiektu z bazy.
    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 2. Schematy Rejestru Reputacji IP (IPRegistry / IoC)
# =====================================================================

class IOCCreate(BaseModel):
    """Schemat wejściowy dodawania nowego adresu IP do rejestru (`POST /api/iocs`)."""

    # Adres IP weryfikowany rygorystycznie w `validate_ip_address` — blokuje payloady typu "127.0.0.1 & whoami".
    ip_address: str
    # Zamknięta lista 3 dopuszczalnych statusów reputacji (inna wartość -> automatyczny błąd 422).
    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] = "UNKNOWN"
    # Limit 255 znaków zgodny z definicją kolumny `IPRegistry.notes` w bazie SQLite.
    notes: str | None = Field(default=None, max_length=255)

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """Waliduje i sprowadza adres IPv4/IPv6 do postaci kanonicznej (błąd -> HTTP 422)."""
        return str(ipaddress.ip_address(value.strip()))


class IOCUpdate(BaseModel):
    """
    Schemat częściowej aktualizacji wpisu IoC (`PUT /api/iocs/{ioc_id}`).
    Sam adres `ip_address` jest niezmiennym identyfikatorem wpisu — edytujemy wyłącznie status i notatkę.
    """

    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] | None = None
    notes: str | None = Field(default=None, max_length=255)


class IOCResponse(BaseModel):
    """Schemat wyjściowy wpisu z tabeli `ip_registry` zwracany przez endpointy `/api/iocs`."""

    id: int
    ip_address: str
    status: str
    notes: str | None
    last_seen: UtcDatetime

    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 3. Schematy wyjściowe dla telemetrii, potoku ETL logów oraz alertów
# =====================================================================

class TelemetryResponse(BaseModel):
    """
    Bieżące metryki zasobów maszyny zwracane przez `GET /api/hosts/{host_id}/telemetry`.
    Schemat nie jest powiązany z żadną tabelą ORM (dane odczytywane są na żądanie w czasie rzeczywistym).
    """

    host_id: int
    hostname: str
    os_type: str
    connection_mode: str
    cpu_percent: float
    ram_percent: float
    disk_percent: float
    uptime: str
    # Ocena kondycji względem progów `TELEMETRY_WARN_*` z `config.py` (lub `OFFLINE` dla nieaktywnej maszyny).
    status: Literal["OK", "WARNING", "OFFLINE"]
    checked_at: UtcDatetime
    # Lista nazw zasobów, które przekroczyły próg ostrzegawczy (np. `["ram"]`), bez ujawniania samych wartości progów z `.env`.
    exceeded_metrics: list[Literal["cpu", "ram", "disk"]] = Field(default_factory=list)


class LogFetchResponse(BaseModel):
    """Podsumowanie pojedynczego uruchomienia potoku ETL i korelacji (`POST /api/hosts/{host_id}/logs`)."""

    host_id: int
    fetched_records: int
    # Nazwa zapisanego pliku `.parquet` w `backend/storage/` albo `None`, gdy nie było nowych zdarzeń.
    archive_file: str | None = None
    alerts_created: int


class AlertResponse(BaseModel):
    """Schemat wyjściowy incydentu z tabeli `alerts` zwracany przez `GET /api/alerts`."""

    id: int
    host_id: int
    timestamp: UtcDatetime
    alert_type: str
    source_ip: str
    target_user: str
    severity: str
    message: str
    # Oryginalny tekst logu przekazywany do okna modalnego `<dialog id="rawLogDialog">` (w UI tylko `textContent`).
    raw_log: str

    model_config = ConfigDict(from_attributes=True)
