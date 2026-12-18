"""
Schematy walidacji i serializacji Pydantic v2 dla systemu miniSIEM (app/schemas/siem.py).

Dlaczego używamy osobnych schematów *Create, *Update i *Response?
- `*Create` — waliduje dane przy tworzeniu nowego zasobu (`POST`), wymaga pól obowiązkowych.
- `*Update` — pozwala na częściową aktualizację (`PUT`), więc wszystkie pola są opcjonalne (`... | None = None`).
- `*Response` — kontroluje dokładnie, jakie pola trafią w odpowiedzi JSON do klienta.

Gotowy wzorzec w starterze:
- Schematy `HostCreate`, `HostUpdate`, `HostResponse` (przykład użycia `Field`, `Literal[...]`,
  `@field_validator` z modułem `ipaddress` oraz `ConfigDict(from_attributes=True)`).

TODO (Etap 1):
Wzorując się na schematach `Host*`, zaimplementuj pozostałe schematy (`IOCCreate`, `IOCUpdate`,
`IOCResponse`, `TelemetryResponse`, `LogFetchResponse`, `AlertResponse`) zgodnie z kontraktem
w `miniSIEM_specyfikacja.md` (Sekcja 3.2).
"""
import ipaddress  # Moduł standardowy Pythona do rygorystycznej walidacji adresów IPv4/IPv6
from datetime import datetime
from typing import Literal  # Ogranicza dopuszczalne wartości pola wyłącznie do zamkniętej listy napisów

from pydantic import BaseModel, ConfigDict, Field, field_validator


# =====================================================================
# 1. WZORZEC GOTOWY: Schematy dla monitorowanych maszyn (Host)
# =====================================================================

class HostCreate(BaseModel):
    """Schemat wejściowy dodawania nowej maszyny (`POST /api/hosts`)."""

    # `...` = pole obowiązkowe; ograniczenie długości chroni przed pustymi lub przesadnie długimi nazwami.
    hostname: str = Field(..., min_length=2, max_length=100)
    # Walidacja formatu IP odbywa się w metodzie `validate_ip_address` poniżej (odrzuca np. "127.0.0.1; whoami").
    ip_address: str
    # `Literal[...]` odrzuca kodem 422 każdą wartość spoza tej zamkniętej trójki (białą lista).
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
    created_at: datetime

    # Umożliwia konwersję obiektu SQLAlchemy `Host` na JSON bez ręcznego przepisywania pól do słownika.
    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 2. TODO (Etap 1): Schematy Rejestru IP — IOCCreate, IOCUpdate, IOCResponse
# =====================================================================


# =====================================================================
# 3. TODO (Etap 1): Schematy TelemetryResponse, LogFetchResponse, AlertResponse
# =====================================================================
