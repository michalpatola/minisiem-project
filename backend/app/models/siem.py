"""
Modele relacyjne SQLAlchemy 2.0 dla systemu miniSIEM (app/models/siem.py).

Składnia SQLAlchemy 2.0 używa adnotacji `Mapped[typ]` oraz `mapped_column(...)`,
co łączy definicję kolumn bazy z kontrolą typów w Pythonie (IDE / lintery).

Gotowy wzorzec w starterze:
- `Host` (`hosts`) — rejestr monitorowanych maszyn (`LOCAL` / `SSH`; `WINDOWS` / `LINUX` / `MACOS`).

TODO (Etap 1):
Zaimplementuj 4 pozostałe modele ORM (`LogSource`, `LogArchive`, `IPRegistry`, `Alert`)
oraz relacje kaskadowe w modelu `Host` zgodnie z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.1).
"""
from datetime import datetime, timezone
# Importy przygotowane z góry także pod Etap 1 (`ForeignKey`, `Text`, `relationship`).
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text  # noqa: F401
from sqlalchemy.orm import Mapped, mapped_column, relationship  # noqa: F401

from app.database import Base


def utc_now() -> datetime:
    """
    Zwraca bieżący znacznik czasu UTC świadomy strefy czasowej (timezone-aware).
    Przekazujemy tę funkcję jako referencję `default=utc_now` (bez nawiasów `()`!),
    aby SQLAlchemy wywoływało ją dopiero w chwili wstawiania konkretnego wiersza do bazy.
    """
    return datetime.now(timezone.utc)


class Host(Base):
    """
    Wzorcowy model ORM monitorowanej maszyny (tabela `hosts`).
    UWAGA (OWASP A02:2025): Model celowo NIE zawiera kolumn na hasło ani klucz prywatny SSH —
    te sekrety są przechowywane wyłącznie w lokalnym pliku `.env`.
    """

    __tablename__ = "hosts"

    # Klucz główny maszyny (używany w URL-ach `/api/hosts/{host_id}` i kluczach obcych tabel zależnych).
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # Czytelna nazwa hosta prezentowana na kartach w panelu (np. "Vagrant_VM").
    hostname: Mapped[str] = mapped_column(String(100), nullable=False)
    # Adres IPv4 lub IPv6 (max 45 znaków pokrywa pełny zapis IPv6); indeksowany pod wyszukiwanie.
    ip_address: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    # System operacyjny determinuje sposób odczytu telemetrii i format dzienników zdarzeń.
    os_type: Mapped[str] = mapped_column(String(20), nullable=False)  # WINDOWS | LINUX | MACOS
    # Tryb komunikacji: LOCAL (psutil + subprocess) albo SSH (zdalnie przez paramiko / RemoteClient).
    connection_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="LOCAL")  # LOCAL | SSH
    # Opcjonalny login SSH nadpisujący `SSH_DEFAULT_USER` z `.env` (dla maszyn LOCAL ma wartość None).
    ssh_user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Port usługi SSH na maszynie zdalnej (domyślnie 22; np. 2222 przy przekierowaniu NAT Vagranta).
    ssh_port: Mapped[int] = mapped_column(Integer, nullable=False, default=22)
    # Flaga aktywności — dla nieaktywnej maszyny telemetria raportuje status "OFFLINE".
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Znacznik utworzenia rekordu w UTC.
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


# TODO (Etap 1): Zaimplementuj poniżej modele LogSource, LogArchive, IPRegistry oraz Alert.
