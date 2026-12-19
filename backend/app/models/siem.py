"""
Modele relacyjne SQLAlchemy 2.0 dla systemu miniSIEM (app/models/siem.py).

Składnia SQLAlchemy 2.0 używa adnotacji `Mapped[typ]` oraz `mapped_column(...)`,
co łączy definicję kolumn bazy z kontrolą typów w Pythonie (IDE / lintery).

Wszystkie 5 tabel domenowych systemu miniSIEM (Sekcja 3.1 specyfikacji):
- `Host` (`hosts`) — rejestr monitorowanych maszyn (`LOCAL` / `SSH`; `WINDOWS` / `LINUX` / `MACOS`),
- `LogSource` (`log_sources`) — znacznik ostatniego odczytu (`last_fetch`) dla pobierania przyrostowego (relacja 1:1 z `Host`),
- `LogArchive` (`log_archives`) — ewidencja zapisanych plików `.parquet` w `backend/storage/` (relacja 1:N z `Host`),
- `IPRegistry` (`ip_registry`) — rejestr reputacji adresów IP (`TRUSTED` / `BANNED` / `UNKNOWN`),
- `Alert` (`alerts`) — wykryte incydenty bezpieczeństwa wraz z oryginalnym `raw_log` (relacja 1:N z `Host`).
"""
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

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
    Model ORM monitorowanej maszyny (tabela `hosts`).
    UWAGA (OWASP A02:2025): Model celowo NIE zawiera kolumn na hasło ani klucz prywatny SSH —
    te sekrety są przechowywane wyłącznie w lokalnym pliku `.env`.
    """

    __tablename__ = "hosts"

    # Klucz główny maszyny (używany w URL-ach `/api/hosts/{host_id}` i kluczach obcych tabel zależnych).
    # index (Balanced Tree) przyspiesza wyszukiwanie po często wykorzystywanych kolumnach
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

    # Relacje ORM z kaskadowym usuwaniem (`cascade="all, delete-orphan"`):
    # Gdy administrator usunie maszynę (`DELETE /api/hosts/{host_id}`), SQLAlchemy automatycznie
    # usunie powiązany stan poboru (`LogSource`), wpisy archiwów (`LogArchive`) oraz alerty (`Alert`),
    # zapobiegając powstawaniu osieroconych rekordów w bazie danych.
    # `uselist=False` oznacza relację 1:1 (jedna maszyna ma dokładnie jeden rekord `LogSource`).
    log_source: Mapped["LogSource | None"] = relationship(
        "LogSource",
        back_populates="host",
        uselist=False,
        cascade="all, delete-orphan",
    )
    # Relacja 1:N — jedna maszyna może mieć wiele zarchiwizowanych paczek `.parquet`.
    log_archives: Mapped[list["LogArchive"]] = relationship(
        "LogArchive",
        back_populates="host",
        cascade="all, delete-orphan",
    )
    # Relacja 1:N — jedna maszyna może wygenerować wiele alertów bezpieczeństwa.
    alerts: Mapped[list["Alert"]] = relationship(
        "Alert",
        back_populates="host",
        cascade="all, delete-orphan",
    )


class LogSource(Base):
    """
    Stan przyrostowego pobierania dzienników dla pojedynczej maszyny (tabela `log_sources`).
    Przechowuje znacznik `last_fetch`, dzięki któremu kolejne kliknięcie „Pobierz i analizuj logi”
    pobiera wyłącznie NOWE zdarzenia z systemu operacyjnego (bez duplikowania starych logów).
    """

    __tablename__ = "log_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # Klucz obcy do `hosts.id`: `unique=True` wymusza relację 1:1 (jeden rekord stanu na maszynę),
    # a `ondelete="CASCADE"` gwarantuje usunięcie po stronie silnika SQLite (`PRAGMA foreign_keys=ON`).
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    # Typ monitorowanego dziennika (domyślnie `"security"` — zdarzenia uwierzytelniania).
    log_type: Mapped[str] = mapped_column(String(30), default="security", nullable=False)
    # Czas ostatniego udanego pobrania logów w UTC (`None` oznacza pierwsze uruchomienie poboru).
    last_fetch: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Odwrotna strona relacji 1:1 do obiektu `Host`.
    host: Mapped["Host"] = relationship("Host", back_populates="log_source")


class LogArchive(Base):
    """
    Rejestr plików dowodowych Apache Parquet zapisanych w `backend/storage/` (tabela `log_archives`).
    Każda niepusta paczka zdarzeń pobrana w Etapie 3 jest najpierw zapisywana na dysk
    i rejestrowana w tej tabeli, dopiero potem przekazywana do analizy w `pandas`.
    """

    __tablename__ = "log_archives"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # Klucz obcy do maszyny źródłowej z indeksem (szybkie wyszukiwanie archiwów danego hosta).
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    # Data i godzina utworzenia archiwum w UTC.
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    # Sama nazwa pliku w `STORAGE_DIR` (np. `logs_host2_20261218T190000Z.parquet`), bez pełnej ścieżki dyskowej.
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    # Liczba znormalizowanych zdarzeń zapisanych w tym pliku `.parquet`.
    record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Odwrotna strona relacji N:1 do obiektu `Host`.
    host: Mapped["Host"] = relationship("Host", back_populates="log_archives")


class IPRegistry(Base):
    """
    Rejestr reputacji sieciowych adresów IP — baza Threat Intelligence / IoC (tabela `ip_registry`).
    Wpisy są zarządzane ręcznie przez Administratora (`/api/iocs`) oraz aktualizowane automatycznie
    przez `LogAnalyzer` (nowe IP dostaje status `UNKNOWN`, a atak międzyhostowy eskaluje je do `BANNED`).
    """

    __tablename__ = "ip_registry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # Unikalny adres IPv4/IPv6 — indeksowany, ponieważ silnik korelacji odpytuje go dla każdego zdarzenia.
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True, nullable=False)
    # Status reputacji: `"TRUSTED"` (biała lista), `"BANNED"` (wrogi -> CRITICAL), `"UNKNOWN"` (domyślny -> WARNING).
    status: Mapped[str] = mapped_column(String(20), default="UNKNOWN", nullable=False)
    # Opcjonalna notatka analityczna operatora lub powód automatycznej blokady (max 255 znaków).
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Znacznik ostatniej aktywności lub ręcznej modyfikacji wpisu w UTC.
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Alert(Base):
    """
    Wykryty incydent bezpieczeństwa zapisywany po korelacji w `LogAnalyzer` (tabela `alerts`).
    Prezentowany i filtrowany w tabeli alertów w widoku Monitoring (`GET /api/alerts`).
    """

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    # Maszyna, na której wystąpiło zdarzenie (indeks przyspiesza filtr `GET /api/alerts?host_id=...`).
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    # Czas wystąpienia incydentu w UTC (indeks przyspiesza sortowanie malejące oraz korelację 30-minutową).
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    # Typ incydentu: kod z kolektora (`FAILED_LOGIN`, `INVALID_USER`, `WIN_FAILED_LOGIN`, `SUDO_USAGE`)
    # lub reguły korelacji (`BRUTE_FORCE`, `PRIVILEGED_ACCOUNT_ATTACK`, `CROSS_HOST_ATTACK`).
    alert_type: Mapped[str] = mapped_column(String(50), nullable=False)
    # Adres IP źródła ataku (indeks przyspiesza sprawdzanie historii IP między hostami w Etapie 4).
    source_ip: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    # Atakowane konto (dane niezaufane — kontrolowane przez atakującego, na froncie ZAWSZE przez `textContent`!).
    target_user: Mapped[str] = mapped_column(String(100), nullable=False)
    # Poziom ważności incydentu: `"INFO"` | `"WARNING"` | `"CRITICAL"` (indeks pod filtr `severity`).
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    # Czytelne podsumowanie zdarzenia wyświetlane w kolumnie „Opis” tabeli alertów.
    message: Mapped[str] = mapped_column(String(500), nullable=False)
    # Pełny, niemodyfikowany wpis źródłowy z dziennika OS (typ `Text` bez krótkiego limitu) pod okno `<dialog>`.
    raw_log: Mapped[str] = mapped_column(Text, nullable=False)

    # Odwrotna strona relacji N:1 do obiektu `Host`.
    host: Mapped["Host"] = relationship("Host", back_populates="alerts")
