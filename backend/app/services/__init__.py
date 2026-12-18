"""
Pakiet serwisów warstwy systemowej, pobierania logów oraz analizy danych miniSIEM (`app/services/`).

Rozdzielenie odpowiedzialności (Separation of Concerns):
- `RemoteClient`: nisko-poziomowa komunikacja SSH przez `paramiko`,
- `LogCollector`: odczyt telemetrii i dzienników OS (LOCAL i SSH) oraz normalizacja rekordów,
- `LogAnalyzer`: bezpieczny zapis/odczyt plików Apache Parquet oraz korelacja SOC w `pandas`.
"""
from app.services.remote_client import RemoteClient
from app.services.log_collector import LogCollector
from app.services.log_analyzer import LogAnalyzer

__all__ = [
    "RemoteClient",
    "LogCollector",
    "LogAnalyzer",
]
