"""
Serwis lokalnego i zdalnego odczytu telemetrii oraz dzienników zdarzeń (`LogCollector`).

Rola w architekturze miniSIEM (warstwa Extract + Transform):
1. Telemetria (Etap 2): odczytuje CPU, RAM, zajętość dysku i uptime (lokalnie przez `psutil`,
   zdalnie przez `RemoteClient`) oraz klasyfikuje kondycję (`OK` / `WARNING` / `OFFLINE`).
2. Dzienniki zdarzeń (Etap 3): pobiera wyłącznie nowe incydenty uwierzytelnienia (od `last_fetch`)
   z Windows (`Event ID 4625`) oraz Linux/macOS (`sshd` i `sudo`) i normalizuje je do jednolitej
   listy słowników o 6 kluczach (`timestamp`, `source_ip`, `alert_type`, `target_user`, `message`, `raw_log`).

Szczegółowe kontrakty metod, formaty zapytań systemowych oraz struktura zwracanych rekordów
znajdują się w dokumencie `miniSIEM_specyfikacja.md` (Sekcja 3.3 oraz Etapy 2–3).
"""
import base64  # Kodowanie UTF-16LE Base64 dla `powershell -EncodedCommand` (eliminuje błędy cudzysłowów)
import json  # Parsowanie wyjścia JSON z PowerShella (telemetria zdalnego Windows i Windows 4625) oraz `journalctl`
import os  # Wyznaczenie dysku systemowego na Windows (`SystemDrive`, domyślnie C:\)
import re  # Wyrażenia regularne do wyodrębniania użytkownika i IP z komunikatów `sshd` / `sudo`
import subprocess  # Bezpieczne uruchamianie poleceń lokalnych z `shell=False` i `timeout=...`
from datetime import datetime, timezone

import psutil  # Lokalny odczyt CPU, RAM, dysku i czasu uruchomienia (boot_time)

# Stałe konfiguracyjne z `backend/.env` (poświadczenia SSH oraz progi ostrzegawcze WARNING).
from app.core.config import (
    SSH_DEFAULT_USER,
    SSH_KEY_FILE,
    SSH_PASSWORD,
    SSH_TIMEOUT,
    TELEMETRY_WARN_CPU,
    TELEMETRY_WARN_DISK,
    TELEMETRY_WARN_RAM,
)
from app.models.siem import Host
from app.services.remote_client import RemoteClient


class LogCollector:
    """
    Obsługuje bezpieczne komendy lokalne, odczyt telemetrii (LOCAL/SSH) oraz pobieranie i normalizację logów.
    Wszystkie metody są statyczne (`@staticmethod`), bo serwis nie przechowuje żadnego stanu między wywołaniami.
    """

    # TODO (Etap 3): Zdefiniuj skompilowane wyrażenia regularne dla komunikatów SSH oraz sudo
    # zgodnie z wymaganiami w `miniSIEM_specyfikacja.md` (Sekcja 3.3 i Etap 3).
    # Słownik mapuje kod zdarzenia ("FAILED_LOGIN", "INVALID_USER", "SUDO_USAGE") -> obiekt `re.Pattern`.
    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {}

    # =========================================================================
    # ETAP 2: BEZPIECZNE URUCHAMIANIE PROCESÓW LOKALNYCH I TELEMETRIA (LOCAL/SSH)
    # =========================================================================

    # Dekorator staticmethod zamienia metodę klasy w zwykłą funkcję (nie dostaje ani self, ani cls)
    @staticmethod
    def run_local_command(args: list[str], timeout: int = 15) -> tuple[str, str]:
        """
        Uruchamia proces lokalny bez udziału powłoki systemowej (`shell=False`, lista argumentów `args`)
        z twardym limitem czasu `timeout` — eliminuje podatność OS Command Injection (OWASP A05:2025),
        ponieważ argumenty trafiają bezpośrednio do tablicy `argv` procesu zamiast do parsera `cmd.exe`/`sh`.
        Zawsze zwraca krotkę `(stdout, stderr)` z oczyszczonymi białymi znakami na końcach.
        """
        if not args:
            return "", "Brak polecenia do uruchomienia."

        try:
            # `shell=False` gwarantuje brak interpretacji operatorów powłoki (`;`, `&`, `|`, `$()`).
            # `encoding="utf-8"` + `errors="replace"` chroni przed `UnicodeDecodeError` na polskich znakach Windowsa.
            # `check=False` sprawia, że niezerowy kod wyjścia nie rzuca wyjątku — zwracamy stdout i stderr do analizy.
            completed = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                shell=False,
                check=False,
            )
            return (completed.stdout or "").strip(), (completed.stderr or "").strip()
        except subprocess.TimeoutExpired:
            return "", f"Przekroczono limit czasu wykonania polecenia ({timeout}s)."
        except FileNotFoundError:
            return "", f"Nie znaleziono pliku wykonywalnego: {args[0]}"
        except OSError as exc:
            return "", f"Błąd uruchomienia procesu lokalnego: {exc}"

    @staticmethod
    def run_local_powershell(ps_script: str, timeout: int = 15) -> tuple[str, str]:
        """
        Uruchamia skrypt PowerShell bezpośrednio przez proces `powershell` (bez pośrednictwa `cmd.exe`),
        w trybie nieinteraktywnym (`-NoProfile -NonInteractive`) i z wymuszonym kodowaniem wyjścia UTF-8.
        Użycie `-EncodedCommand` (UTF-16LE Base64) przekazuje czysty ciąg ASCII i całkowicie eliminuje
        problemy z escapowaniem cudzysłowów, znaków `$` oraz potoków w argumentach Windowsa.
        """
        # Doklejamy przed właściwym skryptem 2 dyrektywy porządkowe PowerShella:
        wrapped_script = (
            # Wyłącza paski postępu (np. przy `Get-WinEvent`), żeby nie zaśmiecały wyjścia JSON.
            "$ProgressPreference = 'SilentlyContinue'; "
            # Wymusza wyjście konsoli w UTF-8
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            # Właściwa treść skryptu przekazana w argumencie `ps_script`.
            f"{ps_script}"
        )
        # Flaga PowerShella `-EncodedCommand` wymaga bajtów w kodowaniu UTF-16 Little Endian zakodowanych w Base64:
        # - `.encode("utf-16le")` zamienia tekst na bajty UTF-16LE,
        # - `base64.b64encode(...)` koduje bajty w bezpieczne znaki Base64,
        # - `.decode("ascii")` zamienia wynik `bytes` z powrotem na zwykły napis `str` dla listy argumentów `args`.
        encoded = base64.b64encode(wrapped_script.encode("utf-16le")).decode("ascii")
        # Lista argumentów przekazywana bezpośrednio do `subprocess.run(..., shell=False)` (bez `cmd.exe`):
        args = [
            "powershell",       # Proces Windows PowerShell uruchamiany bezpośrednio
            "-NoProfile",       # Nie ładuje skryptu profilu użytkownika ($PROFILE) — szybszy start i czyste stdout
            "-NonInteractive",  # Zakaz czekania na wpis użytkownika (brak ryzyka zawieszenia serwera)
            "-EncodedCommand",  # Informuje PowerShell, że kolejny argument to skrypt zakodowany w UTF-16LE Base64
            encoded,            # Zakodowana treść skryptu `wrapped_script`
        ]
        return LogCollector.run_local_command(args, timeout=timeout)

    @staticmethod
    def _format_uptime(uptime_seconds: float | int) -> str:
        """Formatuje czas pracy systemu w sekundach do czytelnego napisu (np. `'2d 4h 15min'` lub `'18min'`)."""
        total_seconds = max(0, int(uptime_seconds))
        days, remainder = divmod(total_seconds, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes = remainder // 60

        if days > 0:
            return f"{days}d {hours}h {minutes}min"
        if hours > 0:
            return f"{hours}h {minutes}min"
        if minutes > 0:
            return f"{minutes}min"
        return "< 1min"

    @staticmethod
    def _find_exceeded_metrics(cpu_percent: float, ram_percent: float, disk_percent: float) -> list[str]:
        """
        Zwraca listę nazw metryk (`"cpu"`, `"ram"`, `"disk"`), które osiągnęły lub przekroczyły
        swoje progi ostrzegawcze `TELEMETRY_WARN_*` z `.env` — bez ujawniania wartości samych progów.
        """
        exceeded: list[str] = []
        if cpu_percent >= TELEMETRY_WARN_CPU:
            exceeded.append("cpu")
        if ram_percent >= TELEMETRY_WARN_RAM:
            exceeded.append("ram")
        if disk_percent >= TELEMETRY_WARN_DISK:
            exceeded.append("disk")
        return exceeded

    @staticmethod
    def _evaluate_telemetry_status(cpu_percent: float, ram_percent: float, disk_percent: float) -> str:
        """
        Ocenia stan kondycji maszyny względem progów ostrzegawczych `TELEMETRY_WARN_*` z `.env`.
        Przekroczenie (lub osiągnięcie) któregokolwiek progu podnosi status z `"OK"` na `"WARNING"`.
        """
        if LogCollector._find_exceeded_metrics(cpu_percent, ram_percent, disk_percent):
            return "WARNING"
        return "OK"

    @staticmethod
    def _collect_local_metrics() -> tuple[float, float, float, str]:
        """Odczytuje bieżące metryki maszyny lokalnej za pomocą wieloplatformowej biblioteki `psutil`."""
        # `interval=0.5` wykonuje krótki, półsekundowy pomiar różnicowy CPU (zamiast zwracać 0.0 przy pierwszym wywołaniu).
        cpu_percent = float(psutil.cpu_percent(interval=0.5))
        ram_percent = float(psutil.virtual_memory().percent)

        # Na Windows partycja systemowa to zwykle `C:\` (odczytujemy ze zmiennej `SystemDrive`), na Linux/macOS to `/`.
        disk_path = (os.environ.get("SystemDrive", "C:") + "\\") if os.name == "nt" else "/"
        disk_percent = float(psutil.disk_usage(disk_path).percent)

        # `psutil.boot_time()` zwraca uniksowy znacznik czasu startu systemu; odejmujemy go od bieżącego czasu UTC.
        uptime_seconds = max(0.0, datetime.now(timezone.utc).timestamp() - psutil.boot_time())
        return cpu_percent, ram_percent, disk_percent, LogCollector._format_uptime(uptime_seconds)

    @staticmethod
    def _parse_key_value_metrics(stdout: str, hostname: str) -> tuple[float, float, float, str]:
        """Parsuje wyjście w formacie linii `CPU=...`, `RAM=...`, `DISK=...`, `UPTIME=...` ze zdalnego hosta."""
        parsed: dict[str, str] = {}
        for line in stdout.splitlines(): # splitlines samo wykrywa odpowiedni znak końca linii
            if "=" in line:
                key, value = line.split("=", 1) # podział nastąpi na pierwszym znaku =
                parsed[key.strip().upper()] = value.strip()

        required = ("CPU", "RAM", "DISK", "UPTIME")
        missing = [k for k in required if k not in parsed]
        if missing:
            raise RuntimeError(
                f"Niekompletna odpowiedź telemetrii z '{hostname}' (brak pól: {', '.join(missing)})."
            )

        try: # replace jest na wszelki wypadek, bo wymuszamy kropkę jako separator dziesiętny (LC_ALL=C)
            cpu_percent = float(parsed["CPU"].replace(",", "."))
            ram_percent = float(parsed["RAM"].replace(",", "."))
            disk_percent = float(parsed["DISK"].replace(",", "."))
            uptime_seconds = float(parsed["UPTIME"].replace(",", "."))
        except ValueError as exc: # from exc oznacza, że ValueError jest bezpośrednią przyczyną rzucenia RuntimeError (exception chaining)
            raise RuntimeError(f"Niepoprawne wartości liczbowe telemetrii z '{hostname}': {exc}") from exc

        return cpu_percent, ram_percent, disk_percent, LogCollector._format_uptime(uptime_seconds)

    @staticmethod
    def _collect_ssh_metrics(host: Host) -> tuple[float, float, float, str]:
        """
        Odczytuje metryki zdalnej maszyny przez szyfrowany kanał SSH (`RemoteClient` / `paramiko`),
        dobierając polecenia systemowe odpowiednio do systemu operacyjnego `host.os_type`.
        Poświadczenia (`SSH_KEY_FILE` / `SSH_PASSWORD`) pobierane są wyłącznie z `.env` (OWASP A02:2025).
        """
        ssh_user = host.ssh_user or SSH_DEFAULT_USER
        os_type = (host.os_type or "LINUX").upper()

        # Menedżer kontekstu `with` gwarantuje zamknięcie gniazda SSH niezależnie od wyniku zapytania.
        with RemoteClient(
            host=host.ip_address,
            user=ssh_user,
            port=host.ssh_port,
            password=SSH_PASSWORD,
            key_file=SSH_KEY_FILE,
            timeout=SSH_TIMEOUT,
        ) as ssh:
            if not ssh.is_connected:
                raise ConnectionError(
                    ssh.last_error
                    or f"Nie udało się nawiązać połączenia SSH z {host.ip_address}:{host.ssh_port}."
                )

            if os_type == "WINDOWS":
                # Zdalny Windows z OpenSSH Server: odczyt metryk przez WMI/CIM (`Get-CimInstance`)
                # i zwrot pojedynczego, jednoliniowego obiektu JSON (`ConvertTo-Json -Compress`).
                ps_script = (
                    # 1) CPU: średnie obciążenie procentowe ze wszystkich procesorów/gniazd (`LoadPercentage`).
                    "$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; "
                    # 2) Pobranie obiektu systemu operacyjnego (zawiera łączną i wolną pamięć RAM oraz czas startu).
                    "$os = Get-CimInstance Win32_OperatingSystem; "
                    # 3) RAM (%): (całkowita - wolna) / całkowita * 100, zaokrąglone do 1 miejsca po przecinku.
                    "$ram = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1); "
                    # 4) Dysk C: pobranie rozmiaru całkowitego (`Size`) i wolnego miejsca (`FreeSpace`) partycji C:.
                    "$d = Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\"; "
                    # 5) Dysk (%): (rozmiar - wolne) / rozmiar * 100, zaokrąglone do 1 miejsca po przecinku.
                    "$disk = [math]::Round((($d.Size - $d.FreeSpace) / $d.Size) * 100, 1); "
                    # 6) Uptime (w sekundach): różnica między bieżącą datą (`Get-Date`) a czasem startu (`LastBootUpTime`).
                    "$up = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds; "
                    # 7) Złożenie 4 wartości w obiekt PowerShell i serializacja do zwartego JSON `{"cpu":...,"ram":...}`.
                    "[pscustomobject]@{ cpu = [double]$cpu; ram = [double]$ram; disk = [double]$disk; uptime = $up } "
                    "| ConvertTo-Json -Compress"
                )
                stdout, stderr = ssh.run_ps(ps_script)
                if stdout is None or not stdout:
                    raise RuntimeError(stderr or "Brak odpowiedzi telemetrii ze zdalnego hosta Windows.")
                try:
                    data = json.loads(stdout)
                    return (
                        float(data["cpu"]),
                        float(data["ram"]),
                        float(data["disk"]),
                        LogCollector._format_uptime(data["uptime"]),
                    )
                except (ValueError, KeyError, TypeError) as exc:
                    raise RuntimeError(f"Błąd parsowania JSON telemetrii Windows: {exc}") from exc

            if os_type == "MACOS":
                # Zdalny macOS (brak `/proc/*` jak w Linuksie — korzystamy z narzędzi BSD/Darwin:
                # `top`, `sysctl`, `pagesize`, `vm_stat`, `df`). Każda komenda wypisuje linię `KLUCZ=WARTOŚĆ`.
                macos_cmd = (
                    # 1) CPU: `top -l 1 -n 0` robi 1 próbkę bez listy procesów; z linii `CPU usage: X% user, Y% sys, ...`
                    #    usuwamy znak `%` (`gsub`) i sumujemy pola `$3` (user) + `$5` (sys).
                    r"""LC_ALL=C top -l 1 -n 0 | awk '/CPU usage:/{gsub(/%/,""); printf "CPU=%.1f\n", $3+$5}'; """
                    # 2) RAM (krok A): `sysctl -n hw.memsize` = łączny RAM w bajtach (`t`), `pagesize` = rozmiar strony pamięci (`p`).
                    r't=$(sysctl -n hw.memsize); p=$(pagesize); '
                    # 3) RAM (krok B): `vm_stat` wypisuje liczbę stron aktywnych (`a`), zablokowanych przez jądro (`w`)
                    #    i skompresowanych (`c`); usuwamy kropkę z końca liczb (`gsub(/\./,"",...)`), mnożymy przez rozmiar strony `p`
                    #    i dzielimy przez całkowity RAM `t`, wypisując `RAM=...`.
                    r"""vm_stat | LC_ALL=C awk -v t="$t" -v p="$p" '/Pages active:/{a=$3}/Pages wired down:/{w=$4}"""
                    r"""/Pages occupied by compressor:/{c=$5}END{gsub(/\./,"",a);gsub(/\./,"",w);gsub(/\./,"",c);"""
                    r"""printf "RAM=%.1f\n",(t>0?100.0*(a+w+c)*p/t:0.0)}'; """
                    # 4) Dysk: `df -Pk /` wypisuje partycję główną w kilobajtach (`NR==2` = drugi wiersz); `$3` = zajęte, `$2` = łącznie.
                    r"""LC_ALL=C df -Pk / | awk 'NR==2{printf "DISK=%.1f\n",($2>0?100.0*$3/$2:0.0)}'; """
                    # 5) Uptime: `kern.boottime` zwraca m.in. `{ sec = 1700000000, ... }` -> pole `$4` bez przecinka to timestamp startu `b`,
                    #    odejmujemy go od bieżącego czasu uniksowego `date +%s`, otrzymując sekundy pracy (`UPTIME=...`).
                    r"""b=$(sysctl -n kern.boottime | awk '{gsub(/,/,"",$4); print $4}'); """
                    r'echo "UPTIME=$(($(date +%s)-b))"'
                )
                stdout, stderr = ssh.run(macos_cmd)
                if stdout is None or not stdout:
                    raise RuntimeError(stderr or "Brak odpowiedzi telemetrii ze zdalnego hosta macOS.")
                return LogCollector._parse_key_value_metrics(stdout, host.hostname)

            # Domyślna ścieżka dla LINUX (np. Ubuntu 22.04 w VirtualBox/Vagrant):
            # Wszystkie dane pochodzą bezpośrednio z wirtualnego systemu plików jądra `/proc/*` oraz `df`
            # (zero zewnętrznych zależności). `LC_ALL=C` wymusza kropkę jako separator dziesiętny.
            # Cała komenda zwraca 4 linie w formacie `CPU=...`, `RAM=...`, `DISK=...`, `UPTIME=...`.
            linux_cmd = (
                # Czytamy parametry bezpośrednio z plików /proc/*, bo mają one stały format, język oraz zawsze istnieją na linuxie.
                # 1) CPU (krok A): pobieramy 1. linię `/proc/stat` (`cpu user nice sys idle iowait irq softirq steal`),
                #    czekamy 0.5s i pobieramy ją drugi raz — obie linie lecą potokiem `|` do `awk`.
                #    Robimy dwa pomiary, żeby mieć obecne obciążenie, a nie średnie od startu maszyny.
                # /proc/stat zlicza kumulatywne liczniki czasu od uruchomienia. Dlatego liczymy:
                # dt = t2 - t1 (łączny upływ czasu CPU),
                # di = i2 - i1 (ile z tego czasu procesor był bezczynny),
                # dt - di (ile czasu procesor aktywnie pracował).
                r"(head -n1 /proc/stat; sleep 0.5; head -n1 /proc/stat) | "
                # 2) CPU (krok B): w 1. wierszu (`NR==1`) sumujemy wszystkie tyknięcia CPU (`t1`) i czas bezczynności (`i1=$5+$6`: idle+iowait);
                #    w 2. wierszu (`NR==2`) liczymy przyrost całkowity `dt=t2-t1` oraz przyrost bezczynności `di=i2-i1`,
                #    a z nich realne chwilowe obciążenie w %: `100 * (dt - di) / dt`.
                # NR oznacza numer linii, która trafiła do awk z aktualnego potoku
                r"""LC_ALL=C awk 'NR==1{t1=$2+$3+$4+$5+$6+$7+$8+$9;i1=$5+$6} """
                r"""NR==2{t2=$2+$3+$4+$5+$6+$7+$8+$9;i2=$5+$6;dt=t2-t1;di=i2-i1;"""
                r"""printf "CPU=%.1f\n",(dt>0?100.0*(dt-di)/dt:0.0)}'; """
                # 3) RAM: czytamy `/proc/meminfo` — zapisujemy `MemTotal` (`t`), `MemAvailable` (`a`)
                #    oraz zapasowo `MemFree`/`Buffers`/`Cached` (`f`,`b`,`c` dla bardzo starych jąder bez `MemAvailable`).
                #    W bloku `END` liczymy zajęty RAM w %: `100 * (total - available) / total`.
                r"""LC_ALL=C awk '/^MemTotal:/{t=$2}/^MemAvailable:/{a=$2}/^MemFree:/{f=$2}"""
                r"""/^Buffers:/{b=$2}/^Cached:/{c=$2} """
                r"""END{av=(a>0?a:f+b+c);printf "RAM=%.1f\n",(t>0?100.0*(t-av)/t:0.0)}' /proc/meminfo; """
                # Tylko dysk nie ma własnego pliku w /proc, dlatego korzystamy z komendy df.
                # 4) Dysk: `df -Pk /` (format POSIX w kilobajtach) -> w 2. wierszu (`NR==2`) dzielimy zajęte (`$3`) przez łączne (`$2`).
                r"""LC_ALL=C df -Pk / | awk 'NR==2{printf "DISK=%.1f\n",($2>0?100.0*$3/$2:0.0)}'; """
                # 5) Uptime: pierwsze pole (`$1`) pliku `/proc/uptime` to dokładny czas pracy systemu w sekundach (rzutowany na int `%d`).
                r"""LC_ALL=C awk '{printf "UPTIME=%d\n",$1}' /proc/uptime"""
            )
            stdout, stderr = ssh.run(linux_cmd)
            if stdout is None or not stdout:
                raise RuntimeError(stderr or "Brak odpowiedzi telemetrii ze zdalnego hosta Linux.")
            return LogCollector._parse_key_value_metrics(stdout, host.hostname)

    @staticmethod
    def collect_host_telemetry(host: Host) -> dict:
        """
        Pobiera bieżące metryki zasobów maszyny `host` kanałem `LOCAL` (`psutil`) lub `SSH` (`RemoteClient`),
        wyznacza status względem progów `TELEMETRY_WARN_*` (`OK` / `WARNING` / `OFFLINE`)
        i zwraca słownik zgodny ze schematem `TelemetryResponse`.
        W razie błędu komunikacji SSH zgłasza `ConnectionError` lub `RuntimeError`.
        """
        checked_at = datetime.now(timezone.utc)

        # Maszyna oznaczona w konfiguracji jako nieaktywna natychmiast zwraca status "OFFLINE" bez próby połączenia.
        if not host.is_active:
            return {
                "host_id": host.id,
                "hostname": host.hostname,
                "os_type": host.os_type,
                "connection_mode": host.connection_mode,
                "cpu_percent": 0.0,
                "ram_percent": 0.0,
                "disk_percent": 0.0,
                "uptime": "OFFLINE",
                "status": "OFFLINE",
                "checked_at": checked_at,
                "exceeded_metrics": [],
            }

        mode = (host.connection_mode or "LOCAL").upper()
        if mode == "LOCAL":
            cpu_percent, ram_percent, disk_percent, uptime_str = LogCollector._collect_local_metrics()
        elif mode == "SSH":
            cpu_percent, ram_percent, disk_percent, uptime_str = LogCollector._collect_ssh_metrics(host)
        else:
            raise RuntimeError(f"Nieobsługiwany tryb połączenia maszyny: {host.connection_mode}")

        # Zaokrąglenie wartości procentowych do 1 miejsca po przecinku oraz wyznaczenie przekroczonych metryk i statusu.
        cpu_rounded = round(max(0.0, min(100.0, cpu_percent)), 1)
        ram_rounded = round(max(0.0, min(100.0, ram_percent)), 1)
        disk_rounded = round(max(0.0, min(100.0, disk_percent)), 1)
        exceeded_metrics = LogCollector._find_exceeded_metrics(cpu_rounded, ram_rounded, disk_rounded)
        status_label = "WARNING" if exceeded_metrics else "OK"

        return {
            "host_id": host.id,
            "hostname": host.hostname,
            "os_type": host.os_type,
            "connection_mode": host.connection_mode,
            "cpu_percent": cpu_rounded,
            "ram_percent": ram_rounded,
            "disk_percent": disk_rounded,
            "uptime": uptime_str,
            "status": status_label,
            "checked_at": checked_at,
            "exceeded_metrics": exceeded_metrics,
        }

    # =========================================================================
    # ETAP 3: BUDOWANIE ZAPYTAŃ DO DZIENNIKÓW SYSTEMOWYCH
    # =========================================================================

    @staticmethod
    def build_windows_4625_ps_query(last_fetch: datetime | None = None, max_initial: int = 30) -> str:
        """
        TODO (Etap 3):
        Zwraca zapytanie PowerShell (`Get-WinEvent`) pobierające zdarzenia `Event ID 4625` z dziennika `Security`
        (niezależnie od wersji językowej Windows — przez indeksy XML/Properties zamiast polskich/angielskich etykiet)
        i serializujące wynik do JSON (`ConvertTo-Json`) zgodnie z kontraktem w `miniSIEM_specyfikacja.md` (Sekcja 3.3).
        """
        _ = (last_fetch, max_initial)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_windows_4625_ps_query.")

    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """
        TODO (Etap 3):
        Zwraca listę argumentów wywołania `journalctl` (opcjonalnie z nieinteraktywnym `sudo -n`)
        dla usług SSH i sudo w formacie JSON Lines (`-o json`, `--no-pager`) z filtrem czasu od `last_fetch` (UTC)
        zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = (last_fetch, use_sudo)
        raise NotImplementedError("TODO (Etap 3): Zaimplementuj LogCollector.build_linux_journalctl_args.")

    @staticmethod
    def build_macos_log_args(last_fetch: datetime | None = None) -> list[str]:
        """
        TODO (Etap 3 — wymagane w przypadku monitorowania maszyny MACOS):
        Zwraca listę argumentów wywołania systemowego narzędzia dziennika zdarzeń macOS (`log show`)
        dla usług uwierzytelniania (SSH / sudo) z filtrem czasu od `last_fetch`
        zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        _ = last_fetch
        return []

    # =========================================================================
    # ETAP 3: PARSOWANIE I PRZYROSTOWE POBIERANIE LOGÓW
    # =========================================================================

    @staticmethod
    def parse_ssh_message(message: str, timestamp: datetime, raw_entry: str | None = None) -> dict | None:
        """
        TODO (Etap 3):
        Rozpoznaje incydent uwierzytelnienia SSH / sudo na podstawie `LINUX_PATTERNS`
        i zwraca znormalizowany słownik 6 pól (Sekcja 3.3 specyfikacji) lub `None` dla wpisów nieistotnych.
        """
        _ = (message, timestamp, raw_entry)
        return None

    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        TODO (Etap 3):
        Przetwarza wyjście JSON z `build_windows_4625_ps_query` (uwaga: PowerShell dla 1 rekordu zwraca
        pojedynczy obiekt `{...}`, a dla wielu tablicę `[{...}, ...]`) na listę znormalizowanych
        słowników 6 pól z kodem `"WIN_FAILED_LOGIN"` zgodnie z kontraktem w Sekcji 3.3 specyfikacji.
        """
        if not stdout or not stdout.strip():
            return []
        _ = json
        return []

    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """
        TODO (Etap 3):
        Pobiera przyrostowo zdarzenia bezpieczeństwa z maszyny `host` (`LOCAL` lub `SSH`,
        odpowiednio dla `WINDOWS`, `LINUX`, `MACOS`) od czasu `last_fetch` i zwraca
        znormalizowaną listę słowników zgodną z Sekcją 3.3 specyfikacji.
        Wskazówka: przy wywołaniu zdalnym `RemoteClient.run(...)` łącz listę argumentów
        za pomocą `shlex.join(args)`, aby bezpiecznie zachować argumenty ze spacjami.
        """
        _ = (host, last_fetch, ssh_client)
        return []
