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
import shlex  # Bezpieczne łączenie listy argumentów w komendę powłoki dla zdalnych wywołań SSH (chroni spacje w datach)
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

    # Skompilowane wyrażenia regularne (Etap 3) dla komunikatów OpenSSH (`sshd`) oraz `sudo`.
    # Kotwice `^` i `$` oraz zachłanne `.*` dla `(?P<user>...)` rozwiązują trzy problemy naraz:
    # 1) akceptują spacje i nietypowe znaki w loginie (np. `foo bar` oraz payload XSS `<img_src=x_onerror=alert(1)>`),
    # 2) chronią przed podszyciem się pod cudze IP (Log Injection / IP Spoofing): dla loginu `x from 10.0.0.1`
    #    zachłanne `.*` pochłania fałszywe `from 10.0.0.1`, więc `(?P<ip>\S+)` bierze dopiero OSTATNIE `from <ip>`
    #    dopisane przez `sshd` na końcu linii (kluczowe, bo Etap 4 automatycznie banuje to IP!),
    # 3) kotwica `^` gwarantuje, że wzorzec `FAILED_LOGIN` nie dopasuje się w środku linii `Invalid user ...`.
    #
    # Bardziej zaawansowane elementy składni regex:
    # ^ i $ - Początek i koniec linii (kotwice wymuszające dopasowanie całego komunikatu).
    # \s - Dowolny biały znak.
    # \S - Dowolny znak niebędący spacją.
    # \d+ - Jedna lub więcej cyfr (np. numer portu TCP).
    # .* - Zachłanny kwantyfikator * - dopasuj jak najwięcej znaków (aż do ostatniego `from <ip>` na końcu linii).
    # *? - Leniwy kwantyfikator * - dopasuj jak najmniej znaków, żeby zatrzymać się przy pierwszym napotkanym następnym elemencie.
    # (?P<nazwa>...) - Nazwana grupa przechwytująca.
    # (?:...) - Grupa nieprzechwytująca.
    # \b - Granica słowa.
    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {
        # Odrzucenie hasła podczas logowania SSH (zarówno dla istniejących kont, np. `root`,
        # jak i nieistniejących, np. `Failed password for invalid user <user> from <ip> port <nr> ssh2`).
        "FAILED_LOGIN": re.compile(
            r"^Failed password for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?\s*$"
        ),
        # Próba logowania SSH na nieistniejące konto (`Invalid user <user> from <ip> [port <nr>]`).
        # Kotwica `^`, zachłanne `.*` i koniec linii `$` biorą ostatnie `from <ip>` i odfiltrowują wpisy bez IP.
        "INVALID_USER": re.compile(
            r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?\s*$"
        ),
        # Wywołanie lub odrzucenie autoryzacji polecenia `sudo`:
        # 1) standardowy wiersz `sudo`: ` vagrant : TTY=pts/0 ; ... ; COMMAND=/usr/bin/id` lub błąd hasła/sudoers
        # ALBO (|)
        # 2) wiersz PAM: `pam_unix(sudo:auth): authentication failure; ... user=vagrant`.
        # Wpisy czysto sesyjne (`session opened` / `session closed`) nie pasują i są pomijane.
        "SUDO_USAGE": re.compile(
            r"(?:^\s*(?P<user>\S+)\s*:\s*(?P<details>.*(?:COMMAND=|incorrect password|NOT in sudoers).*)"
            r"|pam_unix\(sudo:auth\):\s*(?P<pam_err>authentication failure.*?\buser=(?P<pam_user>\S+).*))"
        ),
    }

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
                    # Cudzysłowy można w Pythonie wyescapować backslashem \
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
    # ETAP 3: FUNKCJE POMOCNICZE NORMALIZACJI CZASU I ADRESÓW IP
    # =========================================================================

    @staticmethod
    def _ensure_utc(dt: datetime) -> datetime:
        """
        Gwarantuje, że obiekt `datetime` jest świadomy strefy czasowej (timezone-aware) w UTC.
        Dlaczego to ważne? SQLite nie zapisuje strefy czasowej natywnie, więc `LogSource.last_fetch`
        odczytane z bazy może być „naiwne” (`tzinfo is None`), co przy porównaniu z czasem UTC
        z dzienników systemowych rzuciłoby `TypeError`.
        """
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    @staticmethod
    def _parse_timestamp(value: object) -> datetime:
        """
        Parsuje różne formaty znaczników czasu spotykane w dziennikach OS do obiektu `datetime` (UTC):
        - obiekt `datetime`,
        - mikrosekundy od epoki UNIX jako `int` lub cyfry `str` (pole `__REALTIME_TIMESTAMP` z `journalctl -o json`),
        - format PowerShell `/Date(1703361234567)/` (milisekundy od epoki UNIX),
        - ISO-8601 z sufiksem `Z` lub przesunięciem strefowym (w tym 7 cyfr ułamkowych z .NET `.ToString('o')`).
        """
        if isinstance(value, datetime):
            return LogCollector._ensure_utc(value)

        if isinstance(value, (int, float)):
            # Wartości > 10^14 to mikrosekundy (`journalctl`), > 10^11 to milisekundy, mniejsze to sekundy.
            numeric = float(value)
            if numeric > 1e14:
                numeric /= 1_000_000.0
            elif numeric > 1e11:
                numeric /= 1_000.0
            return datetime.fromtimestamp(numeric, tz=timezone.utc)

        text = str(value or "").strip()
        if not text:
            return datetime.now(timezone.utc)

        # Czyste cyfry (np. `"1703361234567890"` z `__REALTIME_TIMESTAMP` w `journalctl -o json`).
        if text.isdigit():
            return LogCollector._parse_timestamp(int(text)) # taka trochę rekurencja

        # Klasyczny format PowerShell 5.1 dla obiektów DateTime w JSON: `/Date(1703361234567)/`.
        # (...) - Nienazwana grupa przechwytująca (odwoływanie po indeksach, a nie nazwie).
        # ms_match.group(1) to będzie dopasowanie dla (-?\d+).
        # (?:[+-]\d{4})? - ewentualna grupa nieprzechwytująca dla przesunięcia strefy czasowej.
        ms_match = re.match(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$", text)
        if ms_match:
            return datetime.fromtimestamp(int(ms_match.group(1)) / 1000.0, tz=timezone.utc)

        # Format ISO-8601 (np. `2026-12-23T20:15:30.1234567Z`):
        # zamieniamy końcowe `Z` na `+00:00` i przycinamy ułamek sekundy do maks. 6 cyfr (zgodność z Python 3.10+).
        iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
        # Jeśli znajdzie po kropce więcej niż 6 cyfr, to zamienia je na kropkę i sześć pierwszych cyfr.
        iso_text = re.sub(r"(\.\d{6})\d+", r"\1", iso_text)
        try:
            return LogCollector._ensure_utc(datetime.fromisoformat(iso_text))
        except ValueError:
            return datetime.now(timezone.utc)

    @staticmethod
    def _normalize_source_ip(raw_ip: str | None) -> str:
        """
        Normalizuje adres źródłowy odczytany z logu OS:
        - puste wartości i myślnik `"-"` (charakterystyczny dla lokalnych zdarzeń Windows 4625)
          zamienia na `"LOCAL_CONSOLE"`,
        - zdejmuje ewentualny prefiks IPv4-mapped IPv6 (`::ffff:192.168.56.1` -> `192.168.56.1`),
          dzięki czemu ten sam adres źródłowy z Windows i Linuksa ma identyczną postać pod korelację
          międzyhostową (`CROSS_HOST_ATTACK`).
        """
        cleaned = (raw_ip or "").strip()
        if not cleaned or cleaned == "-":
            return "LOCAL_CONSOLE"
        if cleaned.lower().startswith("::ffff:"):
            return cleaned[7:]
        return cleaned

    # =========================================================================
    # ETAP 3: BUDOWANIE ZAPYTAŃ DO DZIENNIKÓW SYSTEMOWYCH
    # =========================================================================

    @staticmethod
    def build_windows_4625_ps_query(last_fetch: datetime | None = None, max_initial: int = 30) -> str:
        """
        Buduje zapytanie PowerShell (`Get-WinEvent`) pobierające zdarzenia `Event ID 4625`
        (nieudane logowanie) z dziennika `Security` i zwracające wynik w formacie JSON.

        Argument last_fetch jest None tylko podczas pierwszego pobierania logów, więc
        wtedy używamy argumentu max_initial, żeby podać liczbę eventów zamiast daty początkowej.

        Dlaczego parsujemy `[xml]$e.ToXml()` zamiast treści tekstowej `$e.Message`?
        - Tekst `$e.Message` jest tłumaczony na język systemu Windows (po polsku „Nazwa konta”,
          po angielsku „Account Name”), więc regex na tekście psuje się na innej wersji językowej.
        - Atrybuty `<Data Name="TargetUserName">` i `<Data Name="IpAddress">` w XML zdarzenia
          są zawsze po angielsku i niezależne od języka systemu oraz kolejności pól.
        """
        safe_max_initial = max(1, int(max_initial)) # Żeby max_initial mniejsze niż 1 nam nie popsuło zapytania.

        if last_fetch is not None:
            # Przyrostowe pobieranie: konwertujemy `last_fetch` do postaci ISO-8601 UTC i parsujemy
            # w PowerShellu niezależnie od ustawień regionalnych (`InvariantCulture`) na czas lokalny Windowsa.
            since_iso = LogCollector._ensure_utc(last_fetch).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            filter_init = (
                f"$since = [DateTimeOffset]::Parse('{since_iso}', "
                "[System.Globalization.CultureInfo]::InvariantCulture).LocalDateTime; "
                "$filter = @{ LogName = 'Security'; Id = 4625; StartTime = $since }; "
            )
            # Limit bezpieczeństwa dla pojedynczej paczki przyrostowej (chroni pamięć przy dużym zalewie logów).
            fetch_cmd = "$events = Get-WinEvent -FilterHashtable $filter -MaxEvents 500 -ErrorAction Stop"
        else:
            # Pierwsze uruchomienie (brak `last_fetch`): pobieramy co najwyżej `max_initial` najnowszych zdarzeń.
            filter_init = "$filter = @{ LogName = 'Security'; Id = 4625 }; "
            fetch_cmd = f"$events = Get-WinEvent -FilterHashtable $filter -MaxEvents {safe_max_initial} -ErrorAction Stop"

        return (
            # Jawna weryfikacja uprawnień do dziennika `Security` PRZED filtrowaniem po ID 4625.
            # Dlaczego? W PowerShell 5.1 samo `Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625 }`
            # uruchamiane bez uprawnień Administratora (niepodniesione UAC) potrafi zwrócić mylący błąd
            # `NoMatchingEventsFound` zamiast `UnauthorizedAccessException`, co wcześniej wyglądało jak 0 zdarzeń.
            # Wywołanie `-ListLog Security -ErrorAction Stop` poza blokiem `try` zawsze natychmiast rzuci
            # `UnauthorizedAccessException` przy braku uprawnień, zanim zaczniemy szukać zdarzeń 4625.
            "$null = Get-WinEvent -ListLog Security -ErrorAction Stop; "
            f"{filter_init}"
            # Rozróżniamy dwa przypadki wyjątków `Get-WinEvent`:
            # - `NoMatchingEventsFound` (gdy dostęp do `Security` już zweryfikowano wyżej) oznacza po prostu brak
            #   nowych zdarzeń 4625 -> pusta tablica `@()` bez błędu,
            # - każdy inny wyjątek rzucamy dalej (`throw`), aby backend zwrócił operatorowi jasny komunikat błędu.
            "try { "
            f"  {fetch_cmd} "
            "} catch [System.Exception] { "
            # Tutaj $_ przechowuje przechwycony obiekt błędu.
            # Nie używamy $_.Exception.Message, bo byłby on po polsku na polskim Windowsie.
            "  if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { $events = @() } "
            "  else { throw } "
            "}; "
            # Z każdego zdarzenia wyciągamy słownik `<EventData><Data Name="...">...</Data>` z XML
            # i budujemy ustandaryzowany obiekt PowerShell z czasem w ISO-8601 UTC (`ToString('o')`).
            "$results = @(foreach ($e in $events) { "
            "  $xml = [xml]$e.ToXml(); "
            "  $data = @{}; "
            # Z każdego tagu <Data> wyciągamy jego nazwę i tekst ze żrodka tagu, i wrzucamy tę parę do słownika $data.
            "  foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = [string]$d.'#text' }; "
            "  [pscustomobject]@{ "
            "    timestamp = $e.TimeCreated.ToUniversalTime().ToString('o'); "
            "    source_ip = $data['IpAddress']; "
            "    target_user = $data['TargetUserName']; "
            "    logon_type = $data['LogonType']; "
            "    workstation = $data['WorkstationName']; "
            "    status = $data['Status']; "
            "    sub_status = $data['SubStatus']; "
            "    record_id = $e.RecordId; "
            "    machine_name = $e.MachineName "
            "  } "
            "}); "
            # Wypisujemy JSON tylko wtedy, gdy znaleziono co najmniej 1 zdarzenie (dla 0 zdarzeń stdout zostaje puste).
            # Nasze obiekty w $results mają głębokość równą 2, ale przyszłościowo ustawmy maksymalną na 4.
            "if ($results.Count -gt 0) { $results | ConvertTo-Json -Depth 4 -Compress }"
        )

    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """
        Buduje listę argumentów wywołania `journalctl` dla zdarzeń OpenSSH (`sshd`/`ssh`) oraz `sudo`.
        - `--no-pager`: wyłącza interaktywny podgląd `less` (nie zawiesza procesu),
        - `--utc`: wymusza interpretację parametru `--since` w strefie UTC niezależnie od strefy VM,
        - `-o json`: wypisuje każdy wpis jako osobną linię JSON (JSON Lines) z dokładnym polem
          `__REALTIME_TIMESTAMP` (mikrosekundy UTC) oraz niemodyfikowaną treścią `MESSAGE`,
        - wielokrotne podanie tej samej nazwy pola `SYSLOG_IDENTIFIER=...` w `journalctl` działa jako
          logiczne OR (`sshd` LUB `ssh` LUB `sudo`), unikając pułapki łączenia `-u` z innymi filtrami przez AND.
        - `use_sudo=True` dopisuje nieinteraktywne `sudo -n` (nigdy nie czeka na użytkownika),
          które albo wpuszcza od razu (jeśli ma się pozwolenie w /etc/sudoers), albo mówi, że potrzebujesz hasła.
        """
        args: list[str] = ["sudo", "-n"] if use_sudo else []

        if last_fetch is not None:
            # Przyrostowe pobieranie od czasu `last_fetch` w UTC (precyzyjne odcięcie mikrosekundowe
            # wykonujemy dodatkowo po stronie Pythona w `collect_host_logs`).
            since_value = LogCollector._ensure_utc(last_fetch).strftime("%Y-%m-%d %H:%M:%S")
        else:
            # Pierwsze uruchomienie: pobieramy zdarzenia z ostatnich 24 godzin.
            since_value = "24 hours ago"

        args.extend(
            [
                "journalctl",
                "--no-pager",
                "--utc",
                "-o",
                "json",
                "--since",
                since_value,
                "SYSLOG_IDENTIFIER=sshd",
                "SYSLOG_IDENTIFIER=ssh",
                "SYSLOG_IDENTIFIER=sudo",
            ]
        )
        return args

    @staticmethod
    def build_macos_log_args(last_fetch: datetime | None = None) -> list[str]:
        """
        Buduje listę argumentów narzędzia `log show` na systemie macOS dla procesów `sshd` i `sudo`
        w formacie `--style syslog` z przyrostowym filtrem czasu od `last_fetch` (lub ostatnich 24h).
        """
        args: list[str] = [
            "log",
            "show",
            "--style",
            "syslog",
            "--predicate",
            '(process == "sshd") || (process == "sudo")',
        ]
        if last_fetch is not None:
            since_value = LogCollector._ensure_utc(last_fetch).strftime("%Y-%m-%d %H:%M:%S+0000")
            args.extend(["--start", since_value])
        else:
            args.extend(["--last", "24h"])
        return args

    # =========================================================================
    # ETAP 3: PARSOWANIE I PRZYROSTOWE POBIERANIE LOGÓW
    # =========================================================================

    @staticmethod
    def parse_ssh_message(message: str, timestamp: datetime, raw_entry: str | None = None) -> dict | None:
        """
        Dopasowuje pojedynczy komunikat dziennika Linux/macOS do wzorców w `LINUX_PATTERNS`
        (`FAILED_LOGIN`, `INVALID_USER`, `SUDO_USAGE`) i zwraca znormalizowany słownik 6 kluczy
        zgodny z `EXPECTED_COLUMNS` w `LogAnalyzer`.
        Dla wpisów informacyjnych (np. `Accepted password`, otwarcie/zamknięcie sesji) zwraca `None`.
        """
        if not message or not message.strip():
            return None

        ts_utc = LogCollector._ensure_utc(timestamp)
        # Jeśli wywołujący przekazał pełną, sformatowaną linię źródłową (`raw_entry`), zachowujemy ją jako dowód.
        raw_log = raw_entry if raw_entry is not None else message

        # 1. Odrzucenie hasła podczas logowania SSH (`Failed password for [invalid user] <user> from <ip>`).
        failed_match = LogCollector.LINUX_PATTERNS["FAILED_LOGIN"].search(message)
        if failed_match:
            target_user = (failed_match.group("user").strip() or "unknown")[:100]
            source_ip = LogCollector._normalize_source_ip(failed_match.group("ip"))
            summary = f"Nieudane logowanie SSH na konto '{target_user}' z adresu {source_ip}"
            return {
                "timestamp": ts_utc,
                "source_ip": source_ip,
                "alert_type": "FAILED_LOGIN",
                "target_user": target_user,
                "message": summary[:500],
                "raw_log": raw_log,
            }

        # 2. Próba logowania SSH na nieistniejące konto (`Invalid user <user> from <ip>`).
        invalid_match = LogCollector.LINUX_PATTERNS["INVALID_USER"].search(message)
        if invalid_match:
            target_user = (invalid_match.group("user").strip() or "unknown")[:100]
            source_ip = LogCollector._normalize_source_ip(invalid_match.group("ip"))
            summary = f"Próba logowania SSH na nieistniejące konto '{target_user}' z adresu {source_ip}"
            return {
                "timestamp": ts_utc,
                "source_ip": source_ip,
                "alert_type": "INVALID_USER",
                "target_user": target_user,
                "message": summary[:500],
                "raw_log": raw_log,
            }

        # 3. Wywołanie lub błąd autoryzacji polecenia `sudo` (brak sieciowego IP -> `"LOCAL_CONSOLE"`).
        sudo_match = LogCollector.LINUX_PATTERNS["SUDO_USAGE"].search(message)
        if sudo_match:
            target_user = (sudo_match.group("user") or sudo_match.group("pam_user") or "unknown").strip()[:100]
            details = (sudo_match.group("details") or sudo_match.group("pam_err") or "").strip()
            details_lower = details.lower()

            if (
                "incorrect password" in details_lower
                or "not in sudoers" in details_lower
                or "authentication failure" in details_lower
            ):
                summary = f"Nieudana autoryzacja sudo dla użytkownika '{target_user}'"
            else:
                # Wyciągamy treść po `COMMAND=`, jeśli występuje, aby opis w tabeli był zwięzły i czytelny.
                cmd_match = re.search(r"COMMAND=(.+)$", details)
                if cmd_match:
                    summary = f"Wywołanie sudo przez '{target_user}': {cmd_match.group(1).strip()}"
                else:
                    summary = f"Zdarzenie sudo dla użytkownika '{target_user}'"

            return {
                "timestamp": ts_utc,
                "source_ip": "LOCAL_CONSOLE",
                "alert_type": "SUDO_USAGE",
                "target_user": target_user,
                "message": summary[:500],
                "raw_log": raw_log,
            }

        return None

    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        Przetwarza wyjście JSON zwrócone przez `build_windows_4625_ps_query` na listę znormalizowanych
        słowników 6 kluczy z kodem `"WIN_FAILED_LOGIN"`.

        Pułapka PowerShella `ConvertTo-Json`:
        - gdy zdarzeń jest >= 2, PowerShell zwraca tablicę JSON `[{...}, {...}]`,
        - gdy zdarzenie jest dokładnie 1, PowerShell zwraca pojedynczy obiekt JSON `{...}`.
        Dlatego po `json.loads` jawnie sprawdzamy `isinstance(parsed, dict)` i opakowujemy go w listę `[parsed]`.
        """

        # Pierwszy warunek łapie None, a drugi tekst złożony wyłącznie z białych znaków.
        if not stdout or not stdout.strip():
            return []

        try:
            parsed = json.loads(stdout.strip())
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Błąd parsowania JSON z dziennika zdarzeń Windows: {exc}") from exc

        if isinstance(parsed, dict):
            items = [parsed]
        elif isinstance(parsed, list):
            # Odfiltrowujemy parsed ze śmieci typu null zamiast słownika.
            items = [entry for entry in parsed if isinstance(entry, dict)]
        else:
            return []

        records: list[dict] = []
        # Dla bezpieczeństwa akceptujemy też bezpośrednie nazwy kluczy z Get-WinEvent / XML zdarzenia 4625.
        for item in items:
            # Używamy item.get(...) zamiast item[...], bo przy braku klucza to pierwsze nie rzuci błędu, tylko zwróci None.
            raw_ts = item.get("timestamp") or item.get("TimeCreated")
            ts_utc = LogCollector._parse_timestamp(raw_ts)

            raw_ip = item.get("source_ip") or item.get("IpAddress") or item.get("ip_address")
            # Zamieniamy raw_ip na string tylko jeśli nie jest None. Inaczej wrzucamy pierwotny None.
            source_ip = LogCollector._normalize_source_ip(str(raw_ip) if raw_ip is not None else None)

            raw_user = item.get("target_user") or item.get("TargetUserName") or item.get("username")
            # "" jest wartością falsy, więc or wybrałby kolejną wartość.
            target_user = (str(raw_user).strip() if raw_user is not None else "") or "unknown"
            target_user = target_user[:100]

            logon_type = str(item.get("logon_type") or item.get("LogonType") or "").strip()
            logon_suffix = f" (LogonType={logon_type})" if logon_type else ""
            summary = (
                f"Nieudane logowanie Windows (Event ID 4625) na konto '{target_user}' "
                f"z adresu {source_ip}{logon_suffix}"
            )

            # Zserializowany obiekt zdarzenia 4625 jako niemodyfikowany dowód w modalu `<dialog>`.
            # Podajemy surowy log osobno mimo, że przed chwilą wyciągnęliśmy z niego kilka wartości.
            # raw_log robi JSON-a z pythonowego słownika.
            raw_log = json.dumps(item, ensure_ascii=False)

            records.append(
                {
                    "timestamp": ts_utc,
                    "source_ip": source_ip,
                    "alert_type": "WIN_FAILED_LOGIN",
                    "target_user": target_user,
                    "message": summary[:500],
                    "raw_log": raw_log,
                }
            )

        return records

    @staticmethod
    def _parse_linux_journalctl_output(stdout: str) -> list[dict]:
        """
        Parsuje strumień JSON Lines (`journalctl -o json`) na listę znormalizowanych rekordów.
        Każda niepusta linia stdout to osobny obiekt JSON z polami `MESSAGE`, `__REALTIME_TIMESTAMP`,
        `SYSLOG_IDENTIFIER`, `_HOSTNAME` i `_PID`.
        """
        if not stdout or not stdout.strip():
            return []

        # Linux zwraca JSON-y rozdzielone znakami "\n", a my je w Pythonie zamieniamy na listę słowników.
        records: list[dict] = []
        for line in stdout.splitlines():
            clean_line = line.strip()
            if not clean_line or not clean_line.startswith("{"):
                continue

            try:
                entry = json.loads(clean_line)
            except json.JSONDecodeError:
                continue

            if not isinstance(entry, dict):
                continue

            raw_message = entry.get("MESSAGE")
            # Jeśli wpis w `journald` zawiera nie-UTF-8 bajty, `journalctl -o json` serializuje `MESSAGE` jako listę intów.
            if isinstance(raw_message, list):
                # Dla każdego elementu raw_message zostawiamy tylko 8 najmniej znaczących bitów (liczbę z zakresu 0-255).
                message_text = bytes(int(b) & 0xFF for b in raw_message).decode("utf-8", errors="replace")
            elif isinstance(raw_message, str):
                message_text = raw_message
            else:
                continue

            ts_utc = LogCollector._parse_timestamp(entry.get("__REALTIME_TIMESTAMP"))
            host_label = str(entry.get("_HOSTNAME") or "linux")
            ident = str(entry.get("SYSLOG_IDENTIFIER") or "syslog")
            pid = str(entry.get("_PID") or "")
            proc_tag = f"{ident}[{pid}]" if pid else ident
            # Zwięzły, czytelny zapis linii dziennika systemowego z zachowaniem 100% oryginalnej treści `MESSAGE`.
            raw_entry = f"{ts_utc.strftime('%Y-%m-%dT%H:%M:%SZ')} {host_label} {proc_tag}: {message_text}"

            # W Pythonie argumenty obowiązkowe przekuje się pozycyjnie, a opcjonalne - po nazwie.
            # Tutaj akurat nie byłoby to konieczne, bo poniższa funkcja ma tylko jeden parametr z wartością domyślną,
            # ale dobrą praktyką jest zawsze używanie nazw argumentów nieobowiązkowych.
            parsed = LogCollector.parse_ssh_message(message_text, ts_utc, raw_entry=raw_entry)
            if parsed is not None:
                records.append(parsed)

        return records

    @staticmethod
    def _parse_macos_log_output(stdout: str) -> list[dict]:
        """Parsuje linie w formacie `--style syslog` zwrócone przez `log show` na systemie macOS."""
        if not stdout or not stdout.strip():
            return []

        # Przykład wiersza `log show --style syslog`:
        # `2026-12-23 20:15:30.123456+0100  0x123  Default  0x0  4182  0  sshd: Failed password for ...`
        line_re = re.compile(
            r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{4}|Z)?)\s+.*?(?:sshd|sudo)(?:\[\d+\])?:\s*(?P<msg>.+)$"
        )
        records: list[dict] = []
        for line in stdout.splitlines():
            clean_line = line.strip()
            if not clean_line:
                continue
            match = line_re.match(clean_line)
            if not match:
                continue
            # Zastępujemy pierwszą spację przez "T" w timestampie.
            ts_str = match.group("ts").replace(" ", "T", 1)
            # Zamiana strefy `+0100` na `+01:00` dla zgodności z `datetime.fromisoformat` w Python 3.10+.
            ts_str = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts_str)
            ts_utc = LogCollector._parse_timestamp(ts_str)
            parsed = LogCollector.parse_ssh_message(match.group("msg"), ts_utc, raw_entry=clean_line)
            if parsed is not None:
                records.append(parsed)
        return records

    @staticmethod
    def _is_permission_error(stderr: str) -> bool:
        """Sprawdza, czy komunikat błędu z systemu operacyjnego wskazuje na brak uprawnień odczytu logów."""
        low = (stderr or "").lower()
        markers = (
            "unauthorized",
            "access is denied",
            "odmowa dostępu",
            "nieautoryzowan",
            "insufficient permissions",
            "not seeing messages",
            "permission denied",
            "privilege",
        )
        # Zwracamy prawdę, jeśli którykolwiek z powyższych markerów występuje w low.
        return any(marker in low for marker in markers)

    @staticmethod
    def _collect_logs_via_session(
        os_type: str,
        mode: str,
        since_utc: datetime | None,
        ssh: RemoteClient | None = None,
    ) -> list[dict]:
        """Wykonuje właściwy odczyt i parsowanie dzienników dla ustalonego systemu i kanału (`LOCAL` lub `SSH`)."""
        cmd_timeout = max(15, SSH_TIMEOUT)

        if os_type == "WINDOWS":
            ps_script = LogCollector.build_windows_4625_ps_query(last_fetch=since_utc)
            if mode == "LOCAL":
                stdout, stderr = LogCollector.run_local_powershell(ps_script, timeout=cmd_timeout)
            else:
                if ssh is None:
                    raise ConnectionError("Brak aktywnej sesji SSH dla hosta Windows.")
                # Dopuszczamy też możliwość połączenia po SSH ze zdalnym Windowsem.
                stdout, stderr = ssh.run_ps(ps_script)
                if stdout is None:
                    raise RuntimeError(stderr or "Błąd zdalnego odczytu zdarzeń Windows 4625 przez SSH.")

            if not stdout and stderr:
                if LogCollector._is_permission_error(stderr):
                    raise RuntimeError(
                        "Brak uprawnień do odczytu dziennika 'Security' (Event ID 4625) — "
                        f"uruchom terminal backendu jako Administrator. Szczegóły: {stderr}"
                    )
                # Na Windowsie każdy niepusty stderr przy pustym stdout oznacza realną awarię.
                raise RuntimeError(f"Błąd odczytu dziennika zdarzeń Windows: {stderr}")

            return LogCollector.parse_windows_json_output(stdout)

        if os_type == "LINUX":
            args = LogCollector.build_linux_journalctl_args(last_fetch=since_utc, use_sudo=False)
            if mode == "LOCAL":
                stdout, stderr = LogCollector.run_local_command(args, timeout=cmd_timeout)
                # Jeśli lokalny użytkownik nie ma grupy `systemd-journal`/`adm`, próbujemy nieinteraktywnego `sudo -n`.
                if not stdout and LogCollector._is_permission_error(stderr):
                    sudo_args = LogCollector.build_linux_journalctl_args(last_fetch=since_utc, use_sudo=True)
                    stdout, stderr = LogCollector.run_local_command(sudo_args, timeout=cmd_timeout)
            else:
                if ssh is None:
                    raise ConnectionError("Brak aktywnej sesji SSH dla hosta Linux.")
                # `shlex.join(args)` bezpiecznie cytuje argumenty zawierające spacje (np. `--since "2026-12-23 20:00:00"`).
                # Jest to wymagane tylko podczas połączeń zdalnych, bo lokalnie subprocess.run nigdy nie rozbija spacji na osobne argumenty.
                stdout, stderr = ssh.run(shlex.join(args))
                if stdout is None:
                    raise RuntimeError(stderr or "Błąd zdalnego odczytu journalctl przez SSH.")
                if not stdout and LogCollector._is_permission_error(stderr):
                    sudo_args = LogCollector.build_linux_journalctl_args(last_fetch=since_utc, use_sudo=True)
                    # Tutaj nazywamy zmienne inaczej niż w LOCAL, bo ssh.run() może zwrócić None dla stdout.
                    retry_out, retry_err = ssh.run(shlex.join(sudo_args))
                    if retry_out is not None:
                        stdout, stderr = retry_out, retry_err

            # journalctl może na stderr wypisywać nieszkodliwe komunikaty informacyjne lub ostrzeżenia,
            # więc aby zgłosić błąd wymagamy również LogCollector._is_permission_error(stderr) równe True.
            if not stdout and stderr and LogCollector._is_permission_error(stderr):
                raise RuntimeError(
                    "Brak uprawnień do odczytu journalctl (dodaj użytkownika SSH do grupy `systemd-journal` "
                    f"lub `adm`). Szczegóły: {stderr}"
                )

            return LogCollector._parse_linux_journalctl_output(stdout)

        if os_type == "MACOS":
            args = LogCollector.build_macos_log_args(last_fetch=since_utc)
            if mode == "LOCAL":
                stdout, stderr = LogCollector.run_local_command(args, timeout=cmd_timeout)
            else:
                if ssh is None:
                    raise ConnectionError("Brak aktywnej sesji SSH dla hosta macOS.")
                stdout, stderr = ssh.run(shlex.join(args))
                if stdout is None:
                    raise RuntimeError(stderr or "Błąd zdalnego odczytu dziennika macOS przez SSH.")

            # log show może na stderr wypisywać nieszkodliwe komunikaty informacyjne lub ostrzeżenia.
            # więc aby zgłosić błąd wymagamy również LogCollector._is_permission_error(stderr) równe True.
            if not stdout and stderr and LogCollector._is_permission_error(stderr):
                raise RuntimeError(f"Brak uprawnień do odczytu dziennika macOS: {stderr}")

            return LogCollector._parse_macos_log_output(stdout)

        raise RuntimeError(f"Nieobsługiwany system operacyjny maszyny: {os_type}")

    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """
        Pobiera przyrostowo zdarzenia bezpieczeństwa z maszyny `host` (`LOCAL` lub `SSH`,
        odpowiednio dla `WINDOWS`, `LINUX`, `MACOS`) od czasu `last_fetch`.

        Zwraca posortowaną chronologicznie listę znormalizowanych słowników o dokładnie 6 kluczach
        (`timestamp`, `source_ip`, `alert_type`, `target_user`, `message`, `raw_log`).
        Dodatkowe filtrowanie `timestamp > last_fetch` po stronie Pythona eliminuje duplikaty
        wynikające z 1-sekundowej rozdzielczości parametru `--since` w `journalctl` i `>=` w `Get-WinEvent`.
        """
        if not host.is_active:
            return []

        mode = (host.connection_mode or "LOCAL").upper()
        os_type = (host.os_type or "LINUX").upper()
        since_utc = LogCollector._ensure_utc(last_fetch) if last_fetch is not None else None

        if mode == "LOCAL":
            records = LogCollector._collect_logs_via_session(os_type, mode, since_utc)
        elif mode == "SSH":
            if ssh_client is not None:
                # Gdy wywołujący przekazał gotową sesję (np. w testach), używamy jej bez zamykania.
                if not ssh_client.is_connected:
                    raise ConnectionError(
                        ssh_client.last_error
                        or f"Przekazana sesja SSH do {host.ip_address}:{host.ssh_port} nie jest aktywna."
                    )
                records = LogCollector._collect_logs_via_session(os_type, mode, since_utc, ssh=ssh_client)
            else:
                ssh_user = host.ssh_user or SSH_DEFAULT_USER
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
                    records = LogCollector._collect_logs_via_session(os_type, mode, since_utc, ssh=ssh)
        else:
            raise RuntimeError(f"Nieobsługiwany tryb połączenia maszyny: {host.connection_mode}")

        # Ścisłe odcięcie przyrostowe: przepuszczamy wyłącznie zdarzenia ściśle późniejsze niż `last_fetch`.
        # Narzędzia systemowe zwykle obcinają timestampy do pełnych sekund, a poza tym sprawdzają one
        # nierówność słabą (>=) zamiast ostrej (>).
        if since_utc is not None:
            records = [
                rec for rec in records if LogCollector._ensure_utc(rec["timestamp"]) > since_utc
            ]

        # Sortujemy paczkę rosnąco po czasie wystąpienia zdarzenia przed zapisem do archiwum Parquet.
        records.sort(key=lambda rec: rec["timestamp"])
        return records
