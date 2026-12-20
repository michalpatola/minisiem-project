"""
Klient połączeń zdalnych SSH/SFTP na bazie biblioteki `paramiko` (wzorzec z Wykładu 07).

Obsługuje protokół menedżera kontekstu (`with RemoteClient(...) as ssh:`),
czyli metody specjalne `__enter__` (otwarcie sesji) oraz `__exit__` (zamknięcie sesji),
co gwarantuje zwolnienie gniazd sieciowych nawet w razie wystąpienia wyjątku.
"""
import base64  # Kodowanie skryptów PowerShell w UTF-16LE Base64 dla `-EncodedCommand`
import paramiko  # Czysto pythonowa implementacja protokołu SSHv2


class RemoteClient:
    """Klient SSH do zdalnego odczytu telemetrii oraz dzienników zdarzeń z maszyn Linux/macOS/Windows."""

    def __init__(
        self,
        host: str | None = None,
        user: str | None = None,
        port: int = 22,
        password: str | None = None,
        key_file: str | None = None,
        timeout: int = 10,
        config: object | None = None,
    ) -> None:
        # Klient wspiera dwa sposoby inicjalizacji:
        # 1) przekazanie obiektu konfiguracyjnego z atrybutami HOST/USER/PASSWORD/KEY_FILE/PORT/TIMEOUT,
        # 2) jawne przekazanie parametrów w argumentach (tak używamy go w `miniSIEM` z pól `Host` i `.env`).
        if config is not None:
            self.hostname = getattr(config, "HOST", host)
            self.username = getattr(config, "USER", user)
            self.password = getattr(config, "PASSWORD", password)
            self.key_file = getattr(config, "KEY_FILE", key_file)
            self.port = getattr(config, "PORT", port)
            self.timeout = getattr(config, "TIMEOUT", timeout)
        else:
            self.hostname = host or ""
            self.username = user or ""
            self.password = password
            self.key_file = key_file
            self.port = port
            self.timeout = timeout

        # Aktywna instancja `paramiko.SSHClient` (None, jeśli połączenie nie jest otwarte lub się nie powiodło).
        self.client: paramiko.SSHClient | None = None
        # Czytelny komunikat ostatniego błędu połączenia (używany w routerze do zwrócenia HTTP 502/503).
        self.last_error: str | None = None

    # Wrapper property zamienia metodę klasy w dynamiczny atrybut tylko do odczytu.
    # Czemu nie zwykły atrybut? M.in. zawsze wylicza się na żywo przy każdym odczycie.
    @property
    def is_connected(self) -> bool:
        """Zwraca True, gdy sesja SSH została pomyślnie nawiązana w `__enter__`."""
        return self.client is not None

    def __enter__(self) -> "RemoteClient":
        """Nawiązuje sesję SSH przy wejściu do bloku `with RemoteClient(...) as ssh:`."""
        try:
            ssh = paramiko.SSHClient()
            # Środowisko laboratoryjne (Vagrant / lokalne VM): `AutoAddPolicy()` automatycznie akceptuje
            # klucz hosta nieznanej VM (bez ręcznego pytania "yes/no").
            # W środowisku produkcyjnym wymagane jest `load_system_host_keys()` + `RejectPolicy()` (ochrona przed MITM).
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(
                hostname=self.hostname,
                port=self.port,
                username=self.username,
                password=self.password,
                key_filename=self.key_file,
                timeout=self.timeout,
                # Jeśli podaliśmy jawnie hasło lub konkretny plik klucza (`.env`), nie szukamy losowych kluczy
                # w `~/.ssh/` ani u agenta SSH — zapobiega to przypadkowemu zablokowaniu przez zbyt wiele prób kluczy.
                look_for_keys=bool(not self.password and not self.key_file),
                allow_agent=bool(not self.password and not self.key_file),
            )
            self.client = ssh
            self.last_error = None
        except paramiko.AuthenticationException:
            # Zły login, niepasujący klucz prywatny lub odrzucone hasło.
            self.last_error = "Błąd uwierzytelniania SSH (sprawdź login, klucz prywatny lub hasło w pliku .env)."
            self.client = None
        except paramiko.SSHException as exc:
            # Błąd negocjacji protokołu SSH, zerwany kanał lub uszkodzony plik klucza.
            self.last_error = f"Błąd protokołu SSH: {exc}"
            self.client = None
        except Exception as exc:
            # Najczęściej timeout sieciowy, wyłączona VM albo odrzucone połączenie TCP (ConnectionRefusedError).
            self.last_error = f"Brak połączenia z hostem {self.hostname}:{self.port} ({exc})"
            self.client = None
        return self

    def run(self, command: str) -> tuple[str | None, str]:
        """
        Wykonuje komendę na zdalnej maszynie przez SSH i zwraca krotkę `(stdout, stderr)`.
        Gdy połączenie nie działa lub wystąpi błąd wykonania, zwraca `(None, komunikat_błędu)`.
        """
        if not self.client:
            return None, self.last_error or "Brak aktywnego połączenia SSH."
        try:
            # `exec_command` uruchamia zdalne polecenie z twardym limitem czasu `self.timeout`
            # i zwraca trzy strumienie plikopodobne: (stdin, stdout, stderr).
            _, stdout, stderr = self.client.exec_command(command, timeout=self.timeout)
            # Odczytujemy oba strumienie i dekodujemy jako UTF-8 (`errors="replace"` chroni przed błędem na dziwnych bajtach).
            out_text = stdout.read().decode("utf-8", errors="replace").strip()
            err_text = stderr.read().decode("utf-8", errors="replace").strip()
            return out_text, err_text
        except Exception as exc:
            return None, f"Błąd wykonania zdalnej komendy: {exc}"

    def run_ps(self, ps_script: str) -> tuple[str | None, str]:
        """
        Uruchamia zapytanie PowerShell na zdalnym hoście Windows z OpenSSH Server.
        Użycie `-EncodedCommand` (UTF-16LE Base64) eliminuje błędy escapowania cudzysłowów
        oraz potoków niezależnie od domyślnej powłoki SSH (cmd.exe lub powershell.exe).
        """
        # Wyłączamy pasek postępu (psuje JSON) i wymuszamy kodowanie wyjścia konsoli na UTF-8.
        full_script = (
            "$ProgressPreference = 'SilentlyContinue'; "
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            f"{ps_script}"
        )
        # Flaga `-EncodedCommand` PowerShella wymaga dokładnego kodowania bajtów UTF-16 Little Endian w Base64.
        encoded = base64.b64encode(full_script.encode("utf-16le")).decode("ascii")
        return self.run(f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}")

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        """
        Zamyka połączenie SSH przy wyjściu z bloku `with`.
        Zwrócenie `False` oznacza, że ewentualne wyjątki z wnętrza bloku `with` NIE są tłumione.
        """
        if self.client:
            self.client.close()
            self.client = None
        return False
