# miniSIEM

miniSIEM zbiera logi i metryki z kilku maszyn, wykrywa w nich próby włamania i pokazuje alerty w panelu WWW. Projekt powstał na Laboratoriach 08–09.

**Najważniejsze funkcje**

- Telemetria maszyn: CPU, RAM, dysk, czas pracy i status, odczytywane lokalnie (`LOCAL`) albo przez SSH.
- Przyrostowe pobieranie nieudanych logowań z Windows (`Event ID 4625`) oraz zdarzeń `sshd` i `sudo` z Linuksa i macOS.
- Archiwum dowodowe Apache Parquet, zapisywane przed analizą.
- Korelacja zdarzeń w `pandas` i Rejestr Reputacji IP z automatyczną blokadą adresu.
- Panel z licznikami, filtrami, podglądem oryginalnego wpisu logu i motywem jasnym oraz ciemnym.

**Technologie:** Python, FastAPI, SQLAlchemy 2.0 (SQLite), Pydantic v2, pandas, pyarrow, paramiko, psutil. Frontend to HTML, CSS i moduły JavaScript ES6, bez frameworków i CDN.

## Wymagania i środowisko

- Python 3.10 lub nowszy.
- Co najmniej dwie maszyny z różnymi systemami, na przykład:

| Maszyna | System | Tryb | Uprawnienia do odczytu logów |
| :--- | :--- | :--- | :--- |
| Komputer z backendem | Windows | `LOCAL` | Terminal uruchomiony jako Administrator albo konto w grupie *Czytelnicy dziennika zdarzeń* |
| Maszyna wirtualna | Linux, np. Ubuntu | `SSH` | Użytkownik w grupie `adm` lub `systemd-journal`, ewentualnie `sudo` bez hasła |

Bez uprawnień do dziennika `Security` pobranie logów z Windows kończy się błędem 502 z opisem przyczyny.

## Instalacja i uruchomienie

### 1. Backend (`http://127.0.0.1:8000`)

Windows (PowerShell):

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python seed.py
python run.py
```

Linux i macOS:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python seed.py
python run.py
```

Przed `python run.py` uzupełnij plik `.env`. Nie trafia on do repozytorium.

| Zmienna | Znaczenie |
| :--- | :--- |
| `SECRET_KEY` | Klucz podpisu JWT. Wpisz własny losowy ciąg, minimum 32 znaki. |
| `ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES` | Algorytm podpisu i czas ważności sesji w minutach. |
| `DATABASE_URL` | Adres bazy, domyślnie plik `backend/siem.db`. |
| `SSH_DEFAULT_USER` | Użytkownik SSH dla maszyn, które nie mają własnego. |
| `SSH_KEY_FILE`, `SSH_PASSWORD` | Ścieżka do klucza prywatnego albo hasło SSH. Wystarczy jedno z nich. |
| `SSH_TIMEOUT` | Limit czasu połączenia SSH w sekundach. |
| `TELEMETRY_WARN_CPU`, `TELEMETRY_WARN_RAM`, `TELEMETRY_WARN_DISK` | Progi (w %), po których maszyna dostaje status `WARNING`. |

Losowy klucz wygenerujesz poleceniem:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### 2. Frontend (`http://127.0.0.1:5500`)

W drugim terminalu, w katalogu `frontend/`:

```bash
python -m http.server 5500 --bind 127.0.0.1
```

Można też użyć rozszerzenia Live Server w VS Code. Plik `index.html` otwarty bezpośrednio z dysku nie zadziała, bo moduły ES6 i ciasteczko sesji wymagają HTTP.

### 3. Konta startowe

| Login | Hasło | Rola | Dostęp |
| :--- | :--- | :--- | :--- |
| `admin` | `Admin123!` | `ADMIN` | Monitoring i konfiguracja |
| `analyst` | `Analyst123!` | `ANALYST` | Tylko monitoring |

Konta tworzy `seed.py` i służą tylko do pracy w laboratorium. Nowe konto z formularza rejestracji zawsze dostaje rolę `ANALYST`.

## REST API

Pełna dokumentacja Swagger UI jest pod adresem `http://127.0.0.1:8000/docs`.

| Metoda i ścieżka | Dostęp | Opis |
| :--- | :--- | :--- |
| `POST /api/auth/register` | publiczny | Rejestracja konta |
| `POST /api/auth/login` | publiczny | Logowanie, zwraca token i ustawia ciasteczko `HttpOnly` |
| `POST /api/auth/logout` | publiczny | Wylogowanie, usuwa ciasteczko |
| `GET /api/auth/me` | zalogowani | Profil użytkownika |
| `GET /api/hosts` | zalogowani | Lista maszyn |
| `POST /api/hosts` | `ADMIN` | Dodanie maszyny |
| `PUT /api/hosts/{host_id}` | `ADMIN` | Zmiana parametrów maszyny |
| `DELETE /api/hosts/{host_id}` | `ADMIN` | Usunięcie maszyny razem z jej alertami i metadanymi archiwów |
| `GET /api/hosts/{host_id}/telemetry` | zalogowani | Bieżące metryki maszyny |
| `POST /api/hosts/{host_id}/logs` | zalogowani | Pobranie nowych logów, archiwizacja i analiza |
| `GET /api/alerts` | zalogowani | Alerty od najnowszych, filtry `severity` i `host_id` |
| `GET /api/iocs` | zalogowani | Rejestr Reputacji IP |
| `POST /api/iocs` | `ADMIN` | Dodanie adresu IP |
| `PUT /api/iocs/{ioc_id}` | `ADMIN` | Zmiana statusu lub notatki |
| `DELETE /api/iocs/{ioc_id}` | `ADMIN` | Usunięcie adresu |

## Reguły detekcji

| Alert | Kiedy powstaje | Poziom |
| :--- | :--- | :--- |
| `BRUTE_FORCE` | Co najmniej 5 nieudanych logowań z jednego IP w oknie 5 minut | `CRITICAL` |
| `PRIVILEGED_ACCOUNT_ATTACK` | Nieudane logowanie na `root`, `admin` lub `administrator` | `WARNING`, a od 3 prób w 5 minut `CRITICAL` |
| `CROSS_HOST_ATTACK` | To samo IP wywołało alert na innej maszynie w ciągu 30 minut | `CRITICAL`, adres dostaje status `BANNED` |
| `FAILED_LOGIN`, `INVALID_USER`, `WIN_FAILED_LOGIN`, `SUDO_USAGE` | Pojedyncze zdarzenie z sieciowym adresem źródłowym, poniżej progów | Zależny od reputacji IP |

Seria prób daje jeden zbiorczy alert. Okno 5 minut działa w obrębie jednego pobrania logów.

**Reputacja IP:** adres `TRUSTED` nie generuje alertów, `UNKNOWN` daje `WARNING`, a `BANNED` od razu `CRITICAL`. Nowe adresy trafiają do rejestru jako `UNKNOWN`.

## Zabezpieczenia (OWASP Top 10:2025)

- **Kontrola dostępu:** każda trasa SIEM wymaga sesji (401), a zmiany konfiguracji roli `ADMIN` (403).
- **Sesja:** hasła haszowane `bcrypt`, token JWT w pamięci przeglądarki i w ciasteczku `HttpOnly` z `SameSite=Lax`. Po wylogowaniu dane znikają z DOM.
- **XSS:** dane z logów trafiają na stronę tylko przez `textContent`, a CSP dopuszcza skrypty wyłącznie z własnego źródła.
- **Wstrzykiwanie poleceń i SQL:** `subprocess.run` z `shell=False` i limitem czasu, zapytania przez SQLAlchemy, walidacja wejścia w Pydantic.
- **Path Traversal:** nazwy archiwów są sprawdzane względem katalogu `backend/storage/`.
- **Podszywanie się pod cudze IP:** adres źródłowy jest czytany z końca wpisu `sshd`, więc spreparowany login go nie podmieni.
- **Sekrety:** `SECRET_KEY` i dane SSH są tylko w `.env`.

## Weryfikacja i testy

Skrypty z katalogu `tools/` generują nieudane logowania i działają tylko na adresach lokalnych i prywatnych. Uruchamiaj je z głównego katalogu projektu. Skrypt SSH wymaga aktywnego `backend/.venv`.

| Polecenie | Oczekiwany wynik w panelu |
| :--- | :--- |
| `powershell -ExecutionPolicy Bypass -File .\tools\trigger_win_events.ps1 -Count 6` | Alert `BRUTE_FORCE` dla maszyny Windows |
| `python tools/trigger_ssh_events.py --host 127.0.0.1 --port 2222 --count 6` | Alert `BRUTE_FORCE` dla maszyny Linux |
| `python tools/trigger_ssh_events.py --host 127.0.0.1 --port 2222 --user root --count 3` | Alert `PRIVILEGED_ACCOUNT_ATTACK` |
| `python tools/trigger_ssh_events.py --host 127.0.0.1 --port 2222 --test-html-login` | Login `<img_src=x_onerror=alert(1)>` widoczny jako zwykły tekst w tabeli i po kliknięciu „Pokaż log” |

Adres i port dopasuj do swojej maszyny wirtualnej. Po wygenerowaniu zdarzeń kliknij „Pobierz i analizuj logi” na karcie maszyny. Kolejne kliknięcie bez nowych zdarzeń powinno zgłosić ich brak.

Żeby zobaczyć `CROSS_HOST_ATTACK`, zaatakuj obie maszyny z tego samego adresu w ciągu 30 minut. Dla Windows podaj adres karty Host-Only, np. `-TargetIp 192.168.56.1`.

## Autorzy

- [michalpatola](https://github.com/michalpatola)
- [atomwoz](https://github.com/atomwoz)
