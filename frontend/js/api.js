/**
 * Centralny klient HTTP REST API (`js/api.js`).
 *
 * Wszystkie zapytania sieciowe do backendu FastAPI (`http://127.0.0.1:8000/api`) przechodzą
 * przez ten jeden moduł (wzorzec warstwy dostępu do danych — Data Access Layer).
 * 
 * Działa analogicznie do backend/app/routers, ale odpowiada za wysyłanie zapytań HTTP z frontendu,
 * zamiast ich odbioru na backendzie.
 * 
 * Nie przejmujemy się tu w ogóle uprawnieniami użytkownika, bo je i tak zawsze sprawdza backend.
 *
 * Gotowe w starterze:
 * - Wrapper `request()` (token JWT w pamięci RAM modułu + obsługa ciasteczka `HttpOnly`
 *   przez `credentials: "include"` oraz globalny callback `onUnauthorized`).
 * - Obiekt `authApi` (100% kompatybilny z `js/auth.js` z Lab 03).
 * - Wzorcowy obiekt `hostsApi` (pełny CRUD `/api/hosts`).
 *
 * Zaimplementowane w kolejnych etapach:
 * - Etap 1: `iocsApi` (CRUD rejestru reputacji IP).
 * - Etapy 2 i 5: `logsApi` (telemetria, uruchomienie potoku logów, lista alertów z filtrami).
 */

// Dopasowanie hosta (`127.0.0.1` vs `localhost`) do paska adresu przeglądarki gwarantuje,
// że ciasteczko sesyjne HttpOnly (`SameSite=Lax`) jest uznawane za ten sam site i działa także po F5.
const API_HOST =
  typeof window !== "undefined" && window.location.hostname === "localhost"
    ? "localhost"
    : "127.0.0.1";
const API_BASE = `http://${API_HOST}:8000/api`;

// Zmienna prywatna modułu ES6 — token JWT trzymany WYŁĄCZNIE w pamięci RAM (nie w `localStorage`!),
// dzięki czemu w razie XSS nie da się go odczytać z trwałego magazynu przeglądarki.
// Po odświeżeniu F5 ta zmienna zeruje się do `null`, ale rolę uwierzytelnienia przejmuje ciasteczko `HttpOnly`.
let authToken = null;
// Funkcja zwrotna (rejestrowana przez `auth.js`), uruchamiana automatycznie gdy serwer zwróci HTTP 401.
let onUnauthorizedCallback = null;

export function setToken(token) {
  authToken = token;
}

export function getToken() {
  return authToken;
}

export function clearToken() {
  authToken = null;
}

export function onUnauthorized(callback) {
  onUnauthorizedCallback = callback;
}

/**
 * Bazowy wrapper dla zapytań `Fetch API` z automatycznym doklejaniem tokena, ciasteczek,
 * nagłówka `Content-Type: application/json` oraz centralną obsługą błędów sieciowych i HTTP 401.
 * W przeciwieństwie do Pythona, nie dopisuję się przed każdą funkcją @ request, tylko jawnie się
 * go wywołuje zamiast wbudowanego fetch().
 */
async function request(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  // Kopiujemy ewentualne własne nagłówki z `options`, aby nie modyfikować obiektu wywołującego.
  const headers = { ...(options.headers || {}) };

  // Jeśli mamy token w RAM (świeżo po logowaniu), dołączamy nagłówek `Authorization: Bearer ...`.
  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }

  // Dla zwykłych obiektów JSON (czyli gdy body istnieje i nie jest formularzem `FormData` ani `URLSearchParams`)
  // automatycznie ustawiamy nagłówek `Content-Type: application/json`.
  if (
    options.body &&
    !(options.body instanceof FormData) &&
    !(options.body instanceof URLSearchParams)
  ) {
    headers["Content-Type"] = "application/json";
  }

  let response;
  try {
    // `credentials: "include"` nakazuje przeglądarce wysyłać i odbierać ciasteczko `HttpOnly`
    // także w zapytaniach cross-origin (port 5500 -> port 8000).
    response = await fetch(url, {
      ...options,
      headers,
      credentials: "include",
    });
  } catch {
    // `fetch()` rzuca wyjątek głównie przy braku połączenia sieciowego, wyłączonym backendzie lub błędzie CORS.
    throw new Error(
      "Brak łączności z serwerem API (sprawdź, czy backend działa pod adresem http://127.0.0.1:8000)."
    );
  }

  // Jeśli sesja wygasła lub token jest nieważny (401 na trasie innej niż samo logowanie),
  // czyścimy token w RAM i powiadamiamy `auth.js`, który wyloguje interfejs.
  if (response.status === 401 && endpoint !== "/auth/login") {
    clearToken();
    if (typeof onUnauthorizedCallback === "function") {
      onUnauthorizedCallback();
    }
  }

  return response;
}

/**
 * Pomocnicze odczytanie czytelnego komunikatu błędu z odpowiedzi JSON FastAPI
 * (obsługuje zarówno `HTTPException` z polem `detail: string`, jak i błędy walidacji Pydantic 422 z listą `detail: [...]`).
 */
async function extractErrorMessage(res, fallbackMessage) {
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  // Standardowy błąd biznesowy FastAPI (`raise HTTPException(detail="...")`).
  if (typeof data.detail === "string") {
    return data.detail;
  }
  // Błąd walidacji Pydantic v2 (422): tablica obiektów `{ loc, msg, type }`.
  if (Array.isArray(data.detail) && data.detail.length > 0) {
    return data.detail.map((item) => item.msg).join("; ");
  }
  return fallbackMessage;
}

/**
 * GOTOWE: Klient uwierzytelniania (`/api/auth`) — zgodny z `auth.js` z Lab 03.
 */
export const authApi = {
  /** Rejestruje nowe konto (zawsze dostaje rolę `ANALYST` po stronie backendu). */
  async register(username, password) {
    const res = await request("/auth/register", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Błąd podczas rejestracji użytkownika."));
    }
    return await res.json();
  },

  /** Loguje użytkownika formularzem `OAuth2PasswordRequestForm` (`application/x-www-form-urlencoded`). */
  async login(username, password) {
    // Backend używa `OAuth2PasswordRequestForm`, który wymaga kodowania formularzowego, a nie JSON!
    const params = new URLSearchParams();
    params.append("username", username);
    params.append("password", password);

    const res = await request("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: params,
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Niepoprawny login lub hasło."));
    }
    return await res.json();
  },

  /** Unieważnia ciasteczko `HttpOnly` po stronie serwera oraz czyści token z pamięci RAM. */
  async logout() {
    try {
      await request("/auth/logout", { method: "POST" });
    } catch {
      // Ignorujemy błąd sieciowy podczas wylogowania — lokalny stan i tak musimy wyczyścić.
    }
    clearToken();
  },

  /** Pobiera profil zalogowanego użytkownika (`{ id, username, role }`) lub zwraca `null` przy braku sesji. */
  async getMe() {
    const res = await request("/auth/me");
    if (!res.ok) {
      return null;
    }
    try {
      return await res.json();
    } catch {
      return null;
    }
  },
};

/**
 * WZORZEC GOTOWY: Klient zarządzania monitorowanymi maszynami (`/api/hosts`).
 * Zwróć uwagę na `encodeURIComponent(hostId)` przy wstawianiu ID do ścieżki URL.
 */
export const hostsApi = {
  async getAll() {
    const res = await request("/hosts");
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać listy maszyn."));
    }
    return await res.json();
  },

  async create(hostData) {
    const res = await request("/hosts", {
      method: "POST",
      body: JSON.stringify(hostData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się dodać maszyny."));
    }
    return await res.json();
  },

  async update(hostId, hostData) {
    const res = await request("/hosts/" + encodeURIComponent(hostId), {
      method: "PUT",
      body: JSON.stringify(hostData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się zaktualizować maszyny."));
    }
    return await res.json();
  },

  async remove(hostId) {
    const res = await request("/hosts/" + encodeURIComponent(hostId), {
      method: "DELETE",
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się usunąć maszyny."));
    }
    // DELETE zwraca status 204 No Content (puste body), więc nie wywołujemy `res.json()`.
    return true;
  },
};

/**
 * Klient rejestru reputacji adresów IP (`/api/iocs` — Etap 1).
 * Zaimplementowany analogicznie do `hostsApi`: korzysta z centralnego wrappera `request()`
 * (automatyczny nagłówek Bearer + ciasteczko `HttpOnly`) oraz `encodeURIComponent` na ID.
 */
export const iocsApi = {
  /** Pobiera pełną listę wpisów z tabeli `ip_registry` (`GET /api/iocs`). */
  async getAll() {
    const res = await request("/iocs");
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać rejestru adresów IP."));
    }
    return await res.json();
  },

  /** Dodaje nowy adres IP do rejestru (`POST /api/iocs`, wymaga roli `ADMIN`). */
  async create(iocData) {
    const res = await request("/iocs", {
      method: "POST",
      body: JSON.stringify(iocData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się dodać adresu IP do rejestru."));
    }
    return await res.json();
  },

  /** Aktualizuje status lub notatkę wybranego wpisu IoC (`PUT /api/iocs/{iocId}`, wymaga roli `ADMIN`). */
  async update(iocId, iocData) {
    const res = await request("/iocs/" + encodeURIComponent(iocId), {
      method: "PUT",
      body: JSON.stringify(iocData),
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się zaktualizować wpisu IP."));
    }
    return await res.json();
  },

  /** Usuwa wpis z rejestru IP (`DELETE /api/iocs/{iocId}`, 204 No Content, wymaga roli `ADMIN`). */
  async remove(iocId) {
    const res = await request("/iocs/" + encodeURIComponent(iocId), {
      method: "DELETE",
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się usunąć wpisu z rejestru IP."));
    }
    // Odpowiedź 204 No Content nie zawiera JSON-a, więc zwracamy `true`.
    return true;
  },
};

/**
 * Klient telemetrii (Etap 2), potoku ETL logów oraz odczytu alertów (Etap 5).
 * ETL:
 *  Extract - pobieranie surowych danych,
 *  Transform - normalizacja do wspólnego schematu,
 *  Load - zapis docelowy i archiwizacja.
 */
export const logsApi = {
  /** Pobiera bieżące metryki zasobów (CPU, RAM, dysk, uptime, status) dla wskazanej maszyny. */
  async getTelemetry(hostId) {
    const res = await request("/hosts/" + encodeURIComponent(hostId) + "/telemetry");
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać telemetrii maszyny."));
    }
    return await res.json();
  },

  /**
   * Uruchamia potok logów maszyny: pobranie, archiwum Parquet i korelację (`POST /api/hosts/{hostId}/logs`).
   * Zwraca podsumowanie `{ host_id, fetched_records, archive_file, alerts_created }`.
   */
  async fetchHostLogs(hostId) {
    const res = await request("/hosts/" + encodeURIComponent(hostId) + "/logs", {
      method: "POST",
    });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać i przeanalizować logów maszyny."));
    }
    return await res.json();
  },

  /** Pobiera alerty od najnowszych (`GET /api/alerts`), opcjonalnie filtrowane po `{ severity, host_id }`. */
  async getAlerts(filters = {}) {
    // `URLSearchParams` sam koduje znaki specjalne. Puste wartości pomijamy, bo `?severity=` backend odrzuca kodem 422.
    const params = new URLSearchParams();
    for (const key of ["severity", "host_id"]) {
      if (filters[key]) {
        params.set(key, filters[key]);
      }
    }
    const query = params.toString();
    const res = await request(query ? `/alerts?${query}` : "/alerts");
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać listy alertów."));
    }
    return await res.json();
  },
};
