/**
 * Centralny klient HTTP REST API (`js/api.js`).
 *
 * Wszystkie zapytania sieciowe do backendu FastAPI (`http://127.0.0.1:8000/api`) przechodzą
 * przez ten jeden moduł (wzorzec warstwy dostępu do danych — Data Access Layer).
 *
 * Gotowe w starterze:
 * - Wrapper `request()` (token JWT w pamięci RAM modułu + obsługa ciasteczka `HttpOnly`
 *   przez `credentials: "include"` oraz globalny callback `onUnauthorized`).
 * - Obiekt `authApi` (100% kompatybilny z `js/auth.js` z Lab 03).
 * - Wzorcowy obiekt `hostsApi` (pełny CRUD `/api/hosts`).
 *
 * Zadania do samodzielnej implementacji:
 * - Etap 1: Uzupełnij metody `getAll`, `create`, `update`, `remove` w obiekcie `iocsApi`.
 * - Etap 2–5: Uzupełnij metody `getTelemetry`, `fetchHostLogs`, `getAlerts` w obiekcie `logsApi`.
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
 * TODO (Etap 1): Klient rejestru reputacji adresów IP (`/api/iocs`).
 * Wzoruj się na obiekcie `hostsApi` powyżej.
 */
export const iocsApi = {
  async getAll() {
    // TODO (Etap 1): Wyślij żądanie GET /iocs przez `request("/iocs")` i zwróć tablicę JSON.
    return [];
  },

  async create(iocData) {
    // TODO (Etap 1): Wyślij żądanie POST /iocs z ciałem JSON i obsłuż błędy przez extractErrorMessage.
    throw new Error("TODO (Etap 1): Uzupełnij metodę iocsApi.create() w pliku js/api.js.");
  },

  async update(iocId, iocData) {
    // TODO (Etap 1): Wyślij żądanie PUT /iocs/{iocId} z ciałem JSON i obsłuż odpowiedź.
    throw new Error("TODO (Etap 1): Uzupełnij metodę iocsApi.update() w pliku js/api.js.");
  },

  async remove(iocId) {
    // TODO (Etap 1): Wyślij żądanie DELETE /iocs/{iocId} i obsłuż błędy.
    throw new Error("TODO (Etap 1): Uzupełnij metodę iocsApi.remove() w pliku js/api.js.");
  },
};

/**
 * TODO (Etapy 2–5): Klient telemetrii, potoku ETL logów oraz odczytu alertów.
 */
export const logsApi = {
  async getTelemetry(hostId) {
    // TODO (Etap 2): Wyślij GET /hosts/{hostId}/telemetry i zwróć obiekt JSON metryk.
    throw new Error("TODO (Etap 2): Uzupełnij metodę logsApi.getTelemetry() w pliku js/api.js.");
  },

  async fetchHostLogs(hostId) {
    // TODO (Etap 5): Wyślij POST /hosts/{hostId}/logs uruchamiający potok ETL + analizę pandas.
    throw new Error("TODO (Etap 5): Uzupełnij metodę logsApi.fetchHostLogs() w pliku js/api.js.");
  },

  async getAlerts(filters = {}) {
    // TODO (Etap 5): Wyślij GET /alerts z opcjonalnymi parametrami (?severity=...&host_id=...) przez URLSearchParams.
    // Obiekt `filters` z `app.js` przekazuje klucze `{ severity, host_id }` (pomiń puste wartości "").
    return [];
  },
};
