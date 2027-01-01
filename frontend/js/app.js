/**
 * Główny moduł interfejsu użytkownika miniSIEM (`js/app.js`).
 *
 * Odpowiada za stan warstwy prezentacji, renderowanie kart maszyn, tabel i okien `<dialog>`,
 * obsługę formularzy oraz reakcję na zdarzenia logowania/wylogowania z `auth.js`.
 * Całe budowanie DOM odbywa się WYŁĄCZNIE przez `createEl` / `textContent` / `clearContainer` (ochrona przed XSS).
 *
 * Gotowe w starterze (Zero-Edit Boot + wzorzec referencyjny):
 * - Rejestracja callbacków sesji `HttpOnly` (`onLoginSuccess` / `onLogoutSuccess`), uruchamianych przez `main.js` / `auth.js`.
 * - Przełączanie widoków `#viewDashboard` / `#viewConfig` (`#navDashboard`, `#navConfig`).
 * - Kompletny, bezpieczny wzorzec CRUD oraz kart dla modelu `Host` (`renderHostsCards`,
 *   `renderHostsAdminTable`, obsługa `<dialog id="hostEditDialog">` i `<dialog id="confirmDeleteDialog">`).
 *
 * Zaimplementowane w kolejnych etapach:
 * 1. Etap 1 — Kontrola widoczności RBAC oraz Rejestr reputacji adresów IP:
 *    - ukrycie zakładki `#navConfig` klasą `.hidden` dla kont o roli innej niż `"ADMIN"` w `onLoginSuccess(user)`,
 *    - `renderIocsAdminTable` (formularz `#iocForm` jest już podpięty): lista IP, zmiana statusu i usuwanie w `<dialog>`.
 * 2. Etap 2 — Telemetria maszyn (`handleFetchTelemetry`):
 *    pobranie metryk przez `logsApi.getTelemetry(host.id)` i wyświetlenie CPU, RAM, Dysku, Uptime i statusu.
 * 3. Etap 5 — Potok logów, tabela alertów, podgląd `raw_log`, motyw Dark/Light i higiena sesji:
 *    - `initThemeToggle()`: przełącznik klasy `body.dark` na przycisku `#themeToggle` z zapisem w `localStorage`,
 *    - `handleCollectLogs(host)`: wyzwolenie `logsApi.fetchHostLogs(host.id)` i odświeżenie alertów,
 *    - `renderAlertsTable(alerts)` + `openRawLogModal(alertItem)`: bezpieczne budowanie wierszy tabeli `#alertsBody`,
 *      aktualizacja liczników KPI (`#kpiAlertsTotal`, `#kpiCriticalCount`), obsługa filtrów (`#filterSeverity`, `#filterHost`)
 *      oraz podgląd surowego logu w `<dialog id="rawLogDialog">` WYŁĄCZNIE przez `createEl` / `textContent` (zakaz `innerHTML`!),
 *    - `clearSensitiveDOM()`: fizyczne wyczyszczenie kontenerów danych (`#hostsContainer`, `#alertsBody`,
 *      `#hostsListAdmin`, `#iocListAdmin`) i wyzerowanie liczników KPI w `onLogoutSuccess`.
 */

import { hostsApi, iocsApi, logsApi } from "./api.js";
import { onLoginSuccess, onLogoutSuccess } from "./auth.js";
import { createEl, clearContainer } from "./dom.js";

// Lokalna pamięć podręczna listy maszyn pobranej z API (przydaje się np. do mapowania `host_id` -> `hostname` w tabeli alertów).
let cachedHosts = [];
// Pamięć podręczna ostatnich odczytów telemetrii (`host.id` -> dane z `/telemetry`),
// dzięki której przełączanie zakładek Monitoring <-> Konfiguracja odświeża listę maszyn bez kasowania już pobranych metryk.
const telemetryCache = new Map();
// Rola aktualnie zalogowanego operatora (`"ADMIN"` | `"ANALYST"` | `null`) — służy do kontroli widoczności zakładki Konfiguracja (RBAC w UI).
let currentUserRole = null;
// Przechowuje funkcję asynchroniczną do wykonania dopiero wtedy, gdy operator kliknie "Usuń" w `<dialog id="confirmDeleteDialog">`.
let pendingDeleteAction = null;
// ID maszyn, dla których potok logów jeszcze trwa. Drugie kliknięcie pobrałoby te same zdarzenia i zdublowało alerty.
const hostsCollectingLogs = new Set();
// Numer ostatniego zapytania o alerty. Pozwala pominąć spóźnioną odpowiedź dla poprzednio wybranych filtrów.
let lastAlertsRequest = 0;

// Klucz w `localStorage`, pod którym pamiętamy wybrany motyw (`"dark"` | `"light"`).
const THEME_STORAGE_KEY = "minisiem-theme";

/**
 * Formatuje znacznik czasu ISO-8601 z backendu (np. `"2026-12-20T18:15:02.123456+00:00"`)
 * na czytelny format `YYYY-MM-DD HH:MM:SS UTC`.
 * Używane w kolumnie „Ostatnia zmiana” tabeli IoC, na kartach telemetrii oraz w tabeli alertów.
 */
function formatUtcTimestamp(isoValue) {
  // Gdy brak daty (null/undefined/pusty napis), zwracamy estetyczną pauzę.
  if (!isoValue) return "—";
  const parsed = new Date(isoValue);
  // `Number.isNaN(parsed.getTime())` wykrywa niepoprawną datę (Invalid Date) — zwracamy wtedy surowy tekst.
  if (Number.isNaN(parsed.getTime())) return String(isoValue);
  // `toISOString()` zawsze zwraca czas w strefie UTC w formacie `YYYY-MM-DDTHH:MM:SS.sssZ`:
  // zamieniamy literę `T` na spację i ucinamy milisekundy (`.slice(0, 19)` bierze pierwsze 19 znaków).
  return parsed.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

/** Mapuje status reputacji adresu IP (`TRUSTED` / `BANNED` / `UNKNOWN`) na klasę kolorystyczną odznaki z `siem.css`. */
function getIocBadgeClass(status) {
  // `String(status || "").toUpperCase()` uodparnia funkcję na `null`/`undefined` i wielkość liter.
  switch (String(status || "").toUpperCase()) {
    case "TRUSTED":
      return "badge-trusted";  // Zielona odznaka (biała lista)
    case "BANNED":
      return "badge-banned";   // Czerwona odznaka (zablokowany)
    default:
      return "badge-unknown";  // Pomarańczowa odznaka (nieznany)
  }
}

/** Mapuje status kondycji maszyny z telemetrii (`OK` / `WARNING` / `OFFLINE`) na klasę odznaki z `siem.css`. */
function getTelemetryBadgeClass(status) {
  switch (String(status || "").toUpperCase()) {
    case "OK":
      return "badge-ok";       // Zielona (wszystkie metryki poniżej progów)
    case "WARNING":
      return "badge-warning";  // Pomarańczowa (przekroczono próg CPU/RAM/dysku)
    case "OFFLINE":
      return "badge-offline";  // Czerwona (host nieaktywny lub błąd połączenia)
    default:
      return "badge-info";
  }
}

/** Mapuje poziom ważności alertu (`CRITICAL` / `WARNING` / `INFO`) na klasę odznaki z `siem.css`. */
function getSeverityBadgeClass(severity) {
  switch (String(severity || "").toUpperCase()) {
    case "CRITICAL":
      return "badge-critical";
    case "WARNING":
      return "badge-warning";
    default:
      return "badge-info";
  }
}

/** Zwraca nazwę maszyny z `cachedHosts` albo jej ID, gdy nie ma jej na liście (np. została właśnie usunięta). */
function getHostLabel(hostId) {
  return cachedHosts.find((host) => host.id === hostId)?.hostname || `ID ${hostId}`;
}

// =====================================================================
// POMOCNICZE BANERY STATUSU I OKNO POTWIERDZENIA (<dialog>)
// =====================================================================

/**
 * Wyświetla lub ukrywa baner komunikatu (`#dashboardStatus` albo `#configStatus`).
 * Pusty `message` czyści tekst i chowa baner klasą `.hidden`.
 */
function showBanner(selector, message, type = "info") {
  const banner = document.querySelector(selector);
  if (!banner) return;
  if (!message) {
    banner.textContent = "";
    banner.className = "siem-status-banner hidden";
    return;
  }
  // Bezpieczny zapis wyłącznie przez `textContent` (nigdy `innerHTML`).
  banner.textContent = message;
  // Warianty klasy `type`: `"info"` | `"success"` (zielona ramka) | `"error"` (czerwona ramka).
  banner.className = `siem-status-banner ${type}`;
}

/** Skrót do wyświetlania komunikatów operacyjnych nad panelem Monitoring (`#dashboardStatus`). */
function showDashboardStatus(message, type = "info") {
  // Operacja zakończona już po wylogowaniu nie może wpisać do DOM nazwy maszyny.
  if (message && currentUserRole === null) return;
  showBanner("#dashboardStatus", message, type);
}

/** Skrót do wyświetlania komunikatów operacyjnych nad panelem Konfiguracja (`#configStatus`). */
function showConfigStatus(message, type = "info") {
  showBanner("#configStatus", message, type);
}

/**
 * Otwiera nieblokujące, natywne okno `<dialog id="confirmDeleteDialog">` (zamiast zakazanego `window.confirm`).
 * Wzorzec z opóźnionym callbackiem: funkcję `onConfirm` odkładamy w zmiennej modułu `pendingDeleteAction`,
 * a nasłuchiwacz przycisku `#confirmDeleteYesBtn` w `initApp()` wykona ją dopiero po kliknięciu „Usuń”.
 */
function askDeleteConfirmation(descriptionText, onConfirm) {
  const dialog = document.querySelector("#confirmDeleteDialog");
  const textEl = document.querySelector("#confirmDeleteText");
  if (!dialog || !textEl) return;

  // Wpisujemy tekst pytania przez `textContent` (bezpieczne nawet gdy nazwa hosta zawiera znaki `< >`).
  textEl.textContent = descriptionText;
  pendingDeleteAction = onConfirm;
  // `showModal()` wyświetla `<dialog>` na warstwie top-layer przeglądarki z przyciemnionym tłem.
  dialog.showModal();
}

/**
 * Przełącza aktywny widok SPA między Panelem monitoringu (`dashboard`) a Konfiguracją (`config`)
 * oraz podświetla właściwą zakładkę klasą `.active`.
 * Operator `?.` (optional chaining) chroni przed błędem, gdyby któryś element nie istniał w DOM.
 */
function setActiveView(viewName) {
  const viewDashboard = document.querySelector("#viewDashboard");
  const viewConfig = document.querySelector("#viewConfig");
  const navDashboard = document.querySelector("#navDashboard");
  const navConfig = document.querySelector("#navConfig");

  // Dodatkowa blokada po stronie UI (obrona w głąb — realną barierą zawsze jest `403` na backendzie):
  // użytkownik bez roli `"ADMIN"` nie przełączy się na widok Konfiguracja.
  const effectiveView = viewName === "config" && currentUserRole === "ADMIN" ? "config" : "dashboard";

  if (effectiveView === "config") {
    viewDashboard?.classList.add("hidden");
    viewConfig?.classList.remove("hidden");
    navDashboard?.classList.remove("active");
    navConfig?.classList.add("active");
  } else {
    viewConfig?.classList.add("hidden");
    viewDashboard?.classList.remove("hidden");
    navConfig?.classList.remove("active");
    navDashboard?.classList.add("active");
  }
}

// =====================================================================
// Przełącznik motywu jasny / ciemny z zapisem w localStorage (Etap 5)
// =====================================================================

/**
 * Ustawia motyw zapisany w `localStorage`, a przy pierwszej wizycie zgodny z ustawieniem systemu operacyjnego.
 * Kliknięcie `#themeToggle` przełącza klasę `body.dark` (kolory podmieniają zmienne w `style.css`) i zapisuje wybór.
 */
function initThemeToggle() {
  const toggleBtn = document.querySelector("#themeToggle");
  if (!toggleBtn) return;

  // Etykieta mówi, co zrobi kliknięcie, więc w ciemnym motywie proponuje jasny.
  const updateLabel = (isDark) => {
    toggleBtn.textContent = isDark ? "Motyw jasny" : "Motyw ciemny";
  };

  const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
  const startsDark = savedTheme
    ? savedTheme === "dark"
    : window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.body.classList.toggle("dark", startsDark);
  updateLabel(startsDark);

  toggleBtn.addEventListener("click", () => {
    // `toggle()` zwraca `true`, gdy po przełączeniu klasa `dark` jest ustawiona.
    const isDark = document.body.classList.toggle("dark");
    localStorage.setItem(THEME_STORAGE_KEY, isDark ? "dark" : "light");
    updateLabel(isDark);
  });
}

// =====================================================================
// WZORZEC GOTOWY: Karty oraz CRUD monitorowanych maszyn (Host)
// =====================================================================

/**
 * Wypełnia listę rozwijaną `<select id="filterHost">` nad tabelą alertów aktualnymi maszynami z bazy,
 * zachowując wcześniej wybrany filtr (`previousValue`), jeśli nadal istnieje na nowej liście.
 */
function populateHostFilter(hosts) {
  const selectEl = document.querySelector("#filterHost");
  if (!selectEl) return;

  // Zapamiętujemy aktualnie wybrane ID hosta, żeby odświeżenie danych nie resetowało filtra analitykowi.
  const previousValue = selectEl.value;
  clearContainer(selectEl);
  // Pierwsza opcja o pustym `value=""` oznacza brak filtrowania po maszynie.
  selectEl.appendChild(createEl("option", { text: "Wszystkie maszyny", attrs: { value: "" } }));

  for (const host of hosts) {
    selectEl.appendChild(
      createEl("option", {
        text: `${host.hostname} (${host.ip_address})`,
        attrs: { value: String(host.id) },
      })
    );
  }
  // Przywracamy wybór użytkownika (jeśli usunięto tego hosta, przeglądarka bezpiecznie nie dopasuje wartości).
  selectEl.value = previousValue;
}

/**
 * Renderuje karty wszystkich monitorowanych maszyn w `#hostsContainer` oraz aktualizuje kafelek KPI `#kpiHostsCount`.
 * Wzorzec bezpiecznego budowania złożonych komponentów przez `createEl` (zero `innerHTML`).
 * KPI (Key Performance Indicators) to w dashboardach SOC te trzy duże kafelki liczbowe na samej górze panelu Monitoring.
 */
function renderHostsCards(hosts) {
  const container = document.querySelector("#hostsContainer");
  const kpiHosts = document.querySelector("#kpiHostsCount");
  // Aktualizacja pierwszego kafelka KPI („Monitorowane maszyny”).
  if (kpiHosts) {
    kpiHosts.textContent = String(hosts.length);
  }
  if (!container) return;

  // Czyścimy stare karty przed zbudowaniem świeżego widoku (przez `replaceChildren()`).
  clearContainer(container);

  if (hosts.length === 0) {
    container.appendChild(
      createEl("p", {
        className: "siem-muted",
        text: "Brak skonfigurowanych maszyn. Przejdź do zakładki Konfiguracja, aby dodać hosta.",
      })
    );
    return;
  }

  for (const host of hosts) {
    // Ramka telemetrii konkretnej maszyny — jeśli wcześniej pobraliśmy już metryki tego hosta,
    // odtwarzamy je z `telemetryCache`, aby przełączanie zakładek nie zerowało ich do `--%`.
    const telemetryBox = createEl("div", {
      className: "siem-telemetry-box",
      attrs: { id: `telemetry-host-${host.id}` },
    });
    if (telemetryCache.has(host.id)) {
      renderTelemetryBox(telemetryBox, telemetryCache.get(host.id));
    } else {
      // Domyślny stan karty przed pierwszym kliknięciem „Odśwież metryki”.
      telemetryBox.appendChild(createEl("span", { text: "CPU: --%" }));
      telemetryBox.appendChild(createEl("span", { text: "RAM: --%" }));
      telemetryBox.appendChild(createEl("span", { text: "Dysk: --%" }));
      telemetryBox.appendChild(createEl("span", { text: "Uptime: --" }));
      telemetryBox.appendChild(createEl("span", { text: "Status: nieodczytany" }));
    }

    // Przycisk odczytu telemetrii na żywo (`GET /api/hosts/{id}/telemetry`) — domknięcie (closure)
    // przekazuje konkretny obiekt `host` oraz powiązaną z tą kartą ramkę `telemetryBox`.
    const btnTelemetry = createEl("button", {
      className: "siem-btn",
      text: "Odśwież metryki",
      attrs: { type: "button" },
    });
    btnTelemetry.addEventListener("click", () => handleFetchTelemetry(host, telemetryBox));

    // Przycisk wyzwalający 6-krokowy potok pobierania logów, Parquet i korelacji (`POST /api/hosts/{id}/logs`).
    const btnLogs = createEl("button", {
      className: ["siem-btn", "siem-btn-primary"],
      text: "Pobierz i analizuj logi",
      attrs: { type: "button" },
    });
    btnLogs.addEventListener("click", () => handleCollectLogs(host));

    // Złożenie całej karty `<article>`: nagłówek (nazwa + metadane + flaga ACTIVE/INACTIVE z bazy),
    // ramka telemetrii oraz pasek dwóch przycisków operacyjnych.
    const card = createEl("article", {
      className: ["siem-card", "siem-host-card"],
      children: [
        createEl("div", {
          className: "siem-host-header",
          children: [
            createEl("div", {
              children: [
                createEl("h3", { className: "siem-host-title", text: host.hostname }),
                createEl("div", {
                  className: "siem-host-meta",
                  text: `${host.ip_address} • ${host.os_type} • ${host.connection_mode}`,
                }),
              ],
            }),
            // Odznaka konfiguracji (`host.is_active`) — mówi, czy host jest włączony do monitorowania w bazie.
            createEl("span", {
              className: ["siem-badge", host.is_active ? "badge-ok" : "badge-warning"],
              text: host.is_active ? "ACTIVE" : "INACTIVE",
            }),
          ],
        }),
        telemetryBox,
        createEl("div", {
          className: "siem-host-actions",
          children: [btnTelemetry, btnLogs],
        }),
      ],
    });

    container.appendChild(card);
  }
}

/**
 * Wypełnia pola formularza w `<dialog id="hostEditDialog">` bieżącymi danymi wybranej maszyny i otwiera modal.
 * Ukryte pole `#editHostId` przechowuje ID edytowanego rekordu potrzebne później w `PUT /api/hosts/{id}`.
 */
function openHostEditModal(host) {
  const dialog = document.querySelector("#hostEditDialog");
  if (!dialog) return;

  document.querySelector("#editHostId").value = String(host.id);
  document.querySelector("#editHostHostname").value = host.hostname;
  document.querySelector("#editHostIp").value = host.ip_address;
  document.querySelector("#editHostOsType").value = host.os_type;
  document.querySelector("#editHostConnMode").value = host.connection_mode;
  // Dla `null` podstawiamy pusty napis `""`, aby w polu tekstowym nie wyświetliło się dosłowne `"null"`.
  document.querySelector("#editHostSshUser").value = host.ssh_user || "";
  document.querySelector("#editHostSshPort").value = String(host.ssh_port);
  // Checkbox używa właściwości `.checked` (wartość logiczna true/false), a nie `.value`.
  document.querySelector("#editHostActive").checked = Boolean(host.is_active);

  dialog.showModal();
}

/**
 * Renderuje tabelę administracyjną maszyn w zakładce Konfiguracja (`#hostsListAdmin`)
 * z przyciskami „Edytuj” (otwiera `<dialog id="hostEditDialog">`) i „Usuń” (otwiera `<dialog id="confirmDeleteDialog">`).
 */
function renderHostsAdminTable(hosts) {
  const tbody = document.querySelector("#hostsListAdmin");
  if (!tbody) return;

  clearContainer(tbody);

  if (hosts.length === 0) {
    // Pusty stan tabeli — jedna komórka rozciągnięta przez `colspan="6"` na wszystkie 6 kolumn.
    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", {
            className: "siem-muted",
            text: "Brak zarejestrowanych maszyn.",
            attrs: { colspan: "6" },
          }),
        ],
      })
    );
    return;
  }

  for (const host of hosts) {
    // Przycisk „Edytuj” otwiera modal z bieżącymi wartościami tego konkretnego hosta.
    const editBtn = createEl("button", {
      className: "siem-btn",
      text: "Edytuj",
      attrs: { type: "button" },
    });
    editBtn.addEventListener("click", () => openHostEditModal(host));

    // Przycisk „Usuń” nie kasuje od razu — najpierw prosi o potwierdzenie w `<dialog>`,
    // przekazując funkcję zwrotną (`async () => ...`), która wykona się po kliknięciu „Usuń” w modalu.
    const deleteBtn = createEl("button", {
      className: ["siem-btn", "siem-btn-danger"],
      text: "Usuń",
      attrs: { type: "button" },
    });
    deleteBtn.addEventListener("click", () => {
      askDeleteConfirmation(
        `Czy na pewno chcesz usunąć maszynę "${host.hostname}" (${host.ip_address}) wraz z jej historią alertów?`,
        async () => {
          await hostsApi.remove(host.id);
          showConfigStatus(`Usunięto maszynę ${host.hostname}.`, "success");
          await refreshAllData();
        }
      );
    });

    // Złożenie wiersza `<tr>` z 6 komórkami `<td>` (ID, Nazwa, Adres IP, System, Tryb, Akcje).
    const row = createEl("tr", {
      children: [
        createEl("td", { className: "siem-mono", text: host.id }),
        createEl("td", { text: host.hostname }),
        createEl("td", { className: "siem-mono", text: host.ip_address }),
        createEl("td", { text: host.os_type }),
        createEl("td", { className: "siem-mono", text: host.connection_mode }),
        createEl("td", {
          children: [
            createEl("div", { className: "siem-host-actions", children: [editBtn, deleteBtn] }),
          ],
        }),
      ],
    });
    tbody.appendChild(row);
  }
}

// =====================================================================
// Tabela oraz akcje Rejestru Reputacji IP / IoC (Etap 1)
// =====================================================================

/**
 * Renderuje tabelę wpisów Rejestru Reputacji IP (`#iocListAdmin`) WYŁĄCZNIE przez `createEl` (`textContent`).
 * Dla każdego wiersza umożliwia szybką zmianę statusu (`TRUSTED` / `BANNED` / `UNKNOWN`) przez `PUT /api/iocs/{id}`
 * oraz usunięcie wpisu z potwierdzeniem w natywnym oknie `<dialog id="confirmDeleteDialog">`.
 */
function renderIocsAdminTable(iocs) {
  const tbody = document.querySelector("#iocListAdmin");
  if (!tbody) return;

  clearContainer(tbody);

  if (iocs.length === 0) {
    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", {
            className: "siem-muted",
            text: "Brak wpisów w rejestrze adresów IP.",
            attrs: { colspan: "5" },
          }),
        ],
      })
    );
    return;
  }

  for (const ioc of iocs) {
    // Lista rozwijana do szybkiej zmiany reputacji adresu IP jednym kliknięciem (`PUT /api/iocs/{id}`).
    const statusSelect = createEl("select", {
      className: "siem-btn",
      attrs: { "aria-label": `Zmień status reputacji dla ${ioc.ip_address}` },
      children: [
        createEl("option", { text: "BANNED", attrs: { value: "BANNED" } }),
        createEl("option", { text: "TRUSTED", attrs: { value: "TRUSTED" } }),
        createEl("option", { text: "UNKNOWN", attrs: { value: "UNKNOWN" } }),
      ],
    });
    statusSelect.value = ioc.status;

    statusSelect.addEventListener("change", async () => {
      const nextStatus = statusSelect.value;
      showConfigStatus("");
      try {
        await iocsApi.update(ioc.id, { status: nextStatus });
        showConfigStatus(`Zmieniono status adresu ${ioc.ip_address} na ${nextStatus}.`, "success");
        await loadIocsAdmin();
      } catch (err) {
        showConfigStatus(err.message, "error");
        // Przywrócenie poprzedniego stanu z backendu, gdyby zapis nie powiódł się (np. 403 / błąd sieci).
        await loadIocsAdmin();
      }
    });

    // Przycisk usunięcia wpisu otwierający wspólne okno potwierdzenia `<dialog id="confirmDeleteDialog">`.
    const deleteBtn = createEl("button", {
      className: ["siem-btn", "siem-btn-danger"],
      text: "Usuń",
      attrs: { type: "button" },
    });
    deleteBtn.addEventListener("click", () => {
      askDeleteConfirmation(
        `Czy na pewno chcesz usunąć adres IP "${ioc.ip_address}" (${ioc.status}) z rejestru reputacji?`,
        async () => {
          await iocsApi.remove(ioc.id);
          showConfigStatus(`Usunięto adres IP ${ioc.ip_address} z rejestru.`, "success");
          await loadIocsAdmin();
        }
      );
    });

    // Złożenie wiersza tabeli (5 kolumn odpowiadających nagłówkom w `#iocTableAdmin`).
    const row = createEl("tr", {
      children: [
        createEl("td", { className: "siem-mono", text: ioc.ip_address }),
        createEl("td", {
          children: [
            createEl("span", {
              className: ["siem-badge", getIocBadgeClass(ioc.status)],
              text: ioc.status,
            }),
          ],
        }),
        createEl("td", { text: ioc.notes || "—" }),
        createEl("td", { className: "siem-mono", text: formatUtcTimestamp(ioc.last_seen) }),
        createEl("td", {
          children: [
            createEl("div", {
              className: "siem-host-actions",
              children: [statusSelect, deleteBtn],
            }),
          ],
        }),
      ],
    });
    tbody.appendChild(row);
  }
}

/** Pobiera bieżącą listę wpisów IoC z `/api/iocs` i odświeża tabelę `#iocListAdmin`. */
async function loadIocsAdmin() {
  try {
    const iocs = await iocsApi.getAll();
    if (currentUserRole === null) return;  // Wylogowanie w trakcie zapytania: nie przywracamy danych do DOM
    renderIocsAdminTable(iocs);
  } catch (err) {
    showConfigStatus(err.message, "error");
  }
}

// =====================================================================
// Telemetria (Etap 2) oraz potok logów, tabela alertów i modal raw_log (Etap 5)
// =====================================================================

/**
 * Wypełnia ramkę `telemetryBox` odczytanymi metrykami lub stanem błędu `OFFLINE`
 * WYŁĄCZNIE przez `createEl` (`textContent`). Używane zarówno po kliknięciu „Odśwież metryki”,
 * jak i przy odtwarzaniu kart z `telemetryCache` po przełączeniu zakładki.
 */
function renderTelemetryBox(telemetryBox, data) {
  // Czyścimy poprzednią zawartość ramki (np. napis „Odczytywanie metryk...” albo stare dane).
  clearContainer(telemetryBox);
  // Ścieżka awaryjna: gdy serwer nie odpowiedział (np. 503 dla wyłączonej VM), wyświetlamy placeholdery + odznakę OFFLINE.
  if (!data || data.offline) {
    telemetryBox.appendChild(createEl("span", { text: "CPU: --%" }));
    telemetryBox.appendChild(createEl("span", { text: "RAM: --%" }));
    telemetryBox.appendChild(createEl("span", { text: "Dysk: --%" }));
    telemetryBox.appendChild(createEl("span", { text: "Uptime: --" }));
    telemetryBox.appendChild(
      createEl("span", {
        children: [
          // `document.createTextNode` tworzy czysty węzeł tekstowy obok kolorowego `<span>` odznaki.
          document.createTextNode("Status: "),
          createEl("span", { className: ["siem-badge", "badge-offline"], text: "OFFLINE" }),
        ],
      })
    );
    return;
  }

  // Ścieżka sukcesu: formatujemy wartości procentowe do 1 miejsca po przecinku (`toFixed(1)`) i kolorujemy status.
  // Metryki zgłoszone w `exceeded_metrics` (np. `["ram"]`) wyróżniamy klasą `.siem-text-critical` na czerwono,
  // bez ujawniania dokładnych wartości progów z pliku `.env`.
  const statusLabel = String(data.status || "OK").toUpperCase();
  const exceeded = new Set(Array.isArray(data.exceeded_metrics) ? data.exceeded_metrics : []);
  telemetryBox.appendChild(
    createEl("span", {
      className: exceeded.has("cpu") ? "siem-text-critical" : "",
      text: `CPU: ${Number(data.cpu_percent).toFixed(1)}%`,
    })
  );
  telemetryBox.appendChild(
    createEl("span", {
      className: exceeded.has("ram") ? "siem-text-critical" : "",
      text: `RAM: ${Number(data.ram_percent).toFixed(1)}%`,
    })
  );
  telemetryBox.appendChild(
    createEl("span", {
      className: exceeded.has("disk") ? "siem-text-critical" : "",
      text: `Dysk: ${Number(data.disk_percent).toFixed(1)}%`,
    })
  );
  telemetryBox.appendChild(createEl("span", { text: `Uptime: ${data.uptime}` }));
  telemetryBox.appendChild(
    createEl("span", {
      children: [
        document.createTextNode("Status: "),
        createEl("span", {
          className: ["siem-badge", getTelemetryBadgeClass(statusLabel)],
          text: statusLabel,
        }),
      ],
    })
  );
  // Czas ostatniego pomiaru z backendu (`checked_at`) sformatowany w UTC.
  telemetryBox.appendChild(
    createEl("span", {
      className: "siem-muted",
      text: `Pomiar: ${formatUtcTimestamp(data.checked_at)}`,
    })
  );
}

/**
 * Wywoływane po kliknięciu „Odśwież metryki” na karcie konkretnej maszyny (Etap 2).
 * Pobiera `TelemetryResponse` z `/api/hosts/{id}/telemetry`, zapisuje wynik w `telemetryCache`
 * i aktualizuje ramkę `telemetryBox`. Przy błędzie połączenia (np. wyłączona VM -> HTTP 503)
 * oznacza kartę jako `OFFLINE` i pokazuje czytelny komunikat w banerze `#dashboardStatus`.
 */
async function handleFetchTelemetry(host, telemetryBox) {
  // Natychmiastowy stan ładowania w banerze i na karcie (odczyt CPU/SSH trwa ok. 0.5–1s).
  showDashboardStatus(`Odczytywanie telemetrii maszyny ${host.hostname}...`, "info");
  clearContainer(telemetryBox);
  telemetryBox.appendChild(createEl("span", { className: "siem-muted", text: "Odczytywanie metryk..." }));

  try {
    // Wywołanie `GET /api/hosts/{id}/telemetry` przez klienta `logsApi`.
    const data = await logsApi.getTelemetry(host.id);
    const statusLabel = String(data.status || "OK").toUpperCase();
    // Zapis w pamięci podręcznej `Map`, żeby przełączanie zakładek nie kasowało tych metryk.
    telemetryCache.set(host.id, data);
    renderTelemetryBox(telemetryBox, data);

    // Informacja zwrotna w górnym banerze (wyróżniamy przekroczenie progów ostrzegawczych lub tryb OFFLINE).
    if (statusLabel === "WARNING") {
      const labels = { cpu: "CPU", ram: "RAM", disk: "Dysk" };
      const exceededNames = Array.isArray(data.exceeded_metrics)
        ? data.exceeded_metrics.map((m) => labels[m] || m.toUpperCase()).join(", ")
        : "";
      const detail = exceededNames ? ` (${exceededNames})` : "";
      showDashboardStatus(
        `Telemetria [${host.hostname}]: przekroczono próg ostrzegawczy${detail} (status WARNING).`,
        "error"
      );
    } else if (statusLabel === "OFFLINE") {
      showDashboardStatus(`Telemetria [${host.hostname}]: maszyna jest oznaczona jako nieaktywna (OFFLINE).`, "info");
    } else {
      showDashboardStatus(`Zaktualizowano metryki maszyny ${host.hostname} (status OK).`, "success");
    }
  } catch (err) {
    // Gdy zdalna maszyna nie odpowiada (np. wyłączony Vagrant -> 503), zapisujemy stan OFFLINE na karcie.
    telemetryCache.set(host.id, { offline: true });
    renderTelemetryBox(telemetryBox, { offline: true });
    showDashboardStatus(`Telemetria [${host.hostname}]: ${err.message}`, "error");
  }
}

/**
 * Wywoływane po kliknięciu "Pobierz i analizuj logi" na karcie konkretnej maszyny (Etap 5).
 * Uruchamia potok na backendzie, pokazuje podsumowanie w `#dashboardStatus` i odświeża alerty oraz rejestr IP
 * (analiza może dopisać nowy adres albo zmienić jego status na `BANNED`).
 */
async function handleCollectLogs(host) {
  if (hostsCollectingLogs.has(host.id)) return;
  hostsCollectingLogs.add(host.id);
  showDashboardStatus(`Pobieranie i analiza logów z maszyny ${host.hostname}...`, "info");
  try {
    const summary = await logsApi.fetchHostLogs(host.id);
    const message =
      summary.fetched_records === 0
        ? "brak nowych zdarzeń od ostatniego pobrania."
        : `pobrane zdarzenia: ${summary.fetched_records}, nowe alerty: ${summary.alerts_created}.`;
    showDashboardStatus(`Potok logów [${host.hostname}]: ${message}`, "success");
    await Promise.all([loadAlerts(), loadIocsAdmin()]);
  } catch (err) {
    showDashboardStatus(`Potok logów [${host.hostname}]: ${err.message}`, "error");
  } finally {
    // `finally` wykona się także po błędzie, więc maszynę zawsze można odpytać ponownie.
    hostsCollectingLogs.delete(host.id);
  }
}

/**
 * Otwiera okno modalne `<dialog id="rawLogDialog">` z metadanymi alertu i oryginalnym tekstem `raw_log`.
 * Login i treść logu kontroluje atakujący, dlatego wpisujemy je wyłącznie przez `textContent` (OWASP A05:2025).
 */
function openRawLogModal(alertItem) {
  const dialog = document.querySelector("#rawLogDialog");
  const metaEl = document.querySelector("#rawLogMeta");
  const contentEl = document.querySelector("#rawLogContent");
  if (!dialog || !metaEl || !contentEl) return;

  // Każda informacja w osobnej linii: `white-space: pre-line` w `style.css` zachowuje znaki `\n`.
  metaEl.textContent = [
    `Czas: ${formatUtcTimestamp(alertItem.timestamp)}`,
    `Maszyna: ${getHostLabel(alertItem.host_id)}`,
    `Typ: ${alertItem.alert_type} (${alertItem.severity})`,
    `Źródłowe IP: ${alertItem.source_ip}`,
    `Atakowany użytkownik: ${alertItem.target_user}`,
  ].join("\n");
  contentEl.textContent = alertItem.raw_log;
  dialog.showModal();
}

/** Wpisuje liczbę do kafelka KPI. */
function setKpi(selector, value) {
  const kpiEl = document.querySelector(selector);
  if (kpiEl) kpiEl.textContent = String(value);
}

/** Renderuje wiersze tabeli `#alertsBody` oraz aktualizuje liczniki KPI alertów. */
function renderAlertsTable(alerts) {
  const tbody = document.querySelector("#alertsBody");
  if (!tbody) return;

  clearContainer(tbody);

  // Liczniki aktualizujemy PRZED obsługą pustej listy, żeby filtr bez wyników wyzerował kafelki KPI.
  setKpi("#kpiAlertsTotal", alerts.length);
  setKpi("#kpiCriticalCount", alerts.filter((alertItem) => alertItem.severity === "CRITICAL").length);

  if (alerts.length === 0) {
    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", {
            className: "siem-muted",
            text: "Brak zarejestrowanych alertów dla wybranych kryteriów.",
            attrs: { colspan: "8" },
          }),
        ],
      })
    );
    return;
  }

  for (const alertItem of alerts) {
    const showLogBtn = createEl("button", {
      className: "siem-btn",
      text: "Pokaż log",
      attrs: { type: "button" },
    });
    showLogBtn.addEventListener("click", () => openRawLogModal(alertItem));

    // 8 komórek odpowiadających nagłówkom `#alertsTable`. `target_user` i `message` zawierają login
    // podany przez atakującego, ale `createEl` wstawia tekst przez `textContent`, więc HTML się nie wykona.
    const row = createEl("tr", {
      children: [
        createEl("td", { className: ["siem-mono", "siem-nowrap"], text: formatUtcTimestamp(alertItem.timestamp) }),
        createEl("td", { text: getHostLabel(alertItem.host_id) }),
        createEl("td", {
          children: [
            createEl("span", {
              className: ["siem-badge", getSeverityBadgeClass(alertItem.severity)],
              text: alertItem.severity,
            }),
          ],
        }),
        createEl("td", { className: "siem-mono", text: alertItem.alert_type }),
        createEl("td", { className: ["siem-mono", "siem-nowrap"], text: alertItem.source_ip }),
        createEl("td", { className: ["siem-mono", "siem-untrusted"], text: alertItem.target_user }),
        createEl("td", { className: ["siem-untrusted", "siem-alert-message"], text: alertItem.message }),
        createEl("td", { className: "siem-nowrap", children: [showLogBtn] }),
      ],
    });
    tbody.appendChild(row);
  }
}

/** Odczytuje wybrane filtry (`#filterSeverity`, `#filterHost`), pobiera alerty z API i odświeża tabelę. */
async function loadAlerts() {
  const severity = document.querySelector("#filterSeverity")?.value || "";
  const hostId = document.querySelector("#filterHost")?.value || "";
  lastAlertsRequest += 1;
  const requestNumber = lastAlertsRequest;
  try {
    const alerts = await logsApi.getAlerts({ severity, host_id: hostId });
    // W międzyczasie zmieniono filtr albo wylogowano użytkownika, więc ta odpowiedź jest już nieaktualna.
    if (requestNumber !== lastAlertsRequest) return;
    renderAlertsTable(alerts);
  } catch (err) {
    showDashboardStatus(err.message, "error");
  }
}

/**
 * Pełne odświeżenie danych po zalogowaniu lub modyfikacji hostów.
 * Najpierw pobiera maszyny (potrzebne do `cachedHosts` i filtrów),
 * a następnie równolegle (`Promise.all`) pobiera alerty oraz rejestr IoC.
 */
async function refreshAllData() {
  showDashboardStatus("");
  try {
    const hosts = await hostsApi.getAll();
    if (currentUserRole === null) return;  // Wylogowanie w trakcie zapytania: nie przywracamy danych do DOM
    cachedHosts = hosts;
    renderHostsCards(cachedHosts);
    renderHostsAdminTable(cachedHosts);
    populateHostFilter(cachedHosts);
    await Promise.all([loadAlerts(), loadIocsAdmin()]);
  } catch (err) {
    showDashboardStatus(err.message, "error");
  }
}

/**
 * Fizycznie usuwa dane operacyjne z drzewa DOM po wylogowaniu użytkownika (higiena sesji),
 * aby na współdzielonym stanowisku nie dało się podejrzeć starych alertów ani IP w DevTools po wylogowaniu.
 */
function clearSensitiveDOM() {
  cachedHosts = [];
  telemetryCache.clear();
  lastAlertsRequest += 1;  // Unieważnia zapytanie o alerty, które mogło jeszcze trwać
  pendingDeleteAction = null;

  for (const selector of ["#hostsContainer", "#alertsBody", "#hostsListAdmin", "#iocListAdmin"]) {
    clearContainer(document.querySelector(selector));
  }
  for (const selector of ["#kpiHostsCount", "#kpiAlertsTotal", "#kpiCriticalCount"]) {
    setKpi(selector, 0);
  }

  // Dane zostają też w liście maszyn w filtrze i w oknach `<dialog>`, które po wygaśnięciu sesji (401) mogą być otwarte.
  populateHostFilter([]);
  document.querySelector("#filterSeverity").value = "";
  for (const selector of ["#rawLogMeta", "#rawLogContent", "#confirmDeleteText"]) {
    clearContainer(document.querySelector(selector));
  }
  for (const formEl of document.querySelectorAll("#hostForm, #iocForm, #hostEditForm")) {
    formEl.reset();
  }
  for (const dialog of document.querySelectorAll("dialog.siem-dialog[open]")) {
    dialog.close();
  }
  showDashboardStatus("");
  showConfigStatus("");
}

// =====================================================================
// INICJALIZACJA APLIKACJI (wywoływana raz z `js/main.js` przed `initAuth()`)
// =====================================================================

export function initApp() {
  initThemeToggle();

  // Pobranie referencji do głównych kontenerów, formularzy i modali w `index.html`.
  const navTabs = document.querySelector("#siemNavTabs");
  const guestNotice = document.querySelector("#guestNotice");
  const hostForm = document.querySelector("#hostForm");
  const hostEditForm = document.querySelector("#hostEditForm");
  const hostEditDialog = document.querySelector("#hostEditDialog");
  const confirmDialog = document.querySelector("#confirmDeleteDialog");
  const iocForm = document.querySelector("#iocForm");

  // Przycisk "Przejdź do logowania" na ekranie powitalnym deleguje kliknięcie do `#loginBtn` z `auth.js`.
  document.querySelector("#guestLoginBtn")?.addEventListener("click", () => {
    document.querySelector("#loginBtn")?.click();
  });

  // Przełączanie zakładek Monitoring <-> Konfiguracja:
  // W obie strony dociągamy świeże dane z API (`refreshAllData()`), dzięki czemu zmiany zrobione
  // w Swaggerze lub drugiej zakładce są widoczne od razu, a `telemetryCache` zachowuje już odczytane metryki.
  document.querySelector("#navDashboard")?.addEventListener("click", async () => {
    setActiveView("dashboard");
    await refreshAllData();
  });
  document.querySelector("#navConfig")?.addEventListener("click", async () => {
    setActiveView("config");
    await refreshAllData();
  });

  // Odświeżanie danych oraz natychmiastowa reakcja na zmianę filtrów alertów.
  document.querySelector("#refreshHostsBtn")?.addEventListener("click", refreshAllData);
  document.querySelector("#refreshAlertsBtn")?.addEventListener("click", loadAlerts);
  document.querySelector("#filterSeverity")?.addEventListener("change", loadAlerts);
  document.querySelector("#filterHost")?.addEventListener("change", loadAlerts);

  // Zamknięcie okna podglądu surowego wpisu logu (`raw_log`).
  document.querySelector("#closeRawLogBtn")?.addEventListener("click", () => {
    document.querySelector("#rawLogDialog")?.close();
  });

  // WZORZEC GOTOWY: Obsługa formularza dodawania nowej maszyny (`POST /api/hosts`).
  hostForm?.addEventListener("submit", async (e) => {
    e.preventDefault();  // Zatrzymuje domyślne przeładowanie strony przez przeglądarkę
    showConfigStatus("");

    // Zbieramy wartości pól formularza do obiektu zgodnego ze schematem `HostCreate` po stronie FastAPI.
    const payload = {
      hostname: document.querySelector("#hostHostname")?.value.trim() || "",
      ip_address: document.querySelector("#hostIp")?.value.trim() || "",
      os_type: document.querySelector("#hostOsType")?.value || "WINDOWS",
      connection_mode: document.querySelector("#hostConnMode")?.value || "LOCAL",
      // Puste pole użytkownika SSH wysyłamy jako `null`, aby backend użył domyślnego `SSH_DEFAULT_USER` z `.env`.
      ssh_user: document.querySelector("#hostSshUser")?.value.trim() || null,
      // `Number(...)` zamienia wartość tekstową z `<input type="number">` na liczbę całkowitą.
      ssh_port: Number(document.querySelector("#hostSshPort")?.value || 22),
      is_active: true,
    };

    try {
      await hostsApi.create(payload);
      hostForm.reset();  // Czyści wszystkie pola formularza po udanym zapisie
      document.querySelector("#hostSshPort").value = "22";  // Przywraca domyślny port SSH 22
      showConfigStatus(`Dodano maszynę ${payload.hostname}.`, "success");
      await refreshAllData();  // Odświeża karty maszyn, tabelę admina i filtr alertów
    } catch (err) {
      // Wyświetla czytelny komunikat błędu z backendu (np. 400 duplikat, 403 brak uprawnień, 422 błędne IP).
      showConfigStatus(err.message, "error");
    }
  });

  // WZORZEC GOTOWY: Zapis edycji istniejącej maszyny z modala `<dialog>` (`PUT /api/hosts/{id}`).
  hostEditForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    showConfigStatus("");

    // Odczytujemy ID maszyny z ukrytego pola `<input id="editHostId" type="hidden">`.
    const hostId = Number(document.querySelector("#editHostId")?.value);
    const payload = {
      hostname: document.querySelector("#editHostHostname")?.value.trim() || "",
      ip_address: document.querySelector("#editHostIp")?.value.trim() || "",
      os_type: document.querySelector("#editHostOsType")?.value || "WINDOWS",
      connection_mode: document.querySelector("#editHostConnMode")?.value || "LOCAL",
      ssh_user: document.querySelector("#editHostSshUser")?.value.trim() || null,
      ssh_port: Number(document.querySelector("#editHostSshPort")?.value || 22),
      // `Boolean(...?.checked)` odczytuje stan checkboxa „Maszyna aktywna”.
      is_active: Boolean(document.querySelector("#editHostActive")?.checked),
    };

    try {
      await hostsApi.update(hostId, payload);
      hostEditDialog?.close();
      showConfigStatus("Zaktualizowano dane maszyny.", "success");
      await refreshAllData();
    } catch (err) {
      showConfigStatus(err.message, "error");
    }
  });

  // Przycisk „Anuluj” w modalu edycji hosta zamyka okno bez zapisywania zmian.
  document.querySelector("#cancelHostEditBtn")?.addEventListener("click", () => {
    hostEditDialog?.close();
  });

  // Obsługa przycisków „Usuń” / „Anuluj” w wspólnym modalu potwierdzenia `<dialog id="confirmDeleteDialog">`.
  // Najpierw zamykamy okno i pobieramy odłożoną funkcję `pendingDeleteAction`, a zaraz potem zerujemy zmienną,
  // żeby zapobiec podwójnemu wykonaniu usunięcia.
  document.querySelector("#confirmDeleteYesBtn")?.addEventListener("click", async () => {
    confirmDialog?.close();
    if (typeof pendingDeleteAction === "function") {
      const action = pendingDeleteAction;
      pendingDeleteAction = null;
      try {
        await action();
      } catch (err) {
        showConfigStatus(err.message, "error");
      }
    }
  });

  document.querySelector("#confirmDeleteNoBtn")?.addEventListener("click", () => {
    pendingDeleteAction = null;
    confirmDialog?.close();
  });

  // Obsługa formularza dodawania adresu IP do rejestru (`#iocForm` -> `POST /api/iocs`).
  iocForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    showConfigStatus("");
    try {
      await iocsApi.create({
        ip_address: document.querySelector("#iocIp")?.value.trim() || "",
        status: document.querySelector("#iocStatus")?.value || "UNKNOWN",
        notes: document.querySelector("#iocNotes")?.value.trim() || null,
      });
      iocForm.reset();
      showConfigStatus("Dodano adres IP do rejestru.", "success");
      await loadIocsAdmin();
    } catch (err) {
      showConfigStatus(err.message, "error");
    }
  });

  // Subskrypcje sesji (muszą być zarejestrowane przed wywołaniem `initAuth()` w `main.js`!):
  // Po zalogowaniu (lub odtworzeniu sesji z ciasteczka po F5) ukrywamy ekran gościa,
  // odkrywamy nawigację, egzekwujemy RBAC na `#navConfig` i pobieramy świeże dane z API.
  onLoginSuccess((user) => {
    currentUserRole = user?.role || null;
    guestNotice?.classList.add("hidden");
    navTabs?.classList.remove("hidden");

    // Kontrola widoczności RBAC w UI (Etap 1): zakładka Konfiguracja jest widoczna wyłącznie dla roli `ADMIN`.
    // `classList.toggle("hidden", warunek)` dodaje klasę gdy warunek=true (dla ANALYST) i usuwa gdy false (dla ADMIN).
    // Uwaga: to udogodnienie UX — właściwą kontrolę dostępu egzekwuje backend kodami `403 Forbidden`.
    const navConfigBtn = document.querySelector("#navConfig");
    if (navConfigBtn) {
      navConfigBtn.classList.toggle("hidden", currentUserRole !== "ADMIN");
    }

    setActiveView("dashboard");
    refreshAllData();
  });

  // Po wylogowaniu lub wygaśnięciu sesji (HTTP 401) zerujemy rolę, chowamy widoki robocze i fizycznie czyścimy DOM.
  onLogoutSuccess(() => {
    currentUserRole = null;
    navTabs?.classList.add("hidden");
    document.querySelector("#navConfig")?.classList.add("hidden");
    document.querySelector("#viewDashboard")?.classList.add("hidden");
    document.querySelector("#viewConfig")?.classList.add("hidden");
    guestNotice?.classList.remove("hidden");
    clearSensitiveDOM();
  });
}
