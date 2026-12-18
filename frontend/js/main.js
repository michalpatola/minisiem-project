/**
 * Główny punkt wejścia aplikacji frontendu miniSIEM (`js/main.js`).
 *
 * Wzorzec architektoniczny z Wykładów 02–03 (Separation of Concerns):
 * - Plik `main.js` pełni rolę deklaratywnego punktu startowego (bootstrap)
 *   i nie zawiera logiki biznesowej ani bezpośredniej manipulacji DOM.
 * - Skrypt jest ładowany w `<head>` pliku `index.html` z atrybutem `type="module"`
 *   (domyślnie odroczonym jak `defer`), więc wykonuje się dopiero po zbudowaniu całego drzewa DOM.
 *
 * UWAGA NA KOLEJNOŚĆ WYWOŁAŃ:
 * `initApp()` MUSI wykonać się przed `initAuth()`, ponieważ `initApp()` rejestruje
 * callbacki `onLoginSuccess` i `onLogoutSuccess`, a `initAuth()` od razu wywołuje
 * `checkSession()` (odtwarzanie sesji po odświeżeniu F5), które te callbacki uruchamia!
 */

import { initApp } from "./app.js";
import { initAuth } from "./auth.js";

// 1. Podpięcie nasłuchiwaczy przycisków/formularzy oraz rejestracja callbacków `onLoginSuccess` / `onLogoutSuccess`.
initApp();

// 2. Wstrzyknięcie modala logowania, podpięcie `#loginBtn`/`#logoutBtn` i weryfikacja aktywnej sesji `HttpOnly` (F5).
initAuth();
