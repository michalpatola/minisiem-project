/**
 * Funkcje pomocnicze do bezpiecznego budowania drzewa DOM (`js/dom.js`).
 *
 * Bezpieczeństwo (Wykład 02 & Wykład 08 — OWASP A05:2025 Cross-Site Scripting / XSS):
 * - Funkcja `createEl` wstawia treść wyłącznie przez właściwość `textContent`
 *   (nigdy `innerHTML`), dzięki czemu znaki `<`, `>`, `&`, `"` pochodzące z logów
 *   systemowych (np. złośliwy login `<img_src=x_onerror=alert(1)>`) są traktowane
 *   przez przeglądarkę jako zwykły tekst, a nie wykonywalny kod HTML/JS.
 */

/**
 * Tworzy element DOM z zadanymi klasami, tekstem, atrybutami, polami `data-*` i dziećmi.
 * Pozwala pisać czytelny, deklaratywny kod zamiast powtarzać `document.createElement` + `appendChild`.
 *
 * @param {string} tagName - Nazwa znacznika HTML (np. "tr", "td", "button", "span")
 * @param {Object} [options] - Opcjonalna konfiguracja nowo tworzonego elementu
 * @param {string|string[]} [options.className] - Pojedyncza klasa (lub ciąg rozdzielony spacjami) albo tablica klas CSS
 * @param {string|number} [options.text] - Tekst wstawiany bezpiecznie przez `textContent`
 * @param {Object<string, string>} [options.attrs] - Mapa atrybutów HTML (np. `{ type: "button", colspan: "6" }`)
 * @param {Object<string, string>} [options.dataset] - Pola `data-*` elementu (np. `{ hostId: "2" }` -> `data-host-id="2"`)
 * @param {Array<Node|null|undefined>} [options.children] - Tablica węzłów potomnych do podpięcia wewnątrz elementu
 * @returns {HTMLElement} Gotowy węzeł DOM
 */
export function createEl(tagName, options = {}) {
  const el = document.createElement(tagName);

  // 1. Dodanie klas CSS — obsługujemy zarówno tablicę `["siem-btn", "siem-btn-danger"]`,
  //    jak i pojedynczy napis `"siem-btn siem-btn-danger"` (odfiltrowując puste fragmenty).
  if (options.className) {
    const classes = Array.isArray(options.className)
      ? options.className.filter((cls) => cls && cls.trim().length > 0)
      : String(options.className).split(/\s+/).filter((cls) => cls.length > 0);
    if (classes.length > 0) {
      el.classList.add(...classes);
    }
  }

  // 2. Bezpieczne wstawienie tekstu: `textContent` automatycznie traktuje wszystko jako czysty tekst (brak parsowania HTML).
  //    Sprawdzamy `!== undefined && !== null`, aby wartość liczbowa `0` lub pusty string `""` również zostały wpisane.
  if (options.text !== undefined && options.text !== null) {
    el.textContent = String(options.text);
  }

  // 3. Ustawienie standardowych atrybutów HTML (np. `id`, `type`, `value`, `colspan`).
  if (options.attrs) {
    for (const [key, value] of Object.entries(options.attrs)) {
      if (value !== undefined && value !== null) {
        el.setAttribute(key, String(value));
      }
    }
  }

  // 4. Ustawienie atrybutów `data-*` przez API `el.dataset`.
  if (options.dataset) {
    for (const [key, value] of Object.entries(options.dataset)) {
      if (value !== undefined && value !== null) {
        el.dataset[key] = String(value);
      }
    }
  }

  // 5. Podpięcie węzłów potomnych (`Node`) — bezpiecznie pomija ewentualne wartości `null`/`undefined`.
  if (Array.isArray(options.children)) {
    for (const child of options.children) {
      if (child instanceof Node) {
        el.appendChild(child);
      }
    }
  }

  return el;
}

/**
 * Bezpiecznie i szybko usuwa wszystkie węzły potomne z kontenera DOM.
 * Wykorzystuje nowoczesną metodę `replaceChildren()` bez argumentów (bez użycia `innerHTML = ""`).
 * @param {HTMLElement|null} container
 */
export function clearContainer(container) {
  if (container) {
    container.replaceChildren();
  }
}
