(() => {
  const STORAGE_KEY = "no11668.lang";
  const root = document.documentElement;
  const toggle = document.getElementById("lang-toggle");
  const langLinks = document.querySelectorAll("[data-lang-href]");

  function getInitialLang() {
    const params = new URLSearchParams(window.location.search);
    const fromQuery = params.get("lang");
    if (fromQuery === "en" || fromQuery === "zh") return fromQuery;
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "en" || saved === "zh") return saved;
    } catch (_) {
      // Ignore storage errors (e.g. restricted file:// or private mode).
    }
    return "zh";
  }

  function applyLang(lang) {
    root.dataset.lang = lang;
    root.lang = lang === "en" ? "en" : "zh-CN";

    if (toggle) {
      toggle.setAttribute(
        "aria-label",
        lang === "en" ? "切换到中文" : "Switch to English"
      );
      toggle.setAttribute("aria-pressed", String(lang === "en"));
    }

    langLinks.forEach((link) => {
      const baseHref = link.dataset.langHref;
      if (baseHref) {
        link.setAttribute("href", lang === "en" ? `${baseHref}?lang=en` : baseHref);
      }
    });

    const title = root.dataset[lang === "en" ? "titleEn" : "titleZh"];
    if (title) document.title = title;

    try {
      window.localStorage.setItem(STORAGE_KEY, lang);
    } catch (_) {
      // Ignore storage errors.
    }
  }

  let current = getInitialLang();
  applyLang(current);

  if (toggle) {
    toggle.addEventListener("click", () => {
      current = current === "zh" ? "en" : "zh";
      applyLang(current);
      if (window.history && window.history.replaceState) {
        try {
          const url = new URL(window.location.href);
          if (current === "en") {
            url.searchParams.set("lang", "en");
          } else {
            url.searchParams.delete("lang");
          }
          window.history.replaceState(null, "", url.toString());
        } catch (_) {
          // Ignore History API restrictions on file:// URLs.
        }
      }
    });
  }
})();
