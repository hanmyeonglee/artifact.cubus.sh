(() => {
  const THEME_KEY = "artifact_theme";
  const applyTheme = (theme) => {
    if (theme === "light" || theme === "dark") {
      document.documentElement.setAttribute("data-theme", theme);
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    const btn = document.getElementById("theme-toggle");
    if (btn) {
      const isDark =
        theme === "dark" ||
        (!theme && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
      btn.textContent = isDark ? "Light" : "Dark";
      btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
    }
  };

  try {
    applyTheme(localStorage.getItem(THEME_KEY));
  } catch {}

  document.addEventListener("click", async (event) => {
    const themeBtn = event.target.closest("#theme-toggle");
    if (themeBtn) {
      const current = document.documentElement.getAttribute("data-theme");
      const systemDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      const next = current ? (current === "dark" ? "light" : "dark") : (systemDark ? "light" : "dark");
      try { localStorage.setItem(THEME_KEY, next); } catch {}
      applyTheme(next);
      return;
    }

    const copyBtn = event.target.closest("[data-copy-url]");
    if (copyBtn) {
      const target = copyBtn.getAttribute("data-copy-url");
      const fullUrl = target.startsWith("http") ? target : new URL(target, window.location.origin).toString();
      try {
        await navigator.clipboard.writeText(fullUrl);
        if (!copyBtn.dataset.origLabel) copyBtn.dataset.origLabel = copyBtn.textContent;
        copyBtn.textContent = "Copied";
        clearTimeout(copyBtn._copyTimer);
        copyBtn._copyTimer = setTimeout(() => { copyBtn.textContent = copyBtn.dataset.origLabel; }, 1500);
      } catch {
        window.prompt("Copy link:", fullUrl);
      }
      return;
    }

    const fsBtn = event.target.closest("[data-fullscreen-target]");
    if (fsBtn) {
      const el = document.getElementById(fsBtn.getAttribute("data-fullscreen-target"));
      if (el && el.requestFullscreen) {
        try { await el.requestFullscreen(); } catch {}
      }
    }
  });
})();
