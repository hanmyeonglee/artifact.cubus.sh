const PDFJS_CDN = "https://cdn.jsdelivr.net/npm/pdfjs-dist@4.10.38";

const shell = document.getElementById("pdf-shell");
if (shell) {
  initPDFViewer(shell);
}

async function initPDFViewer(shellEl) {
  const rawUrl = shellEl.dataset.rawUrl;
  const canComment = shellEl.dataset.canComment === "true";
  const scrollEl = document.getElementById("pdf-scroll");
  const pagesEl = document.getElementById("pdf-pages");
  const loadingEl = document.getElementById("pdf-loading");
  const pageInput = document.getElementById("pdf-page-input");
  const pageTotalEl = document.getElementById("pdf-page-total");
  const zoomLabelEl = document.getElementById("pdf-zoom-label");
  const prevBtn = document.getElementById("pdf-prev");
  const nextBtn = document.getElementById("pdf-next");
  const zoomOutBtn = document.getElementById("pdf-zoom-out");
  const zoomInBtn = document.getElementById("pdf-zoom-in");
  const zoomFitBtn = document.getElementById("pdf-zoom-fit");
  const modeTextBtn = document.getElementById("pdf-mode-text");
  const modeAreaBtn = document.getElementById("pdf-mode-area");

  let pdfjsLib;
  try {
    pdfjsLib = await import(`${PDFJS_CDN}/build/pdf.min.mjs`);
    pdfjsLib.GlobalWorkerOptions.workerSrc = new URL(
      "/static/pdf-worker-shim.js?v=2",
      window.location.origin
    ).href;
  } catch (err) {
    console.error("Failed to load PDF.js:", err);
    renderFallback(loadingEl, rawUrl, "Could not load the PDF.js renderer.");
    return;
  }

  let pdfDoc;
  try {
    const resp = await fetch(rawUrl, { credentials: "same-origin" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.arrayBuffer();
    const loadingTask = pdfjsLib.getDocument({
      data,
      cMapUrl: `${PDFJS_CDN}/cmaps/`,
      cMapPacked: true,
      standardFontDataUrl: `${PDFJS_CDN}/standard_fonts/`,
    });
    pdfDoc = await loadingTask.promise;
  } catch (err) {
    console.error("Failed to render PDF document:", err);
    renderFallback(loadingEl, rawUrl, "Failed to render PDF document.");
    return;
  }

  if (loadingEl) loadingEl.remove();

  const state = {
    pdfDoc,
    numPages: pdfDoc.numPages,
    currentPage: 1,
    scale: 1.0,
    fitWidth: true,
    mode: "text", // "text" | "area"
    pageViews: new Map(), // pageNum -> { wrap, canvas, textLayer, regionOverlay, renderedScale, rendering }
    threads: [],
    activeThreadId: null,
    renderEpoch: 0,
  };

  if (pageTotalEl) pageTotalEl.textContent = `/ ${state.numPages}`;
  if (pageInput) {
    pageInput.max = String(state.numPages);
    pageInput.value = "1";
  }

  const firstPage = await pdfDoc.getPage(1);
  const firstBaseViewport = firstPage.getViewport({ scale: 1 });

  function computeFitScale() {
    const avail = Math.max(280, scrollEl.clientWidth - 40);
    const target = Math.min(avail, 920);
    return Math.max(0.5, Math.min(2.5, target / firstBaseViewport.width));
  }

  state.scale = computeFitScale();
  updateZoomLabel();

  function updateZoomLabel() {
    if (zoomLabelEl) zoomLabelEl.textContent = `${Math.round(state.scale * 100)}%`;
  }

  function updateModeButtons() {
    if (modeTextBtn) modeTextBtn.classList.toggle("btn-active", state.mode === "text");
    if (modeAreaBtn) modeAreaBtn.classList.toggle("btn-active", state.mode === "area");
    for (const pv of state.pageViews.values()) {
      pv.regionOverlay.classList.toggle("drawing-enabled", state.mode === "area" && canComment);
    }
  }

  // Create page placeholders first for smooth scrolling and instant jump.
  for (let p = 1; p <= state.numPages; p++) {
    const wrap = document.createElement("div");
    wrap.className = "pdf-page-wrap";
    wrap.dataset.page = String(p);
    wrap.style.width = `${Math.round(firstBaseViewport.width * state.scale)}px`;
    wrap.style.height = `${Math.round(firstBaseViewport.height * state.scale)}px`;

    const canvas = document.createElement("canvas");
    const textLayer = document.createElement("div");
    textLayer.className = "pdf-text-layer";
    textLayer.dataset.page = String(p);

    const regionOverlay = document.createElement("div");
    regionOverlay.className = "region-overlay";
    regionOverlay.dataset.page = String(p);
    attachRegionDrawer(regionOverlay, p);

    const badge = document.createElement("div");
    badge.className = "pdf-page-badge";
    badge.textContent = `Page ${p}`;

    wrap.append(canvas, textLayer, regionOverlay, badge);
    pagesEl.appendChild(wrap);

    state.pageViews.set(p, {
      pageNum: p,
      wrap,
      canvas,
      textLayer,
      regionOverlay,
      renderedScale: 0,
      rendering: false,
    });
  }

  async function renderPage(pageNum) {
    const pv = state.pageViews.get(pageNum);
    if (!pv) return;
    const epoch = state.renderEpoch;
    if (pv.rendering || Math.abs(pv.renderedScale - state.scale) < 0.001) return;
    pv.rendering = true;

    try {
      const page = await state.pdfDoc.getPage(pageNum);
      if (epoch !== state.renderEpoch) return;

      const viewport = page.getViewport({ scale: state.scale });
      const dpr = Math.min(window.devicePixelRatio || 1, 2.5);

      pv.wrap.style.width = `${Math.floor(viewport.width)}px`;
      pv.wrap.style.height = `${Math.floor(viewport.height)}px`;

      pv.canvas.width = Math.floor(viewport.width * dpr);
      pv.canvas.height = Math.floor(viewport.height * dpr);
      pv.canvas.style.width = `${Math.floor(viewport.width)}px`;
      pv.canvas.style.height = `${Math.floor(viewport.height)}px`;

      const ctx = pv.canvas.getContext("2d", { alpha: false });
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      await page.render({ canvasContext: ctx, viewport }).promise;
      if (epoch !== state.renderEpoch) return;

      // Render selectable text layer.
      pv.textLayer.innerHTML = "";
      pv.textLayer.style.setProperty("--scale-factor", String(viewport.scale));
      try {
        const textContent = await page.getTextContent();
        if (epoch !== state.renderEpoch) return;
        if (typeof pdfjsLib.TextLayer === "function") {
          const tl = new pdfjsLib.TextLayer({
            textContentSource: textContent,
            container: pv.textLayer,
            viewport,
          });
          await tl.render();
        } else {
          renderFallbackTextLayer(pdfjsLib, textContent, pv.textLayer, viewport);
        }
      } catch {
        // Non-fatal: canvas still renders even if text layer fails on unusual fonts.
      }

      pv.renderedScale = state.scale;
      renderRegionsForPage(pageNum);
    } finally {
      pv.rendering = false;
    }
  }

  function renderFallbackTextLayer(lib, textContent, container, viewport) {
    for (const item of textContent.items || []) {
      if (!item.str) continue;
      const tx = lib.Util.transform(viewport.transform, item.transform);
      const fontHeight = Math.hypot(tx[2], tx[3]);
      const span = document.createElement("span");
      span.textContent = item.str;
      span.style.left = `${tx[4]}px`;
      span.style.top = `${tx[5] - fontHeight}px`;
      span.style.fontSize = `${fontHeight}px`;
      container.appendChild(span);
    }
  }

  // Lazy-render visible + adjacent pages and track current page indicator.
  const observer = new IntersectionObserver(
    (entries) => {
      let bestPage = state.currentPage;
      let bestRatio = 0;
      for (const entry of entries) {
        const p = Number(entry.target.dataset.page);
        if (entry.isIntersecting) {
          renderPage(p);
          if (p + 1 <= state.numPages) renderPage(p + 1);
          if (p - 1 >= 1) renderPage(p - 1);
          if (entry.intersectionRatio > bestRatio) {
            bestRatio = entry.intersectionRatio;
            bestPage = p;
          }
        }
      }
      if (bestRatio > 0 && bestPage !== state.currentPage) {
        state.currentPage = bestPage;
        if (pageInput && document.activeElement !== pageInput) {
          pageInput.value = String(bestPage);
        }
      }
    },
    { root: scrollEl, rootMargin: "300px 0px", threshold: [0.05, 0.25, 0.5, 0.75] }
  );

  for (const pv of state.pageViews.values()) {
    observer.observe(pv.wrap);
  }
  renderPage(1);
  if (state.numPages >= 2) renderPage(2);

  function setScale(nextScale, isFit = false) {
    state.fitWidth = isFit;
    state.scale = Math.max(0.5, Math.min(3.0, nextScale));
    state.renderEpoch++;
    updateZoomLabel();
    for (const pv of state.pageViews.values()) {
      pv.renderedScale = 0;
      pv.wrap.style.width = `${Math.round(firstBaseViewport.width * state.scale)}px`;
      pv.wrap.style.height = `${Math.round(firstBaseViewport.height * state.scale)}px`;
    }
    renderPage(state.currentPage);
    if (state.currentPage + 1 <= state.numPages) renderPage(state.currentPage + 1);
    if (state.currentPage - 1 >= 1) renderPage(state.currentPage - 1);
  }

  function scrollToPage(pageNum) {
    const clamped = Math.max(1, Math.min(state.numPages, pageNum));
    const pv = state.pageViews.get(clamped);
    if (!pv) return;
    state.currentPage = clamped;
    if (pageInput) pageInput.value = String(clamped);
    pv.wrap.scrollIntoView({ behavior: "smooth", block: "start" });
    renderPage(clamped);
  }

  if (prevBtn) prevBtn.addEventListener("click", () => scrollToPage(state.currentPage - 1));
  if (nextBtn) nextBtn.addEventListener("click", () => scrollToPage(state.currentPage + 1));
  if (pageInput) {
    pageInput.addEventListener("change", () => {
      const n = parseInt(pageInput.value, 10);
      if (!Number.isNaN(n)) scrollToPage(n);
      else pageInput.value = String(state.currentPage);
    });
  }
  if (zoomOutBtn) zoomOutBtn.addEventListener("click", () => setScale(state.scale - 0.15, false));
  if (zoomInBtn) zoomInBtn.addEventListener("click", () => setScale(state.scale + 0.15, false));
  if (zoomFitBtn) zoomFitBtn.addEventListener("click", () => setScale(computeFitScale(), true));
  if (modeTextBtn) {
    modeTextBtn.addEventListener("click", () => {
      state.mode = "text";
      updateModeButtons();
    });
  }
  if (modeAreaBtn) {
    modeAreaBtn.addEventListener("click", () => {
      if (!canComment) return;
      state.mode = state.mode === "area" ? "text" : "area";
      updateModeButtons();
    });
  }

  let resizeTimer;
  window.addEventListener("resize", () => {
    if (!state.fitWidth) return;
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      const next = computeFitScale();
      if (Math.abs(next - state.scale) > 0.04) setScale(next, true);
    }, 180);
  });

  // Pointer-based region drag (mouse + touch).
  function attachRegionDrawer(overlay, pageNum) {
    let dragging = false;
    let startX = 0;
    let startY = 0;
    let draftEl = null;

    overlay.addEventListener("pointerdown", (e) => {
      if (state.mode !== "area" || !canComment) return;
      if (e.target.closest(".region-box")) return;
      e.preventDefault();
      overlay.setPointerCapture(e.pointerId);
      const rect = overlay.getBoundingClientRect();
      startX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      startY = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      dragging = true;

      draftEl = document.createElement("div");
      draftEl.className = "region-box draft";
      draftEl.style.left = `${startX * 100}%`;
      draftEl.style.top = `${startY * 100}%`;
      draftEl.style.width = "0%";
      draftEl.style.height = "0%";
      overlay.appendChild(draftEl);
    });

    overlay.addEventListener("pointermove", (e) => {
      if (!dragging || !draftEl) return;
      const rect = overlay.getBoundingClientRect();
      const curX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      const curY = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      const x = Math.min(startX, curX);
      const y = Math.min(startY, curY);
      const w = Math.abs(curX - startX);
      const h = Math.abs(curY - startY);
      draftEl.style.left = `${x * 100}%`;
      draftEl.style.top = `${y * 100}%`;
      draftEl.style.width = `${w * 100}%`;
      draftEl.style.height = `${h * 100}%`;
    });

    const finishDrag = (e) => {
      if (!dragging) return;
      dragging = false;
      const rect = overlay.getBoundingClientRect();
      const endX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      const endY = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      if (draftEl) {
        draftEl.remove();
        draftEl = null;
      }
      const x = Math.min(startX, endX);
      const y = Math.min(startY, endY);
      const w = Math.abs(endX - startX);
      const h = Math.abs(endY - startY);
      if (w < 0.015 || h < 0.015) return;

      // Return to text mode after a region is captured (especially nice on mobile).
      state.mode = "text";
      updateModeButtons();

      window.dispatchEvent(
        new CustomEvent("artifact:region-selected", {
          detail: {
            page: pageNum,
            x: Number(x.toFixed(4)),
            y: Number(y.toFixed(4)),
            w: Number(w.toFixed(4)),
            h: Number(h.toFixed(4)),
          },
        })
      );
    };

    overlay.addEventListener("pointerup", finishDrag);
    overlay.addEventListener("pointercancel", () => {
      dragging = false;
      if (draftEl) {
        draftEl.remove();
        draftEl = null;
      }
    });
  }

  function renderRegionsForPage(pageNum) {
    const pv = state.pageViews.get(pageNum);
    if (!pv) return;
    pv.regionOverlay.querySelectorAll(".region-box:not(.draft)").forEach((el) => el.remove());

    state.threads.forEach((th, idx) => {
      if (th.anchor_type !== "region" || !th.anchor_data) return;
      const a = th.anchor_data;
      if ((a.page || 1) !== pageNum) return;
      if (a.x == null || a.y == null || a.w == null || a.h == null) return;

      const box = document.createElement("div");
      box.className = "region-box";
      if (th.status === "resolved") box.classList.add("resolved");
      if (th.id === state.activeThreadId) box.classList.add("active");
      box.dataset.threadId = th.id;
      box.style.left = `${a.x * 100}%`;
      box.style.top = `${a.y * 100}%`;
      box.style.width = `${a.w * 100}%`;
      box.style.height = `${a.h * 100}%`;

      const pin = document.createElement("span");
      pin.className = "region-pin";
      pin.textContent = String(idx + 1);
      box.appendChild(pin);

      box.addEventListener("click", (ev) => {
        ev.stopPropagation();
        window.dispatchEvent(new CustomEvent("artifact:focus-thread", { detail: { threadId: th.id } }));
      });
      pv.regionOverlay.appendChild(box);
    });
  }

  function renderAllRegions() {
    for (const p of state.pageViews.keys()) {
      renderRegionsForPage(p);
    }
  }

  window.ArtifactPDF = {
    setThreads(threads, activeThreadId) {
      state.threads = threads || [];
      state.activeThreadId = activeThreadId || null;
      renderAllRegions();
    },
    scrollToAnchor(thread) {
      if (!thread || !thread.anchor_data) return;
      const pageNum = thread.anchor_data.page || 1;
      scrollToPage(pageNum);
      state.activeThreadId = thread.id;
      renderAllRegions();
    },
  };

  updateModeButtons();
  window.dispatchEvent(new CustomEvent("artifact:pdf-ready"));
}

function renderFallback(container, rawUrl, message) {
  if (!container) return;
  container.className = "pdf-error";
  container.innerHTML = "";
  const p = document.createElement("p");
  p.textContent = message;
  const a = document.createElement("a");
  a.className = "btn btn-primary";
  a.href = rawUrl;
  a.textContent = "Open Raw PDF";
  container.append(p, a);
}
