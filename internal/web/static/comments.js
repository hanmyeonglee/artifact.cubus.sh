(() => {
  const root = document.getElementById("viewer-root");
  if (!root) return;

  const artifactId = root.dataset.artifactId;
  const currentVersion = Number(root.dataset.artifactVersion || "1");
  const csrfToken = root.dataset.csrfToken || "";
  const canComment = root.dataset.canComment === "true";

  const panel = document.getElementById("comments-panel");
  const backdrop = document.getElementById("comments-backdrop");
  const toggleBtn = document.getElementById("comments-toggle-btn");
  const closeBtn = document.getElementById("comments-close-btn");
  const mobileFab = document.getElementById("mobile-comments-fab");
  const countBadge = document.getElementById("comments-count-badge");
  const fabCountBadge = document.getElementById("fab-count-badge");
  const listEl = document.getElementById("comments-list");
  const staleBanner = document.getElementById("stale-banner");
  const staleBannerText = document.getElementById("stale-banner-text");
  const staleShowBtn = document.getElementById("stale-show-btn");
  const versionSelect = document.getElementById("comments-version-select");
  const statusButtons = document.querySelectorAll("[data-status-filter]");

  const composerBox = document.getElementById("composer-box");
  const composerAnchorPill = document.getElementById("composer-anchor-pill");
  const composerAnchorText = document.getElementById("composer-anchor-text");
  const composerClearAnchor = document.getElementById("composer-clear-anchor");
  const composerInput = document.getElementById("composer-input");
  const composerSubmit = document.getElementById("composer-submit");

  const selectionBar = document.getElementById("selection-bar");
  const selectionPreview = document.getElementById("selection-preview");
  const selectionCommentBtn = document.getElementById("selection-comment-btn");
  const selectionCancelBtn = document.getElementById("selection-cancel-btn");

  const markdownBody = document.querySelector(".markdown-body");
  const imageWrap = document.getElementById("image-stage-wrap");
  const imageOverlay = document.getElementById("image-region-overlay");
  const imageModeAreaBtn = document.getElementById("image-mode-area");

  const state = {
    allThreads: [],
    currentUserId: "",
    isOwner: false,
    statusFilter: "open", // "open" | "resolved" | "all"
    versionFilter: "current", // "current" | "all"
    activeThreadId: null,
    pendingAnchor: null, // { type: "text"|"region", data: {...} }
    draftSelection: null,
    imageAreaMode: false,
  };

  function isMobile() {
    return window.innerWidth < 960;
  }

  function setPanelOpen(open) {
    if (!panel) return;
    panel.classList.toggle("collapsed", !open);
    if (toggleBtn) toggleBtn.classList.toggle("btn-active", open);
    if (backdrop) backdrop.hidden = !(open && isMobile());
  }

  // Default: open on desktop, collapsed on mobile.
  setPanelOpen(!isMobile());

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      setPanelOpen(panel.classList.contains("collapsed"));
    });
  }
  if (closeBtn) closeBtn.addEventListener("click", () => setPanelOpen(false));
  if (backdrop) backdrop.addEventListener("click", () => setPanelOpen(false));
  if (mobileFab) mobileFab.addEventListener("click", () => setPanelOpen(true));

  statusButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      state.statusFilter = btn.dataset.statusFilter;
      statusButtons.forEach((b) => b.classList.toggle("active", b === btn));
      renderAll();
    });
  });

  if (versionSelect) {
    versionSelect.addEventListener("change", () => {
      state.versionFilter = versionSelect.value;
      renderAll();
    });
  }
  if (staleShowBtn) {
    staleShowBtn.addEventListener("click", () => {
      state.versionFilter = "all";
      if (versionSelect) versionSelect.value = "all";
      renderAll();
    });
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    if (options.body) {
      headers["Content-Type"] = "application/json";
    }
    if (options.method && options.method !== "GET" && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }
    const resp = await fetch(url, {
      ...options,
      headers,
      credentials: "same-origin",
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  async function loadComments() {
    try {
      const data = await apiFetch(`/api/artifacts/${encodeURIComponent(artifactId)}/comments`);
      state.allThreads = data.threads || [];
      state.currentUserId = data.current_user_id || "";
      state.isOwner = Boolean(data.is_owner);
      renderAll();
    } catch (err) {
      if (listEl) {
        listEl.innerHTML = "";
        const div = document.createElement("div");
        div.className = "comments-empty";
        div.textContent = err.message || "Failed to load comments.";
        listEl.appendChild(div);
      }
    }
  }

  function filteredThreads() {
    return state.allThreads.filter((th) => {
      if (state.versionFilter === "current" && th.artifact_version !== currentVersion) {
        return false;
      }
      if (state.statusFilter !== "all" && th.status !== state.statusFilter) {
        return false;
      }
      return true;
    });
  }

  function updateBadges() {
    const openCount = state.allThreads.filter((t) => t.status === "open").length;
    if (countBadge) countBadge.textContent = String(openCount);
    if (fabCountBadge) fabCountBadge.textContent = String(openCount);

    const olderCount = state.allThreads.filter((t) => t.artifact_version < currentVersion).length;
    if (staleBanner && staleBannerText) {
      if (olderCount > 0 && state.versionFilter === "current") {
        staleBanner.hidden = false;
        staleBannerText.textContent = `${olderCount} thread${olderCount === 1 ? "" : "s"} from earlier version(s).`;
      } else {
        staleBanner.hidden = true;
      }
    }
  }

  function renderAll() {
    updateBadges();
    const visible = filteredThreads();
    renderThreadList(visible);
    syncDocumentOverlays(visible);
  }

  function syncDocumentOverlays(threads) {
    if (window.ArtifactPDF) {
      window.ArtifactPDF.setThreads(threads, state.activeThreadId);
    }
    if (imageOverlay) {
      renderImageRegions(threads);
    }
    if (markdownBody) {
      renderMarkdownHighlights(threads);
    }
  }

  function formatAnchorSummary(th) {
    if (th.anchor_type === "region" && th.anchor_data) {
      const p = th.anchor_data.page ? `Page ${th.anchor_data.page} · ` : "";
      return `${p}Selected area`;
    }
    if (th.anchor_type === "text" && th.anchor_data) {
      const p = th.anchor_data.page ? `Page ${th.anchor_data.page} · ` : "";
      return `${p}Text highlight`;
    }
    return "General";
  }

  function formatTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function buildCommentTree(comments) {
    const byId = new Map();
    const roots = [];
    for (const c of comments || []) {
      byId.set(c.id, { ...c, children: [] });
    }
    for (const node of byId.values()) {
      if (node.parent_comment_id && byId.has(node.parent_comment_id)) {
        byId.get(node.parent_comment_id).children.push(node);
      } else {
        roots.push(node);
      }
    }
    return roots;
  }

  function renderThreadList(threads) {
    if (!listEl) return;
    listEl.innerHTML = "";

    if (threads.length === 0) {
      const empty = document.createElement("div");
      empty.className = "comments-empty";
      empty.textContent = canComment
        ? "No comments yet. Select text, highlight an area, or write a general comment below."
        : "No comments yet. Sign in to add comments.";
      listEl.appendChild(empty);
      return;
    }

    threads.forEach((th, idx) => {
      const card = document.createElement("article");
      card.className = "thread-card";
      if (th.status === "resolved") card.classList.add("resolved");
      if (th.id === state.activeThreadId) card.classList.add("active");
      card.dataset.threadId = th.id;

      // Top bar: anchor pill + version + resolve toggle
      const top = document.createElement("div");
      top.className = "thread-top";

      const leftGroup = document.createElement("div");
      leftGroup.style.display = "flex";
      leftGroup.style.alignItems = "center";
      leftGroup.style.gap = "6px";
      leftGroup.style.flexWrap = "wrap";

      const anchorBtn = document.createElement("button");
      anchorBtn.type = "button";
      anchorBtn.className = "thread-anchor-btn";
      anchorBtn.textContent = `#${idx + 1} · ${formatAnchorSummary(th)}`;
      anchorBtn.addEventListener("click", () => focusThreadOnDocument(th));
      leftGroup.appendChild(anchorBtn);

      const verBadge = document.createElement("span");
      verBadge.className = th.artifact_version < currentVersion ? "badge badge-stale" : "badge";
      verBadge.textContent =
        th.artifact_version < currentVersion
          ? `v${th.artifact_version} (older)`
          : `v${th.artifact_version}`;
      leftGroup.appendChild(verBadge);

      top.appendChild(leftGroup);

      if (canComment && (state.isOwner || th.created_by === state.currentUserId)) {
        const resBtn = document.createElement("button");
        resBtn.type = "button";
        resBtn.className = "btn btn-sm btn-ghost";
        resBtn.textContent = th.status === "resolved" ? "Reopen" : "Resolve";
        resBtn.addEventListener("click", () => toggleThreadStatus(th));
        top.appendChild(resBtn);
      }

      card.appendChild(top);

      if (th.anchor_type === "text" && th.anchor_data && th.anchor_data.quote) {
        const quoteEl = document.createElement("blockquote");
        quoteEl.className = "thread-anchor-quote";
        quoteEl.textContent = `"${th.anchor_data.quote}"`;
        quoteEl.addEventListener("click", () => focusThreadOnDocument(th));
        card.appendChild(quoteEl);
      }

      // Recursive comment tree
      const roots = buildCommentTree(th.comments);
      roots.forEach((node) => {
        card.appendChild(renderCommentNode(th, node, 0));
      });

      listEl.appendChild(card);
    });
  }

  function renderCommentNode(thread, node, depth) {
    const wrap = document.createElement("div");
    wrap.className = "comment-node";

    const meta = document.createElement("div");
    meta.className = "comment-meta";

    const author = document.createElement("span");
    author.className = "comment-author";
    author.textContent = node.author_username || "user";

    const time = document.createElement("span");
    time.className = "comment-time";
    time.textContent = formatTime(node.created_at);

    meta.append(author, time);

    const body = document.createElement("div");
    body.className = "comment-body";
    body.textContent = node.body;

    const actions = document.createElement("div");
    actions.className = "comment-actions";

    if (canComment) {
      const replyBtn = document.createElement("button");
      replyBtn.type = "button";
      replyBtn.className = "comment-action-btn";
      replyBtn.textContent = "Reply";
      replyBtn.addEventListener("click", () => openInlineReplyForm(wrap, thread.id, node.id));
      actions.appendChild(replyBtn);

      if (state.isOwner || node.author_id === state.currentUserId) {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "comment-action-btn danger";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", () => deleteComment(node.id, !node.parent_comment_id));
        actions.appendChild(delBtn);
      }
    }

    wrap.append(meta, body, actions);

    if (node.children && node.children.length > 0) {
      const childrenEl = document.createElement("div");
      childrenEl.className = "comment-children";
      if (depth >= 3) childrenEl.classList.add("depth-cap");
      node.children.forEach((child) => {
        childrenEl.appendChild(renderCommentNode(thread, child, depth + 1));
      });
      wrap.appendChild(childrenEl);
    }

    return wrap;
  }

  function openInlineReplyForm(container, threadId, parentCommentId) {
    const existing = container.querySelector(":scope > .reply-form");
    if (existing) {
      existing.remove();
      return;
    }

    const form = document.createElement("form");
    form.className = "reply-form";

    const ta = document.createElement("textarea");
    ta.placeholder = "Write a reply...";
    ta.required = true;

    const row = document.createElement("div");
    row.className = "composer-actions";

    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn btn-sm btn-ghost";
    cancel.textContent = "Cancel";
    cancel.addEventListener("click", () => form.remove());

    const submit = document.createElement("button");
    submit.type = "submit";
    submit.className = "btn btn-sm btn-primary";
    submit.textContent = "Reply";

    row.append(cancel, submit);
    form.append(ta, row);

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = ta.value.trim();
      if (!text) return;
      submit.disabled = true;
      try {
        await apiFetch(
          `/api/artifacts/${encodeURIComponent(artifactId)}/threads/${encodeURIComponent(threadId)}/replies`,
          {
            method: "POST",
            body: JSON.stringify({ parent_comment_id: parentCommentId, body: text }),
          }
        );
        await loadComments();
      } catch (err) {
        alert(err.message);
        submit.disabled = false;
      }
    });

    const childrenEl = container.querySelector(":scope > .comment-children");
    if (childrenEl) {
      container.insertBefore(form, childrenEl);
    } else {
      container.appendChild(form);
    }
    ta.focus();
  }

  async function toggleThreadStatus(th) {
    const next = th.status === "resolved" ? "open" : "resolved";
    try {
      await apiFetch(
        `/api/artifacts/${encodeURIComponent(artifactId)}/threads/${encodeURIComponent(th.id)}`,
        {
          method: "PATCH",
          body: JSON.stringify({ status: next }),
        }
      );
      await loadComments();
    } catch (err) {
      alert(err.message);
    }
  }

  async function deleteComment(commentId, isRoot) {
    const msg = isRoot ? "Delete this entire comment thread?" : "Delete this reply?";
    if (!window.confirm(msg)) return;
    try {
      await apiFetch(
        `/api/artifacts/${encodeURIComponent(artifactId)}/comments/${encodeURIComponent(commentId)}`,
        { method: "DELETE" }
      );
      await loadComments();
    } catch (err) {
      alert(err.message);
    }
  }

  // ─── New Thread Composer ───
  function setPendingAnchor(anchor) {
    state.pendingAnchor = anchor;
    if (!composerAnchorPill || !composerAnchorText) return;
    if (!anchor) {
      composerAnchorPill.hidden = true;
      composerAnchorText.textContent = "";
      return;
    }
    composerAnchorPill.hidden = false;
    if (anchor.type === "text") {
      const p = anchor.data.page ? `Page ${anchor.data.page}: ` : "";
      composerAnchorText.textContent = `${p}"${anchor.data.quote}"`;
    } else if (anchor.type === "region") {
      const p = anchor.data.page ? `Page ${anchor.data.page} · ` : "";
      composerAnchorText.textContent = `${p}Selected area`;
    }
  }

  if (composerClearAnchor) {
    composerClearAnchor.addEventListener("click", () => setPendingAnchor(null));
  }

  if (composerBox && composerInput && composerSubmit) {
    composerBox.addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = composerInput.value.trim();
      if (!body) return;
      composerSubmit.disabled = true;
      const anchorType = state.pendingAnchor ? state.pendingAnchor.type : "general";
      const anchorData = state.pendingAnchor ? state.pendingAnchor.data : {};
      try {
        const created = await apiFetch(`/api/artifacts/${encodeURIComponent(artifactId)}/comments`, {
          method: "POST",
          body: JSON.stringify({
            anchor_type: anchorType,
            anchor_data: anchorData,
            body,
          }),
        });
        composerInput.value = "";
        setPendingAnchor(null);
        state.activeThreadId = created.id;
        await loadComments();
      } catch (err) {
        alert(err.message);
      } finally {
        composerSubmit.disabled = false;
      }
    });
  }

  // ─── Text Selection Capture (Markdown + PDF, Desktop + Mobile) ───
  let selectionTimer = null;

  function clearSelectionBar() {
    state.draftSelection = null;
    if (selectionBar) selectionBar.hidden = true;
  }

  function inspectSelection() {
    if (!canComment) return;
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || sel.rangeCount === 0) {
      clearSelectionBar();
      return;
    }
    const text = sel.toString().replace(/\s+/g, " ").trim();
    if (!text || text.length < 2) {
      clearSelectionBar();
      return;
    }

    const range = sel.getRangeAt(0);
    const commonEl =
      range.commonAncestorContainer.nodeType === Node.ELEMENT_NODE
        ? range.commonAncestorContainer
        : range.commonAncestorContainer.parentElement;
    if (!commonEl) return;

    const mdHost = commonEl.closest(".markdown-body");
    const pdfHost = commonEl.closest(".pdf-text-layer");
    if (!mdHost && !pdfHost) {
      clearSelectionBar();
      return;
    }

    const container = mdHost || pdfHost;
    const fullText = (container.textContent || "").replace(/\s+/g, " ");
    const idx = fullText.indexOf(text);
    const prefix = idx > 0 ? fullText.slice(Math.max(0, idx - 48), idx).trim() : "";
    const suffix = idx >= 0 ? fullText.slice(idx + text.length, idx + text.length + 48).trim() : "";
    const page = pdfHost ? Number(pdfHost.dataset.page || "1") : 0;

    state.draftSelection = {
      type: "text",
      data: {
        quote: text.slice(0, 1200),
        prefix,
        suffix,
        page,
      },
    };

    if (selectionBar && selectionPreview) {
      selectionPreview.textContent = `"${text.slice(0, 60)}${text.length > 60 ? "…" : ""}"`;
      selectionBar.hidden = false;
    }
  }

  document.addEventListener("selectionchange", () => {
    clearTimeout(selectionTimer);
    selectionTimer = setTimeout(inspectSelection, 180);
  });

  if (selectionCommentBtn) {
    selectionCommentBtn.addEventListener("click", () => {
      if (!state.draftSelection) return;
      setPendingAnchor(state.draftSelection);
      clearSelectionBar();
      try { window.getSelection().removeAllRanges(); } catch {}
      setPanelOpen(true);
      if (composerInput) composerInput.focus();
    });
  }
  if (selectionCancelBtn) {
    selectionCancelBtn.addEventListener("click", () => {
      clearSelectionBar();
      try { window.getSelection().removeAllRanges(); } catch {}
    });
  }

  // ─── PDF Region Event & Focus Event ───
  window.addEventListener("artifact:region-selected", (e) => {
    if (!canComment || !e.detail) return;
    setPendingAnchor({ type: "region", data: e.detail });
    setPanelOpen(true);
    if (composerInput) composerInput.focus();
  });

  window.addEventListener("artifact:focus-thread", (e) => {
    if (!e.detail || !e.detail.threadId) return;
    state.activeThreadId = e.detail.threadId;
    setPanelOpen(true);
    renderAll();
    const card = listEl && listEl.querySelector(`.thread-card[data-thread-id="${CSS.escape(state.activeThreadId)}"]`);
    if (card) card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  window.addEventListener("artifact:pdf-ready", () => {
    syncDocumentOverlays(filteredThreads());
  });

  function focusThreadOnDocument(th) {
    state.activeThreadId = th.id;
    renderAll();
    if (isMobile()) setPanelOpen(false);

    if (window.ArtifactPDF && (th.anchor_type === "region" || th.anchor_type === "text")) {
      window.ArtifactPDF.scrollToAnchor(th);
      return;
    }
    if (markdownBody && th.anchor_type === "text") {
      const mark = markdownBody.querySelector(`mark.comment-mark[data-thread-id="${CSS.escape(th.id)}"]`);
      if (mark) mark.scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    if (imageOverlay && th.anchor_type === "region") {
      const box = imageOverlay.querySelector(`.region-box[data-thread-id="${CSS.escape(th.id)}"]`);
      if (box) box.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  // ─── Markdown Text Highlights ───
  function clearMarkdownMarks() {
    if (!markdownBody) return;
    markdownBody.querySelectorAll("mark.comment-mark").forEach((mark) => {
      const parent = mark.parentNode;
      if (!parent) return;
      while (mark.firstChild) parent.insertBefore(mark.firstChild, mark);
      parent.removeChild(mark);
      parent.normalize();
    });
  }

  function renderMarkdownHighlights(threads) {
    if (!markdownBody) return;
    clearMarkdownMarks();

    threads.forEach((th) => {
      if (th.anchor_type !== "text" || !th.anchor_data || !th.anchor_data.quote) return;
      const needle = th.anchor_data.quote.trim();
      if (needle.length < 2) return;

      const walker = document.createTreeWalker(markdownBody, NodeFilter.SHOW_TEXT);
      let node;
      while ((node = walker.nextNode())) {
        if (!node.nodeValue) continue;
        if (node.parentElement && node.parentElement.closest("mark.comment-mark")) continue;
        const pos = node.nodeValue.indexOf(needle);
        if (pos === -1) continue;

        const range = document.createRange();
        range.setStart(node, pos);
        range.setEnd(node, pos + needle.length);
        const mark = document.createElement("mark");
        mark.className = "comment-mark";
        if (th.id === state.activeThreadId) mark.classList.add("active");
        mark.dataset.threadId = th.id;
        mark.addEventListener("click", () => {
          window.dispatchEvent(new CustomEvent("artifact:focus-thread", { detail: { threadId: th.id } }));
        });
        try {
          range.surroundContents(mark);
        } catch {}
        break;
      }
    });
  }

  // ─── Image Region Drag & Highlights ───
  if (imageModeAreaBtn && imageOverlay) {
    imageModeAreaBtn.addEventListener("click", () => {
      if (!canComment) return;
      state.imageAreaMode = !state.imageAreaMode;
      imageModeAreaBtn.classList.toggle("btn-active", state.imageAreaMode);
      imageOverlay.classList.toggle("drawing-enabled", state.imageAreaMode);
    });
  }

  if (imageOverlay && imageWrap && canComment) {
    let dragging = false;
    let startX = 0;
    let startY = 0;
    let draftEl = null;

    imageOverlay.addEventListener("pointerdown", (e) => {
      if (!state.imageAreaMode || e.target.closest(".region-box")) return;
      e.preventDefault();
      imageOverlay.setPointerCapture(e.pointerId);
      const rect = imageOverlay.getBoundingClientRect();
      startX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      startY = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      dragging = true;

      draftEl = document.createElement("div");
      draftEl.className = "region-box draft";
      draftEl.style.left = `${startX * 100}%`;
      draftEl.style.top = `${startY * 100}%`;
      imageOverlay.appendChild(draftEl);
    });

    imageOverlay.addEventListener("pointermove", (e) => {
      if (!dragging || !draftEl) return;
      const rect = imageOverlay.getBoundingClientRect();
      const curX = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      const curY = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      draftEl.style.left = `${Math.min(startX, curX) * 100}%`;
      draftEl.style.top = `${Math.min(startY, curY) * 100}%`;
      draftEl.style.width = `${Math.abs(curX - startX) * 100}%`;
      draftEl.style.height = `${Math.abs(curY - startY) * 100}%`;
    });

    const finishImageDrag = (e) => {
      if (!dragging) return;
      dragging = false;
      const rect = imageOverlay.getBoundingClientRect();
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

      state.imageAreaMode = false;
      if (imageModeAreaBtn) imageModeAreaBtn.classList.remove("btn-active");
      imageOverlay.classList.remove("drawing-enabled");

      setPendingAnchor({
        type: "region",
        data: {
          x: Number(x.toFixed(4)),
          y: Number(y.toFixed(4)),
          w: Number(w.toFixed(4)),
          h: Number(h.toFixed(4)),
        },
      });
      setPanelOpen(true);
      if (composerInput) composerInput.focus();
    };

    imageOverlay.addEventListener("pointerup", finishImageDrag);
    imageOverlay.addEventListener("pointercancel", () => {
      dragging = false;
      if (draftEl) {
        draftEl.remove();
        draftEl = null;
      }
    });
  }

  function renderImageRegions(threads) {
    if (!imageOverlay) return;
    imageOverlay.querySelectorAll(".region-box:not(.draft)").forEach((el) => el.remove());
    threads.forEach((th, idx) => {
      if (th.anchor_type !== "region" || !th.anchor_data) return;
      const a = th.anchor_data;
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
      imageOverlay.appendChild(box);
    });
  }

  loadComments();
})();
