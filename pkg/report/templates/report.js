(function () {
  "use strict";
  var M = window.__MODEL__ || {};
  var vectorOrder = M.vectorOrder || [];
  var chains = M.chains || [];
  var choke = M.chokePoints || [];
  var attacks = M.attacks || [];

  var presentVectors = vectorOrder.filter(function (v) {
    return chains.some(function (c) { return (c.vectors || []).indexOf(v) >= 0; }) ||
      (M.vectors || []).some(function (c) { return c.name === v; });
  });

  var state = {
    active: new Set(presentVectors),
    maxHops: M.maxHops || 1,
    chokeFilter: null, // {name,type}
    techFilter: null,  // technique label
    chainPage: 0,
    chokePage: 0,
  };

  var el = function (id) { return document.getElementById(id); };
  function fmt(n) { return (n || 0).toLocaleString(); }
  function entityColor(t) { return "var(--e-" + t + ")"; }
  function vectorColor(v) { return "var(--v-" + v + ")"; }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[ch];
    });
  }

  var tip = el("tip");
  function showTip(html, x, y) {
    tip.innerHTML = html; tip.style.opacity = "1";
    tip.style.left = Math.min(x + 12, window.innerWidth - 260) + "px";
    tip.style.top = (y + 12) + "px";
  }
  function hideTip() { tip.style.opacity = "0"; }

  /* ---------- KPIs ---------- */
  el("kpiCrit").textContent = fmt(M.criticalPaths);
  el("kpiEnt").textContent = fmt(M.totalVertices);
  el("kpiEsc").textContent = fmt(M.containerEscapes);
  el("kpiNode").textContent = fmt(M.nodeCount);

  /* ---------- bar-chart lists (magnitude reads as a bar, not just a number) ---------- */
  function renderBarList(container, items, colorFn) {
    container.innerHTML = "";
    var total = items.reduce(function (s, c) { return s + (c.count || 0); }, 0);
    var max = items.reduce(function (m, c) { return Math.max(m, c.count || 0); }, 0) || 1;
    items.forEach(function (c) {
      var row = document.createElement("div");
      row.className = "barrow";
      if (colorFn) { row.dataset.vector = c.name; }
      var color = colorFn ? colorFn(c.name) : "var(--accent)";
      var pct = max ? Math.max((c.count / max) * 100, 2) : 2;
      row.innerHTML =
        '<div class="barrow-head"><span class="barrow-dot" style="background:' + color + '"></span>' +
        '<span class="barrow-name">' + esc(c.name) + '</span>' +
        '<span class="barrow-val">' + fmt(c.count) + "</span></div>" +
        '<div class="barrow-track"><div class="barrow-fill" style="width:' + pct + '%;background:' + color + '"></div></div>';
      row.addEventListener("mousemove", function (ev) {
        var share = total ? ((c.count / total) * 100).toFixed(1) : "0.0";
        showTip(esc(c.name) + " — " + fmt(c.count) + " (" + share + "%)", ev.clientX, ev.clientY);
      });
      row.addEventListener("mouseleave", hideTip);
      container.appendChild(row);
    });
  }
  renderBarList(el("vectorList"), M.vectors || [], vectorColor);
  renderBarList(el("nsList"), (M.namespaces || []).slice(0, 14), null);

  /* ---------- vector chips ---------- */
  var chipsWrap = el("vectorChips");
  presentVectors.forEach(function (v) {
    var chip = document.createElement("button");
    chip.className = "chip";
    chip.setAttribute("aria-pressed", "true");
    chip.dataset.vector = v;
    chip.innerHTML = '<span class="dot" style="background:' + vectorColor(v) + '"></span>' + esc(v);
    chip.addEventListener("click", function () {
      if (state.active.has(v)) { state.active.delete(v); } else { state.active.add(v); }
      chip.setAttribute("aria-pressed", state.active.has(v) ? "true" : "false");
      state.chainPage = 0;
      applyFilters();
    });
    chipsWrap.appendChild(chip);
  });
  el("resetBtn").addEventListener("click", function () {
    state.active = new Set(presentVectors);
    state.maxHops = M.maxHops || 1;
    state.chokeFilter = null; state.techFilter = null; state.chainPage = 0;
    slider.value = slider.max; el("hopsVal").textContent = slider.value;
    Array.prototype.forEach.call(chipsWrap.children, function (c) { c.setAttribute("aria-pressed", "true"); });
    clearChokeRowHighlight();
    applyFilters();
  });

  /* ---------- page sizing: fill the available card height instead of a fixed count,
     so the tab uses the real viewport instead of leaving dead space (or overflowing
     on a shorter one) ---------- */
  var CHOKE_ROW_H = 42, CHAIN_ROW_H = 40;
  function rowsThatFit(view, wrap, table, rowHeight) {
    var wasHidden = view.classList.contains("hidden");
    if (wasHidden) { view.classList.remove("hidden"); }
    var thead = table.querySelector("thead");
    var available = wrap.clientHeight - (thead ? thead.offsetHeight : 0);
    if (wasHidden) { view.classList.add("hidden"); }
    return Math.max(1, Math.floor(available / rowHeight));
  }
  function chokePageSize() { return rowsThatFit(el("viewChoke"), el("chokeTableWrap"), el("chokeTable"), CHOKE_ROW_H); }
  function chainPageSize() { return rowsThatFit(el("viewChains"), el("chainsTableWrap"), el("chainsTable"), CHAIN_ROW_H); }

  /* ---------- choke points ---------- */
  function renderChoke() {
    var body = el("chokeBody");
    body.innerHTML = "";
    var CHOKE_PAGE_SIZE = chokePageSize();
    var totalPages = Math.max(1, Math.ceil(choke.length / CHOKE_PAGE_SIZE));
    if (state.chokePage >= totalPages) { state.chokePage = totalPages - 1; }
    if (state.chokePage < 0) { state.chokePage = 0; }
    var start = state.chokePage * CHOKE_PAGE_SIZE;
    var page = choke.slice(start, start + CHOKE_PAGE_SIZE);
    page.forEach(function (cp) {
      var tr = document.createElement("tr");
      tr.dataset.name = cp.name; tr.dataset.type = cp.type;
      if (state.chokeFilter && state.chokeFilter.name === cp.name && state.chokeFilter.type === cp.type) {
        tr.classList.add("active");
      }
      tr.innerHTML =
        '<td><span class="node-name" title="' + esc(cp.name) + '">' + esc(cp.name || "(unnamed)") + '</span> <span class="ns">' + esc(cp.namespace) + "</span></td>" +
        '<td><span class="type-chip"><span class="dot" style="background:' + entityColor(cp.type) + '"></span>' + esc(cp.type) + "</span></td>" +
        '<td class="num-cell">' + fmt(cp.paths) + " paths</td>";
      tr.addEventListener("click", function () {
        if (state.chokeFilter && state.chokeFilter.name === cp.name && state.chokeFilter.type === cp.type) {
          state.chokeFilter = null;
        } else {
          state.chokeFilter = { name: cp.name, type: cp.type };
          state.techFilter = null;
        }
        state.chainPage = 0;
        clearChokeRowHighlight();
        if (state.chokeFilter) { tr.classList.add("active"); }
        applyFilters();
        selectTab("chains");
      });
      body.appendChild(tr);
    });
    el("chokeCount").textContent = (choke.length ? (start + 1) + "–" + Math.min(start + CHOKE_PAGE_SIZE, choke.length) : "0") +
      " of " + choke.length + " choke points.";
    el("chokePageLabel").textContent = (state.chokePage + 1) + " / " + totalPages;
    el("chokePrev").disabled = state.chokePage === 0;
    el("chokeNext").disabled = state.chokePage >= totalPages - 1;
  }
  el("chokePrev").addEventListener("click", function () { state.chokePage--; renderChoke(); });
  el("chokeNext").addEventListener("click", function () { state.chokePage++; renderChoke(); });
  function clearChokeRowHighlight() {
    Array.prototype.forEach.call(el("chokeBody").children, function (r) { r.classList.remove("active"); });
  }

  /* ---------- chains ---------- */
  var slider = el("hopsSlider");
  slider.max = String(Math.max(1, M.maxHops || 1));
  slider.value = slider.max;
  el("hopsVal").textContent = slider.value;
  slider.addEventListener("input", function () {
    state.maxHops = parseInt(slider.value, 10);
    el("hopsVal").textContent = slider.value;
    state.chainPage = 0;
    renderChains();
  });

  var sortKey = "count", sortDir = 1;
  function chainText(c) {
    var parts = [];
    (c.nodes || []).forEach(function (n, i) {
      parts.push(n.name || "(unnamed)");
      if (c.edges && i < c.edges.length) { parts.push("── " + c.edges[i].tech + " ▶"); }
    });
    return parts.join(" ");
  }
  function chainFlow(c) {
    var parts = ['<span class="chainflow" title="' + esc(chainText(c)) + '">'];
    (c.nodes || []).forEach(function (n, i) {
      var crit = (i === c.nodes.length - 1) ? ' <span class="crit-badge" title="critical asset">★</span>' : "";
      parts.push('<span class="chain-node"><span class="node-dot" style="background:' + entityColor(n.type) + '"></span><span class="node-name">' +
        esc(n.name || "(unnamed)") + '</span><span class="node-type">' + esc(n.type) + "</span>" + crit + "</span>");
      if (c.edges && i < c.edges.length) {
        parts.push('<span class="tech">──' + esc(c.edges[i].tech) + "▶</span>");
      }
    });
    parts.push("</span>");
    return parts.join("");
  }
  function chainVisible(c) {
    if (c.hops > state.maxHops) { return false; }
    if (!(c.vectors || []).every(function (v) { return state.active.has(v); })) { return false; }
    if (state.chokeFilter) {
      var f = state.chokeFilter;
      if (!(c.nodes || []).some(function (n) { return n.name === f.name && n.type === f.type; })) { return false; }
    }
    if (state.techFilter) {
      if (!(c.edges || []).some(function (e) { return e.tech === state.techFilter; })) { return false; }
    }
    return true;
  }
  function renderChains() {
    var body = el("chainsBody");
    body.innerHTML = "";
    var visible = chains.filter(chainVisible);
    visible.sort(function (a, b) {
      var av, bv;
      if (sortKey === "hops") { av = a.hops; bv = b.hops; }
      else { av = a.count; bv = b.count; }
      return (av - bv) * sortDir * -1;
    });
    var PAGE_SIZE = chainPageSize();
    var totalPages = Math.max(1, Math.ceil(visible.length / PAGE_SIZE));
    if (state.chainPage >= totalPages) { state.chainPage = totalPages - 1; }
    if (state.chainPage < 0) { state.chainPage = 0; }
    var start = state.chainPage * PAGE_SIZE;
    var page = visible.slice(start, start + PAGE_SIZE);
    page.forEach(function (c) {
      var tr = document.createElement("tr");
      var tags = (c.vectors || []).map(function (v) {
        return '<span class="tag" style="border-color:' + vectorColor(v) + '">' + esc(v) + "</span>";
      }).join("");
      tr.innerHTML = '<td class="chaincell">' + chainFlow(c) + "</td>" +
        '<td class="num-cell xn">×' + fmt(c.count) + "</td>" +
        '<td class="num-cell">' + c.hops + "</td>" +
        '<td class="vec-cell">' + tags + "</td>";
      body.appendChild(tr);
    });
    // filter note
    var note = el("chokeFilterNote");
    if (state.chokeFilter || state.techFilter) {
      var label = state.chokeFilter ? ("node " + esc(state.chokeFilter.name)) : ("technique " + esc(state.techFilter));
      note.innerHTML = "Filtered to chains containing " + label + ' <button id="clearFocus">clear</button>';
      note.classList.remove("hidden");
      el("clearFocus").addEventListener("click", function () {
        state.chokeFilter = null; state.techFilter = null; state.chainPage = 0; clearChokeRowHighlight(); applyFilters();
      });
    } else {
      note.classList.add("hidden"); note.innerHTML = "";
    }
    el("chainCount").textContent = (visible.length ? (start + 1) + "–" + Math.min(start + PAGE_SIZE, visible.length) : "0") +
      " of " + visible.length + " chains (" + chains.length + " unique, deduped from sampled critical paths).";
    el("chainPageLabel").textContent = (state.chainPage + 1) + " / " + totalPages;
    el("chainPrev").disabled = state.chainPage === 0;
    el("chainNext").disabled = state.chainPage >= totalPages - 1;
  }
  el("chainPrev").addEventListener("click", function () { state.chainPage--; renderChains(); });
  el("chainNext").addEventListener("click", function () { state.chainPage++; renderChains(); });
  Array.prototype.forEach.call(document.querySelectorAll("#chainsTable th[data-sort]"), function (th) {
    th.addEventListener("click", function () {
      var k = th.dataset.sort;
      if (sortKey === k) { sortDir *= -1; } else { sortKey = k; sortDir = 1; }
      state.chainPage = 0;
      renderChains();
    });
  });

  function applyFilters() {
    Array.prototype.forEach.call(el("vectorList").children, function (row) {
      if (row.dataset.vector) { row.classList.toggle("dim", !state.active.has(row.dataset.vector)); }
    });
    renderChains();
  }

  /* ---------- tabs ---------- */
  var TABS = ["overview", "choke", "chains", "reference"];
  function selectTab(which) {
    TABS.forEach(function (t) {
      el("tab" + t[0].toUpperCase() + t.slice(1)).setAttribute("aria-selected", t === which ? "true" : "false");
      el("view" + t[0].toUpperCase() + t.slice(1)).classList.toggle("hidden", t !== which);
    });
  }
  TABS.forEach(function (t) {
    el("tab" + t[0].toUpperCase() + t.slice(1)).addEventListener("click", function () { selectTab(t); });
  });

  /* ---------- attack reference carousel ---------- */
  var idx = 0;
  function arrowSVG() {
    return '<svg width="34" height="12" viewBox="0 0 34 12" aria-hidden="true">' +
      '<line x1="0" y1="6" x2="26" y2="6" stroke="currentColor" stroke-width="1.5"/>' +
      '<path d="M26 1 L33 6 L26 11 Z" fill="currentColor"/></svg>';
  }
  function renderCard() {
    var a = attacks[idx];
    if (!a) { return; }
    var pill = '<span class="vec-pill"><span class="dot" style="background:' + vectorColor(a.vector) + '"></span>' + esc(a.vector) + "</span>";
    var flow = '<div class="attack-flow" style="color:var(--muted)">' +
      '<span class="n"><span class="g" style="background:' + entityColor(a.source) + '"></span>' + esc(a.source) + "</span>" +
      arrowSVG() +
      '<span class="tech" style="color:var(--text-secondary)">' + esc(a.label) + "</span>" +
      arrowSVG() +
      '<span class="n"><span class="g" style="background:' + entityColor(a.target) + '"></span>' + esc(a.target) + "</span></div>";
    var body =
      '<div class="attack-head"><h3>' + esc(a.name) + "</h3>" + pill + '<span class="attack-label">' + esc(a.label) + "</span></div>" +
      flow +
      '<div class="attack-sec"><div class="k">What</div><div class="v">' + esc(a.what) + "</div></div>" +
      '<div class="attack-sec"><div class="k">Why it matters</div><div class="v">' + esc(a.why) + "</div></div>" +
      '<div class="attack-sec"><div class="k">Fix</div><div class="v">' + esc(a.fix) + "</div></div>";
    if (a.present) {
      body += '<div class="attack-present">Present in this cluster — <span class="cnt">' + fmt(a.count) + '</span> edges. ' +
        '<button class="see-chains" data-label="' + esc(a.label) + '">see chains ▶</button></div>';
    } else {
      body += '<div class="attack-absent-note">Not present in this cluster.</div>';
    }
    var card = document.createElement("div");
    card.className = "attack-card" + (a.present ? "" : " absent");
    card.innerHTML = body;
    var host = el("attackCard");
    host.innerHTML = "";
    host.appendChild(card);
    var see = card.querySelector(".see-chains");
    if (see) {
      see.addEventListener("click", function () {
        state.techFilter = see.dataset.label; state.chokeFilter = null; state.chainPage = 0;
        clearChokeRowHighlight();
        applyFilters();
        selectTab("chains");
      });
    }
    el("counter").textContent = (idx + 1) + " / " + attacks.length;
    el("prevBtn").disabled = idx === 0;
    el("nextBtn").disabled = idx === attacks.length - 1;
    Array.prototype.forEach.call(el("dots").children, function (d, i) { d.classList.toggle("on", i === idx); });
  }
  function buildDots() {
    var d = el("dots"); d.innerHTML = "";
    attacks.forEach(function (a, i) {
      var b = document.createElement("button");
      b.className = "dot-i" + (a.present ? "" : " absent");
      b.title = a.label + (a.present ? "" : " (not present)");
      b.addEventListener("click", function () { idx = i; renderCard(); });
      d.appendChild(b);
    });
  }
  el("prevBtn").addEventListener("click", function () { if (idx > 0) { idx--; renderCard(); } });
  el("nextBtn").addEventListener("click", function () { if (idx < attacks.length - 1) { idx++; renderCard(); } });

  /* ---------- theme ---------- */
  var root = document.documentElement;
  if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
    root.setAttribute("data-theme", "dark");
  }
  el("themeToggle").addEventListener("click", function () {
    root.setAttribute("data-theme", root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });

  /* ---------- init ---------- */
  renderChoke();
  renderChains();
  applyFilters();
  buildDots();
  renderCard();

  var resizeTimer;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { renderChoke(); renderChains(); }, 150);
  });
})();
