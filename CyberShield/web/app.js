(() => {
  "use strict";

  const POLL_MS = 1000;
  const CIRCUMFERENCE = 2 * Math.PI * 50; // r=50
  const PORTAL_MODE = ((document.body && document.body.dataset && document.body.dataset.portal) || "USER").toUpperCase();
  const onEl = (id, ev, fn) => { const el = document.getElementById(id); if (el) el.addEventListener(ev, fn); };

  let latestState = null;
  let scenarios = [];
  let selectedAlertIdx = -1;
  let alertFilter = "ALL";
  let toastTimer = null;
  let pollTimerId = null;
  let sseSource = null;
  let sseConnected = false;
  let currentUser = null;
  let authMode = "login";
  let selectedSiteId = null;
  let demoModeEnabled = false;
  let webhookFormInitialized = false;
  let invPivot = "";
  let latestInvData = null;

  // App-level attack simulation state so switching tabs keeps running smoothly
  const sim = {
    running: false,
    queue: [],
    index: 0,
    timerId: null,
    rows: []
  };

  // Replay state
  const replay = {
    playing: false,
    timerId: null,
    pos: 0,
    entries: []
  };

  // ---------- Helpers ----------
  function $(id) { return document.getElementById(id); }

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3000);
  }

  async function apiGet(url) {
    const res = await fetch(url, { cache: "no-store" });
    if (res.status === 401) {
      exitToLogin("Session expired. Please sign in.");
      throw new Error("Authentication required.");
    }
    return res.json();
  }

  async function apiPost(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {})
    });
    const data = await res.json();
    if (res.status === 401 && !url.startsWith("/api/auth/")) {
      exitToLogin("Session expired. Please sign in.");
      throw new Error(data.message || "Authentication required.");
    }
    if (!res.ok && data && data.message) {
      throw new Error(data.message);
    }
    return data;
  }

  function levelBadgeClass(level) {
    switch (level) {
      case "CRITICAL": return "badge-critical";
      case "HIGH": return "badge-danger";
      case "MEDIUM": return "badge-warn";
      case "LOW": return "badge-ok";
      default: return "badge-muted";
    }
  }

  function outcomeBadgeClass(outcome) {
    switch (outcome) {
      case "SUCCESS": return "badge-ok";
      case "WRONG_PASSWORD":
      case "UNKNOWN_USER": return "badge-warn";
      case "ACCOUNT_LOCKED":
      case "IP_BLOCKED": return "badge-danger";
      default: return "badge-muted";
    }
  }

  function riskColor(risk) {
    if (risk >= 80) return "#ff4d6d";
    if (risk >= 50) return "#ff3b5c";
    if (risk >= 25) return "#fbbf24";
    return "#00ff66";
  }

  function scoreColor(score) {
    if (score >= 80) return "#00ff66";
    if (score >= 50) return "#fbbf24";
    return "#ff3b5c";
  }

  // ---------- Matrix Live Data Charts ----------
  function prepChartCanvas(id) {
    const canvas = $(id);
    if (!canvas) return null;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    if (w <= 0 || h <= 0) return null;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    return { ctx, w, h };
  }

  function drawGrid(ctx, padL, padT, plotW, plotH) {
    ctx.strokeStyle = "rgba(0, 255, 102, 0.11)";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + plotW, y); ctx.stroke();
    }
  }

  function drawEmptyChart(ctx, w, h, msg) {
    drawGrid(ctx, 18, 18, w - 36, h - 36);
    ctx.fillStyle = "#6ea884";
    ctx.font = "12px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(msg || "[ NO DATA YET ]", w / 2, h / 2);
  }

  function shortLabel(str, maxLen) {
    const s = String(str || "");
    return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
  }

  function drawDonutChart(id, segments, centerNum, centerLbl) {
    const p = prepChartCanvas(id);
    if (!p) return;
    const { ctx, w, h } = p;
    const total = segments.reduce((acc, s) => acc + s.value, 0);
    if (total <= 0) {
      drawEmptyChart(ctx, w, h, "[ AWAITING AUTH EVENTS ]");
      return;
    }

    const r = Math.min(w * 0.25, h * 0.36);
    const cx = Math.max(r + 22, w * 0.3);
    const cy = h / 2;
    let angle = -Math.PI / 2;

    segments.forEach(seg => {
      if (seg.value <= 0) return;
      const slice = (seg.value / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, r, angle, angle + slice);
      ctx.strokeStyle = seg.color;
      ctx.lineWidth = 16;
      ctx.stroke();
      angle += slice;
    });

    ctx.fillStyle = "#d7fbe5";
    ctx.font = "bold 20px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(String(centerNum), cx, cy - 6);
    ctx.fillStyle = "#6ea884";
    ctx.font = "10px Consolas, monospace";
    ctx.fillText(centerLbl || "TOTAL", cx, cy + 12);

    const lx = cx + r + 26;
    let ly = Math.max(24, cy - (segments.length * 26) / 2);
    ctx.textAlign = "left";
    segments.forEach(seg => {
      const pct = Math.round((seg.value / total) * 100);
      ctx.fillStyle = seg.color;
      ctx.fillRect(lx, ly - 5, 10, 10);
      ctx.fillStyle = "#d7fbe5";
      ctx.font = "11.5px Consolas, monospace";
      ctx.fillText(`${seg.label}: ${seg.value} (${pct}%)`, lx + 16, ly);
      ly += 26;
    });
  }

  function drawBarChart(id, labels, seriesList, options = {}) {
    const p = prepChartCanvas(id);
    if (!p) return;
    const { ctx, w, h } = p;
    if (!labels.length) {
      drawEmptyChart(ctx, w, h, options.emptyMsg || "[ NO DATA YET ]");
      return;
    }

    const hasLegend = seriesList.length > 1;
    const padL = 34, padR = 14, padT = hasLegend ? 26 : 16, padB = 30;
    const plotW = Math.max(40, w - padL - padR);
    const plotH = Math.max(40, h - padT - padB);
    drawGrid(ctx, padL, padT, plotW, plotH);

    let maxVal = options.maxVal || 0;
    if (!maxVal) {
      seriesList.forEach(s => s.data.forEach(v => { if (v > maxVal) maxVal = v; }));
      maxVal = Math.max(4, maxVal);
    }

    if (hasLegend) {
      let lx = padL;
      ctx.font = "10.5px Consolas, monospace";
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      seriesList.forEach(s => {
        ctx.fillStyle = s.color;
        ctx.fillRect(lx, 10, 9, 9);
        ctx.fillStyle = "#d7fbe5";
        ctx.fillText(s.label, lx + 13, 14);
        lx += 18 + ctx.measureText(s.label).width + 14;
      });
    }

    ctx.fillStyle = "#6ea884";
    ctx.font = "10px Consolas, monospace";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    ctx.fillText(String(maxVal), padL - 5, padT);
    ctx.fillText("0", padL - 5, padT + plotH);

    const groupW = plotW / labels.length;
    const innerW = groupW * 0.72;
    const barW = Math.max(6, Math.min(34, innerW / seriesList.length - 2));

    labels.forEach((lbl, gi) => {
      const gx = padL + gi * groupW + (groupW - (barW * seriesList.length + (seriesList.length - 1) * 3)) / 2;
      seriesList.forEach((ser, si) => {
        const val = ser.data[gi] || 0;
        const bh = Math.max(val > 0 ? 3 : 0, (val / maxVal) * plotH);
        const bx = gx + si * (barW + 3);
        const by = padT + plotH - bh;
        ctx.fillStyle = typeof ser.colorFn === "function" ? ser.colorFn(val, gi) : ser.color;
        ctx.fillRect(bx, by, barW, bh);
        if (val > 0) {
          ctx.fillStyle = "#d7fbe5";
          ctx.font = "10px Consolas, monospace";
          ctx.textAlign = "center";
          ctx.fillText(String(val), bx + barW / 2, Math.max(padT + 8, by - 7));
        }
      });

      ctx.fillStyle = "#8bffb3";
      ctx.font = "10.5px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText(shortLabel(lbl, Math.max(6, Math.floor(groupW / 7))), padL + gi * groupW + groupW / 2, padT + plotH + 14);
    });
  }

  function drawHorizontalBars(id, items, maxVal, emptyMsg) {
    const p = prepChartCanvas(id);
    if (!p) return;
    const { ctx, w, h } = p;
    if (!items.length) {
      drawEmptyChart(ctx, w, h, emptyMsg || "[ NO RISK VECTORS ]");
      return;
    }

    const padL = 110, padR = 38, padT = 16, padB = 18;
    const plotW = Math.max(40, w - padL - padR);
    const plotH = Math.max(40, h - padT - padB);
    const rows = items.slice(0, 6);
    const rowH = plotH / rows.length;

    // Risk thresholds at 25 / 50 / 80
    [25, 50, 80].forEach(th => {
      const tx = padL + (th / maxVal) * plotW;
      ctx.strokeStyle = "rgba(0, 255, 102, 0.16)";
      ctx.setLineDash([3, 3]);
      ctx.beginPath(); ctx.moveTo(tx, padT); ctx.lineTo(tx, padT + plotH); ctx.stroke();
      ctx.setLineDash([]);
    });

    rows.forEach((item, idx) => {
      const cy = padT + idx * rowH + rowH / 2;
      const barH = Math.min(16, rowH * 0.54);
      const fillW = Math.max(item.value > 0 ? 4 : 0, (Math.min(maxVal, item.value) / maxVal) * plotW);

      ctx.fillStyle = "#d7fbe5";
      ctx.font = "11px Consolas, monospace";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillText(shortLabel(item.label, 14), padL - 8, cy);

      ctx.fillStyle = "rgba(0, 255, 102, 0.1)";
      ctx.fillRect(padL, cy - barH / 2, plotW, barH);
      ctx.fillStyle = item.color || riskColor(item.value);
      ctx.fillRect(padL, cy - barH / 2, fillW, barH);

      ctx.fillStyle = "#8bffb3";
      ctx.textAlign = "left";
      ctx.fillText(String(item.value), padL + plotW + 6, cy);
    });
  }

  function drawSpikeTimeline(id, events, emptyMsg) {
    const p = prepChartCanvas(id);
    if (!p) return;
    const { ctx, w, h } = p;
    if (!events || !events.length) {
      drawEmptyChart(ctx, w, h, emptyMsg || "[ AWAITING LIVE STREAM ]");
      return;
    }

    const padL = 24, padR = 14, padT = 24, padB = 26;
    const plotW = Math.max(40, w - padL - padR);
    const plotH = Math.max(40, h - padT - padB);
    drawGrid(ctx, padL, padT, plotW, plotH);

    // Legend
    const leg = [["OK", "#00ff66"], ["FAIL", "#fbbf24"], ["BLOCKED/LOCKED", "#ff3b5c"]];
    let lx = padL;
    ctx.font = "10px Consolas, monospace";
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    leg.forEach(([txt, col]) => {
      ctx.fillStyle = col; ctx.fillRect(lx, 8, 8, 8);
      ctx.fillStyle = "#d7fbe5"; ctx.fillText(txt, lx + 12, 12);
      lx += 16 + ctx.measureText(txt).width + 12;
    });

    const seq = events.slice(0, 32).reverse();
    const step = plotW / seq.length;
    const bw = Math.max(4, Math.min(14, step * 0.65));

    ctx.beginPath();
    seq.forEach((ev, idx) => {
      let sev = 0.28, col = "#00ff66";
      if (ev.outcome === "WRONG_PASSWORD" || ev.outcome === "UNKNOWN_USER") {
        sev = 0.68; col = "#fbbf24";
      } else if (ev.outcome === "ACCOUNT_LOCKED" || ev.outcome === "IP_BLOCKED") {
        sev = 0.98; col = "#ff3b5c";
      }
      const x = padL + idx * step + step / 2;
      const bh = sev * plotH;
      const y = padT + plotH - bh;
      ctx.fillStyle = col;
      ctx.fillRect(x - bw / 2, y, bw, bh);
    });

    // Trendline connecting tops
    ctx.beginPath();
    seq.forEach((ev, idx) => {
      let sev = ev.outcome === "SUCCESS" ? 0.28 : (ev.outcome === "WRONG_PASSWORD" || ev.outcome === "UNKNOWN_USER") ? 0.68 : 0.98;
      const x = padL + idx * step + step / 2;
      const y = padT + plotH - sev * plotH;
      if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "rgba(139, 255, 179, 0.65)";
    ctx.lineWidth = 1.5;
    ctx.stroke();

    ctx.fillStyle = "#6ea884";
    ctx.font = "10px Consolas, monospace";
    ctx.textAlign = "left";
    ctx.fillText(seq[0].time || "", padL, padT + plotH + 14);
    ctx.textAlign = "right";
    ctx.fillText(seq[seq.length - 1].time || "", padL + plotW, padT + plotH + 14);
  }

  function renderAdminDashboardCharts(s) {
    drawDonutChart("dash-outcomes-canvas", [
      { label: "Success", value: s.stats.successes || 0, color: "#00ff66" },
      { label: "Failed", value: s.stats.failures || 0, color: "#fbbf24" },
      { label: "Rejected", value: s.stats.rejected || 0, color: "#ff3b5c" }
    ], s.stats.attempts || 0, "ATTEMPTS");

    drawSpikeTimeline("dash-timeline-canvas", s.events || [], "[ NO LOGIN EVENTS YET ]");

    const vectors = [];
    (s.accounts || []).forEach(a => vectors.push({ label: `@${a.username}`, value: a.risk, color: riskColor(a.risk) }));
    (s.ips || []).forEach(ip => vectors.push({ label: ip.ip, value: ip.risk, color: ip.blocked ? "#ff3b5c" : riskColor(ip.risk) }));
    vectors.sort((a, b) => b.value - a.value);
    drawHorizontalBars("dash-risk-canvas", vectors, 100, "[ ALL VECTORS LOW RISK ]");
  }

  function renderSitesCharts(sites) {
    const row = $("sites-charts-row");
    if (!row) return;
    if (!sites || !sites.length) {
      row.classList.add("hidden");
      return;
    }
    row.classList.remove("hidden");
    const sliced = sites.slice(0, 8);
    const labels = sliced.map(x => x.name);
    drawBarChart("sites-health-canvas", labels, [
      { label: "Health", data: sliced.map(x => x.healthScore), color: "#00ff66", colorFn: v => scoreColor(v) },
      { label: "Scan", data: sliced.map(x => x.scanScore), color: "#34d399" }
    ], { maxVal: 100, emptyMsg: "[ ADD A WEBSITE TO VIEW GRAPH ]" });

    drawBarChart("sites-threats-canvas", labels, [
      { label: "Scan Findings", data: sliced.map(x => (x.scanFindings || []).length), color: "#fbbf24" },
      { label: "Login Alerts", data: sliced.map(x => (x.stats && x.stats.alerts) || 0), color: "#ff3b5c" }
    ], { emptyMsg: "[ NO THREATS RECORDED ]" });
  }

  function renderSiteInspectorChart(site) {
    if (!site) return;
    if (site.events && site.events.length) {
      drawSpikeTimeline("insp-site-canvas", site.events, "[ NO SITE LOGIN EVENTS ]");
    } else {
      const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      (site.scanFindings || []).forEach(f => {
        if (counts[f.severity] !== undefined) counts[f.severity]++;
      });
      drawBarChart("insp-site-canvas",
        ["Health/10", "Scan/10", "CRIT", "HIGH", "MED", "LOW"],
        [{
          label: "Posture",
          data: [Math.round(site.healthScore / 10), Math.round(site.scanScore / 10), counts.CRITICAL, counts.HIGH, counts.MEDIUM, counts.LOW],
          color: "#00ff66",
          colorFn: (v, i) => i <= 1 ? "#00ff66" : (i <= 3 ? "#ff3b5c" : (i === 4 ? "#fbbf24" : "#34d399"))
        }],
        { maxVal: 10, emptyMsg: "[ RUN SCAN TO POPULATE ]" }
      );
    }
  }

  function renderAlertCharts(alerts) {
    const sev = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    const types = {};
    (alerts || []).forEach(a => {
      if (sev[a.level] !== undefined) sev[a.level]++;
      const k = a.typeLabel || a.type || "OTHER";
      types[k] = (types[k] || 0) + 1;
    });
    drawBarChart("alerts-severity-canvas",
      ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
      [{ label: "Alerts", data: [sev.CRITICAL, sev.HIGH, sev.MEDIUM, sev.LOW], color: "#00ff66", colorFn: (v, i) => ["#ff4d6d", "#ff3b5c", "#fbbf24", "#00ff66"][i] }],
      { emptyMsg: "[ NO ALERTS TRIGGERED ]" }
    );
    const typeKeys = Object.keys(types).slice(0, 6);
    drawBarChart("alerts-type-canvas",
      typeKeys,
      [{ label: "Triggers", data: typeKeys.map(k => types[k]), color: "#00ff66" }],
      { emptyMsg: "[ NO RULE TRIGGERS YET ]" }
    );
  }

  function renderInvestigationCharts(data) {
    latestInvData = data;
    const outCounts = { SUCCESS: 0, WRONG_PASSWORD: 0, UNKNOWN_USER: 0, ACCOUNT_LOCKED: 0, IP_BLOCKED: 0 };
    (data.events || []).forEach(ev => {
      if (outCounts[ev.outcome] !== undefined) outCounts[ev.outcome]++;
    });
    drawBarChart("inv-outcomes-canvas",
      ["OK", "BAD_PW", "UNK_USR", "LOCKED", "BLOCKED"],
      [{
        label: "Matched",
        data: [outCounts.SUCCESS, outCounts.WRONG_PASSWORD, outCounts.UNKNOWN_USER, outCounts.ACCOUNT_LOCKED, outCounts.IP_BLOCKED],
        color: "#00ff66",
        colorFn: (v, i) => ["#00ff66", "#fbbf24", "#f59e0b", "#ff3b5c", "#ff4d6d"][i]
      }],
      { emptyMsg: "[ NO MATCHED EVENTS ]" }
    );

    const ips = (data.topIps || []).slice(0, 6);
    drawBarChart("inv-top-ips-canvas",
      ips.map(r => r.ip),
      [
        { label: "Attempts", data: ips.map(r => r.attempts), color: "#00ff66" },
        { label: "Failures", data: ips.map(r => r.failures + r.rejected), color: "#ff3b5c" }
      ],
      { emptyMsg: "[ NO SUSPECT IPS IN VIEW ]" }
    );
  }

  function redrawVisibleCharts() {
    if (latestState) {
      renderSitesCharts(latestState.sites || []);
      const activeSite = (latestState.sites || []).find(x => x.siteId === selectedSiteId);
      if (activeSite) renderSiteInspectorChart(activeSite);
      if (currentUser && currentUser.role === "ADMIN" && latestState.stats) {
        renderAdminDashboardCharts(latestState);
        renderAlertCharts(latestState.alerts || []);
      }
    }
    if (latestInvData) renderInvestigationCharts(latestInvData);
  }

  // ---------- Tabs ----------
  function initTabs() {
    document.querySelectorAll(".tab").forEach(btn => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        activateTab(target);
        if (target === "investigate" && currentUser) loadInvestigation();
      });
    });
  }

  // ---------- Render State ----------
  function renderState(s) {
    latestState = s;

    demoModeEnabled = Boolean(s.config && s.config.demoMode);
    applyDemoModeUi();

    renderWebsites(s.sites || []);
    populateInvestigateSources(s.sites || []);
    if (!currentUser || currentUser.role !== "ADMIN" || !s.health || !s.stats) return;

    // Health gauge
    const score = s.health.score;
    const color = scoreColor(score);
    const offset = CIRCUMFERENCE * (1 - score / 100);
    const arc = $("gauge-arc");
    arc.style.strokeDashoffset = String(offset);
    arc.style.stroke = color;
    $("health-score-num").textContent = String(score);
    $("health-score-num").style.color = color;

    const statusBadge = $("health-status-badge");
    statusBadge.textContent = s.health.label;
    statusBadge.className = "badge " + (score >= 80 ? "badge-ok" : score >= 50 ? "badge-warn" : "badge-danger");

    // Breakdown
    const bd = $("health-breakdown");
    bd.innerHTML = s.health.lines.map(l => `<li>${esc(l)}</li>`).join("")
      + `<li class="breakdown-total">= ${esc(score)} / 100 (${esc(s.health.label)})</li>`;

    // KPIs
    $("stat-attempts").textContent = s.stats.attempts;
    $("stat-successes").textContent = s.stats.successes;
    $("stat-failures").textContent = s.stats.failures;
    $("stat-rejected").textContent = s.stats.rejected;
    $("stat-locked").textContent = s.stats.lockedNow;
    $("stat-blocked").textContent = s.stats.blockedIps;
    $("stat-alerts").textContent = s.stats.alerts + (s.siteAlerts || []).length;
    $("alerts-count-badge").textContent = s.stats.alerts + (s.siteAlerts || []).length;
    $("window-summary-pill").textContent = `Window: ${s.config.windowSec}s`;

    // Accounts table
    const accBody = $("accounts-tbody");
    accBody.innerHTML = s.accounts.map(a => {
      const secs = Math.ceil(a.remainingMs / 1000);
      const statusHtml = a.locked
        ? `<span class="badge badge-danger">LOCKED (${secs}s)</span>`
        : `<span class="badge badge-ok">ACTIVE</span>`;
      const disabledAttr = currentUser && currentUser.role !== "ADMIN" ? "disabled" : "";
      const actionHtml = a.locked
        ? `<button class="btn btn-sm btn-secondary" data-unlock="${esc(a.username)}" ${disabledAttr}>Unlock</button>`
        : `<span class="muted-small">—</span>`;
      return `<tr>
        <td class="mono">${esc(a.username)}</td>
        <td>${statusHtml}</td>
        <td>${a.failures}</td>
        <td>${a.distinctIps}</td>
        <td>
          <div class="risk-cell">
            <div class="risk-track"><div class="risk-fill" style="width:${a.risk}%;background:${riskColor(a.risk)}"></div></div>
            <span class="mono">${a.risk}</span>
          </div>
        </td>
        <td><span class="badge ${levelBadgeClass(a.level)}">${esc(a.level)}</span></td>
        <td>${a.timesLocked}</td>
        <td>${actionHtml}</td>
      </tr>`;
    }).join("");

    // IPs table
    const ipBody = $("ips-tbody");
    if (s.ips.length === 0) {
      ipBody.innerHTML = `<tr><td colspan="7" class="muted-small">No active or blocked IPs in window yet.</td></tr>`;
    } else {
      ipBody.innerHTML = s.ips.map(ip => {
        const statusHtml = ip.blocked
          ? `<span class="badge badge-danger">BLOCKED</span>`
          : `<span class="badge badge-ok">ACTIVE</span>`;
        const disabledAttr = currentUser && currentUser.role !== "ADMIN" ? "disabled" : "";
        const actionBtn = ip.blocked
          ? `<button class="btn btn-sm btn-secondary" data-unblock="${esc(ip.ip)}" ${disabledAttr}>Unblock</button>`
          : `<button class="btn btn-sm btn-danger" data-block="${esc(ip.ip)}" ${disabledAttr}>Block</button>`;
        return `<tr>
          <td class="mono">${esc(ip.ip)}</td>
          <td>${ip.failures}</td>
          <td>${ip.distinctUsers}</td>
          <td>
            <div class="risk-cell">
              <div class="risk-track"><div class="risk-fill" style="width:${ip.risk}%;background:${riskColor(ip.risk)}"></div></div>
              <span class="mono">${ip.risk}</span>
            </div>
          </td>
          <td><span class="badge ${levelBadgeClass(ip.level)}">${esc(ip.level)}</span></td>
          <td>${statusHtml}</td>
          <td>${actionBtn}</td>
        </tr>`;
      }).join("");
    }

    // Events table
    $("events-count-label").textContent = `${s.events.length} shown (newest first)`;
    const evBody = $("events-tbody");
    if (s.events.length === 0) {
      evBody.innerHTML = `<tr><td colspan="4" class="muted-small">No login attempts recorded yet. Try Attack Simulation or Manual Login.</td></tr>`;
    } else {
      evBody.innerHTML = s.events.map(e => `<tr>
        <td class="mono">${esc(e.time)}</td>
        <td class="mono">${esc(e.username)}</td>
        <td class="mono">${esc(e.ip)}</td>
        <td><span class="badge ${outcomeBadgeClass(e.outcome)}">${esc(e.outcome)}</span></td>
      </tr>`).join("");
    }

    renderAdminDashboardCharts(s);
    renderAdminSitesOverview(s.sites || []);
    renderAdminUserInterlink(s);
    renderAlerts(s.alerts);
    renderAdmin(s);
    syncReplayFromState(s.timeline);
  }

  function applyDemoModeUi() {
    const isAdmin = currentUser && currentUser.role === "ADMIN";
    document.querySelectorAll("[data-demo-only='true']").forEach(el => {
      const adminOk = !el.hasAttribute("data-admin-only") || isAdmin;
      el.classList.toggle("hidden", !(demoModeEnabled && adminOk));
    });
    const pill = $("demo-mode-pill");
    if (pill) {
      pill.textContent = demoModeEnabled ? "Mode: DEMO" : "Mode: REAL";
      pill.className = demoModeEnabled ? "pill pill-btn badge-warn" : "pill pill-btn pill-live";
    }
    const authDemoBox = $("auth-demo-box");
    if (authDemoBox) authDemoBox.classList.toggle("hidden", !demoModeEnabled);
  }

  // ---------- Monitored Websites (User + Admin) ----------
  function renderAdminSitesOverview(sites) {
    $("admin-sites-summary").textContent = `${sites.length} website${sites.length === 1 ? "" : "s"} monitored`;
    const tbody = $("admin-sites-tbody");
    if (!sites.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="muted-small">No user websites added yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = sites.map(site => {
      const statusBadge = site.reachability === "ONLINE"
        ? "badge-ok"
        : site.reachability === "UNREACHABLE" ? "badge-danger" : "badge-muted";
      const threatCount = (site.threatFeed || []).length;
      return `<tr>
        <td class="mono">${esc(site.ownerUsername)}</td>
        <td><strong>${esc(site.name)}</strong></td>
        <td class="mono">${esc(site.url)}</td>
        <td><span class="badge ${statusBadge}">${esc(site.reachability)}</span></td>
        <td class="mono" style="color:${scoreColor(site.healthScore)}"><strong>${site.healthScore}/100</strong></td>
        <td><span class="badge ${site.stats.alerts > 0 ? "badge-danger" : "badge-muted"}">${threatCount} (${site.stats.alerts} login)</span></td>
        <td class="mono">${esc(site.lastCheckedTime)}</td>
        <td><button class="btn btn-sm btn-secondary" type="button" data-admin-inspect-site="${esc(site.siteId)}">Inspect</button></td>
      </tr>`;
    }).join("");
  }

  function renderAdminUserInterlink(s) {
    const regUsers = s.registeredUsers || [];
    if ($("admin-reg-users-summary")) {
      const userCount = regUsers.filter(u => u.role === "USER").length;
      $("admin-reg-users-summary").textContent = `${userCount} user${userCount === 1 ? "" : "s"} • ${regUsers.length} total accounts`;
    }
    const uBody = $("admin-reg-users-tbody");
    if (uBody) {
      uBody.innerHTML = regUsers.length
        ? regUsers.map(u => {
            const roleBadge = u.role === "ADMIN" ? "badge-critical" : "badge-info";
            const statusHtml = u.locked
              ? `<span class="badge badge-danger">LOCKED (${Math.ceil(u.remainingMs / 1000)}s)</span>`
              : `<span class="badge badge-ok">ACTIVE</span>`;
            const actBtn = u.locked
              ? `<button class="btn btn-sm btn-secondary" type="button" data-unlock="${esc(u.username)}">Unlock</button>`
              : `<span class="muted-small">—</span>`;
            return `<tr>
              <td class="mono"><strong>${esc(u.username)}</strong></td>
              <td><span class="badge ${roleBadge}">${esc(u.role)}</span></td>
              <td>${statusHtml}</td>
              <td class="mono">${u.siteCount}</td>
              <td class="mono" style="color:${scoreColor(u.avgHealth)}"><strong>${u.avgHealth}/100</strong></td>
              <td><span class="badge ${u.siteAlerts > 0 ? "badge-danger" : "badge-muted"}">${u.siteAlerts}</span></td>
              <td>${actBtn}</td>
            </tr>`;
          }).join("")
        : `<tr><td colspan="7" class="muted-small">No registered accounts yet.</td></tr>`;
    }

    const actBody = $("admin-user-activity-tbody");
    const activities = s.userActivity || [];
    if (actBody) {
      actBody.innerHTML = activities.length
        ? activities.slice(0, 40).map(a => {
            const cls = a.action.includes("THREAT") || a.action.includes("FAIL") || a.action.includes("DENIED")
              ? "badge-danger"
              : a.action.includes("REGISTER") || a.action.includes("ADDED") || a.action.includes("LOGIN")
                ? "badge-ok"
                : "badge-info";
            return `<tr>
              <td class="mono">${esc(a.time)}</td>
              <td class="mono">${esc(a.username)}</td>
              <td><span class="badge ${cls}">${esc(a.action)}</span></td>
              <td class="muted-small"><strong>${esc(a.target)}</strong> ${a.detail ? "&bull; " + esc(a.detail) : ""}</td>
            </tr>`;
          }).join("")
        : `<tr><td colspan="4" class="muted-small">Waiting for live user actions (login, register, add/scan website, webhook ingest)...</td></tr>`;
    }

    const saList = s.siteAlerts || [];
    if ($("admin-site-alerts-summary")) {
      $("admin-site-alerts-summary").textContent = `${saList.length} website alert${saList.length === 1 ? "" : "s"}`;
    }
    const saBody = $("admin-site-alerts-tbody");
    if (saBody) {
      saBody.innerHTML = saList.length
        ? saList.slice(0, 40).map(al => `<tr>
            <td class="mono">${esc(al.time)}</td>
            <td class="mono">${esc(al.ownerUsername)}</td>
            <td><strong>${esc(al.siteName)}</strong></td>
            <td><span class="badge ${levelBadgeClass(al.level)}">${esc(al.level)}</span></td>
            <td>${esc(al.typeLabel)} (${al.riskScore})</td>
            <td class="muted-small"><span class="mono">${esc(al.subject)}</span> &rarr; ${esc(al.action)}</td>
            <td><button class="btn btn-sm btn-secondary" type="button" data-admin-inspect-site="${esc(al.siteId)}">Inspect</button></td>
          </tr>`).join("")
        : `<tr><td colspan="7" class="muted-small">No login threats detected across any user website yet.</td></tr>`;
    }
  }

  function renderWebsites(sites) {
    $("sites-count-badge").textContent = String(sites.length);
    const isAdmin = currentUser && currentUser.role === "ADMIN";
    document.querySelectorAll(".site-owner-col").forEach(el => el.classList.toggle("hidden", !isAdmin));

    if ($("user-kpi-sites")) {
      const avgHealth = sites.length
        ? Math.round(sites.reduce((acc, x) => acc + (x.healthScore || 0), 0) / sites.length)
        : 100;
      const activeMonitors = sites.filter(x => x.monitoringEnabled).length;
      const totalAlerts = sites.reduce((acc, x) => acc + ((x.stats && x.stats.alerts) || 0), 0);
      $("user-kpi-sites").textContent = String(sites.length);
      $("user-kpi-health").textContent = `${avgHealth}/100`;
      $("user-kpi-health").style.color = scoreColor(avgHealth);
      $("user-kpi-monitors").textContent = String(activeMonitors);
      $("user-kpi-alerts").textContent = String(totalAlerts);
    }

    const tbody = $("sites-tbody");
    if (!sites.length) {
      tbody.innerHTML = `<tr><td colspan="${isAdmin ? 8 : 7}" class="muted-small">No websites added yet. Enter a website URL above to start detecting threats!</td></tr>`;
      selectedSiteId = null;
      $("site-inspector").classList.add("hidden");
      renderSitesCharts([]);
      return;
    }

    if (!selectedSiteId || !sites.some(x => x.siteId === selectedSiteId)) {
      selectedSiteId = sites[0].siteId;
    }

    tbody.innerHTML = sites.map(site => {
      const statusBadge = site.reachability === "ONLINE"
        ? "badge-ok"
        : site.reachability === "UNREACHABLE" ? "badge-danger" : "badge-muted";
      const selectedCls = site.siteId === selectedSiteId ? "selected" : "";
      const ownerCell = isAdmin ? `<td class="mono">${esc(site.ownerUsername)}</td>` : "";
      return `<tr class="clickable-row ${selectedCls}" data-site-select="${esc(site.siteId)}">
        ${ownerCell}
        <td><strong>${esc(site.name)}</strong></td>
        <td class="mono">${esc(site.url)}</td>
        <td><span class="badge ${statusBadge}">${esc(site.reachability)}${site.httpStatus ? " (" + site.httpStatus + ")" : ""}</span></td>
        <td class="mono" style="color:${scoreColor(site.healthScore)}"><strong>${site.healthScore}/100</strong></td>
        <td><span class="badge ${site.monitoringEnabled ? "badge-ok" : "badge-muted"}">${site.monitoringEnabled ? "ON (60s)" : "PAUSED"}</span></td>
        <td>${(site.threatFeed || []).length}</td>
        <td class="btn-group">
          <button class="btn btn-sm btn-secondary" type="button" data-site-scan="${esc(site.siteId)}">Scan Now</button>
          <button class="btn btn-sm btn-ghost" type="button" data-site-toggle="${esc(site.siteId)}" data-next-enabled="${!site.monitoringEnabled}">
            ${site.monitoringEnabled ? "Pause" : "Resume"}
          </button>
          <button class="btn btn-sm btn-danger" type="button" data-site-delete="${esc(site.siteId)}">Remove</button>
        </td>
      </tr>`;
    }).join("");

    const activeSite = sites.find(x => x.siteId === selectedSiteId);
    if (activeSite) renderSiteInspector(activeSite);
    renderSitesCharts(sites);
  }

  function renderSiteInspector(site) {
    $("site-inspector").classList.remove("hidden");
    $("insp-site-title").textContent = `${site.name} — Threat Monitor`;
    const badge = $("insp-site-status");
    badge.textContent = site.reachability;
    badge.className = "badge " + (site.reachability === "ONLINE" ? "badge-ok" : site.reachability === "UNREACHABLE" ? "badge-danger" : "badge-muted");

    $("insp-site-meta").textContent =
      `URL: ${site.url}  •  Owner: ${site.ownerUsername}  •  Last Scan: ${site.lastCheckedTime}`
      + (site.latencyMs ? ` (${site.latencyMs} ms)` : "");
    $("insp-health").textContent = `${site.healthScore}/100`;
    $("insp-health").style.color = scoreColor(site.healthScore);
    $("insp-scan-score").textContent = `${site.scanScore}/100`;
    $("insp-alerts-count").textContent = String(site.stats.alerts);
    renderSiteInspectorChart(site);

    const findingsEl = $("insp-scan-findings");
    if (!site.scanFindings || !site.scanFindings.length) {
      findingsEl.innerHTML = `<li class="text-ok">All scanned security posture checks passed (HTTPS &amp; core headers present).</li>`;
    } else {
      findingsEl.innerHTML = site.scanFindings.map(f =>
        `<li><span class="badge ${levelBadgeClass(f.severity)}">${esc(f.severity)}</span> <strong>${esc(f.title)}</strong> — ${esc(f.detail)}</li>`
      ).join("");
    }

    const origin = window.location.origin;
    $("insp-agent-code").textContent =
`<script src="${origin}/cybershield-agent.js"
        data-site="${site.siteId}"
        data-key="${site.ingestKey}"
        data-auto="true"></script>`;

    $("insp-webhook-code").textContent =
`POST ${origin}/api/sites/ingest
Content-Type: application/json

{
  "siteId": "${site.siteId}",
  "ingestKey": "${site.ingestKey}",
  "username": "user@example.com",
  "ip": "203.0.113.45",
  "success": false
}`;

    const threatsBody = $("insp-threats-tbody");
    if (!site.threatFeed || !site.threatFeed.length) {
      threatsBody.innerHTML = `<tr><td colspan="4" class="muted-small">No threats detected yet. Continuous monitoring is active.</td></tr>`;
    } else {
      threatsBody.innerHTML = site.threatFeed.map(t => `<tr>
        <td class="mono">${esc(t.time)}</td>
        <td><span class="badge badge-info">${esc(t.source)}</span></td>
        <td><span class="badge ${levelBadgeClass(t.severity)}">${esc(t.severity)}</span></td>
        <td><strong>${esc(t.title)}</strong><div class="muted-small">${esc(t.detail)}</div></td>
      </tr>`).join("");
    }

    const evBody = $("insp-events-tbody");
    if (!site.events || !site.events.length) {
      evBody.innerHTML = `<tr><td colspan="4" class="muted-small">No login events recorded for this website yet.</td></tr>`;
    } else {
      evBody.innerHTML = site.events.map(e => `<tr>
        <td class="mono">${esc(e.time)}</td>
        <td class="mono">${esc(e.username)}</td>
        <td class="mono">${esc(e.ip)}</td>
        <td><span class="badge ${outcomeBadgeClass(e.outcome)}">${esc(e.outcome)}</span></td>
      </tr>`).join("");
    }
  }

  // ---------- Alerts ----------
  function renderAlerts(alerts) {
    renderAlertCharts(alerts);
    const filtered = alertFilter === "ALL" ? alerts : alerts.filter(a => a.level === alertFilter);
    const tbody = $("alerts-tbody");
    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted-small">No alerts matching filter. Run an attack from Attack Simulation.</td></tr>`;
      if (alerts.length === 0) {
        selectedAlertIdx = -1;
        $("alert-detail").className = "detail-box empty-state";
        $("alert-detail").textContent = "No alerts yet. Run an attack from Attack Simulation or click 'Simulate Full Assault'.";
      }
      return;
    }

    if (selectedAlertIdx < 0 || selectedAlertIdx >= filtered.length) {
      selectedAlertIdx = 0;
    }

    tbody.innerHTML = filtered.map((a, idx) => `
      <tr class="clickable-row ${idx === selectedAlertIdx ? "selected" : ""}" data-alert-idx="${idx}">
        <td class="mono">${esc(a.time)}</td>
        <td><span class="badge ${levelBadgeClass(a.level)}">${esc(a.level)}</span></td>
        <td>${esc(a.typeLabel)}</td>
        <td class="mono">${esc(a.subject)}</td>
        <td class="mono">${a.riskScore}</td>
        <td>${esc(a.action)}</td>
      </tr>
    `).join("");

    showAlertDetail(filtered[selectedAlertIdx]);
  }

  function showAlertDetail(a) {
    if (!a) return;
    const box = $("alert-detail");
    box.className = "detail-box";
    box.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <strong>${esc(a.typeLabel)}</strong>
        <span class="badge ${levelBadgeClass(a.level)}">${esc(a.level)} &bull; Risk ${a.riskScore}/100</span>
      </div>
      <div class="muted-small" style="margin-top:4px;">Subject: <span class="mono">${esc(a.subject)}</span> &bull; ${esc(a.time)}</div>
      <div class="detail-section">
        <h3>Why It Was Flagged</h3>
        <div>${esc(a.explanation)}</div>
      </div>
      <div class="detail-section">
        <h3>Automatic Response</h3>
        <div>${esc(a.action)}</div>
      </div>
      <div class="detail-section">
        <h3>Evidence Inside Sliding Window</h3>
        <ul class="evidence-list">
          ${a.evidence.map(ev => `<li>${esc(ev)}</li>`).join("")}
        </ul>
      </div>
    `;
  }

  // ---------- Replay ----------
  function syncReplayFromState(timeline) {
    if (replay.playing) return;
    replay.entries = timeline;
    const slider = $("replay-slider");
    slider.max = String(timeline.length);
    slider.value = String(timeline.length);
    replay.pos = timeline.length;
    renderReplayUpTo(replay.pos);
  }

  function renderReplayUpTo(count) {
    const tbody = $("replay-tbody");
    const entries = replay.entries;
    if (!entries || entries.length === 0) {
      $("replay-info").textContent = "No events yet.";
      tbody.innerHTML = `<tr><td colspan="4" class="muted-small">Run an attack or manual login to record timeline events.</td></tr>`;
      return;
    }

    const n = Math.max(0, Math.min(count, entries.length));
    $("replay-info").textContent = `Showing ${n} of ${entries.length} timeline events`;
    tbody.innerHTML = entries.slice(0, n).map(t => {
      let badgeCls = "badge-muted";
      if (t.kind === "LOGIN_OK") badgeCls = "badge-ok";
      else if (t.kind === "LOGIN_FAIL") badgeCls = "badge-warn";
      else if (t.kind === "LOGIN_REJECTED") badgeCls = "badge-danger";
      else if (t.kind === "ALERT") badgeCls = levelBadgeClass(t.level);
      else if (t.kind === "ACTION") badgeCls = "badge-info";

      return `<tr>
        <td class="mono">+${esc(t.offsetSec)}s</td>
        <td class="mono">${esc(t.time)}</td>
        <td><span class="badge ${badgeCls}">${esc(t.label)}</span></td>
        <td>${esc(t.text)}</td>
      </tr>`;
    }).join("");
  }

  function stopReplay() {
    replay.playing = false;
    clearInterval(replay.timerId);
    replay.timerId = null;
  }

  function startReplay() {
    stopReplay();
    replay.entries = latestState ? latestState.timeline : [];
    if (!replay.entries.length) {
      showToast("Nothing to replay yet — run an attack first.");
      return;
    }
    replay.pos = 0;
    replay.playing = true;
    const slider = $("replay-slider");
    slider.max = String(replay.entries.length);
    slider.value = "0";
    renderReplayUpTo(0);

    const speed = parseFloat($("replay-speed").value) || 1;
    const delay = Math.max(80, Math.round(600 / speed));
    replay.timerId = setInterval(() => {
      replay.pos++;
      if (replay.pos > replay.entries.length) {
        stopReplay();
        return;
      }
      slider.value = String(replay.pos);
      renderReplayUpTo(replay.pos);
    }, delay);
  }

  // ---------- Simulation ----------
  function renderSimTable() {
    const tbody = $("sim-tbody");
    if (sim.rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted-small">No simulation run yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = sim.rows.map(r => `<tr>
      <td class="mono">${r.num}</td>
      <td class="mono">${esc(r.username)}</td>
      <td class="mono">${esc(r.ip)}</td>
      <td><span class="badge ${outcomeBadgeClass(r.outcome)}">${esc(r.outcome)}</span></td>
      <td class="mono">${r.risk}</td>
      <td>${esc(r.note || "—")}</td>
    </tr>`).join("");
  }

  function stopSimulation(statusMsg) {
    clearTimeout(sim.timerId);
    sim.timerId = null;
    sim.running = false;
    $("sim-start-btn").disabled = false;
    $("sim-instant-btn").disabled = false;
    $("sim-scenario").disabled = false;
    $("sim-stop-btn").disabled = true;
    $("sim-running-badge").classList.add("hidden");
    $("sim-status").textContent = statusMsg;
  }

  async function stepSimulation() {
    if (!sim.running || sim.index >= sim.queue.length) {
      stopSimulation("Attack finished! Check Dashboard, Alerts, and Replay.");
      return;
    }
    const attempt = sim.queue[sim.index++];
    try {
      const res = await apiPost("/api/login", attempt);
      const note = (res.alerts || [])
        .map(a => `[${a.level}] ${a.typeLabel} -> ${a.action}`)
        .join("  |  ");
      sim.rows.push({
        num: sim.index,
        username: attempt.username,
        ip: attempt.ip,
        outcome: res.event.outcome,
        risk: res.risk,
        note
      });
      renderSimTable();
      const pct = Math.round((sim.index / sim.queue.length) * 100);
      $("sim-progress-fill").style.width = pct + "%";
      $("sim-status").textContent = `Running step ${sim.index} / ${sim.queue.length}...`;

      if (sim.index >= sim.queue.length) {
        stopSimulation("Attack finished! Check Dashboard, Alerts, and Replay.");
        refreshState();
      } else {
        const delay = parseInt($("sim-delay").value, 10) || 350;
        sim.timerId = setTimeout(stepSimulation, delay);
      }
    } catch (err) {
      stopSimulation("Simulation error: " + err.message);
    }
  }

  function startSimulation(scenarioId) {
    const sc = scenarios.find(x => x.id === scenarioId);
    if (!sc) return;
    stopSimulation("");
    sim.queue = sc.attempts.slice();
    sim.index = 0;
    sim.rows = [];
    sim.running = true;
    $("sim-start-btn").disabled = true;
    $("sim-instant-btn").disabled = true;
    $("sim-scenario").disabled = true;
    $("sim-stop-btn").disabled = false;
    $("sim-running-badge").classList.remove("hidden");
    $("sim-progress-fill").style.width = "0%";
    renderSimTable();
    stepSimulation();
  }

  async function runScenarioInstant(scenarioId) {
    try {
      const res = await apiPost("/api/simulate/instant", { scenario: scenarioId });
      sim.rows = (res.results || []).map((r, i) => ({
        num: i + 1,
        username: r.event.username,
        ip: r.event.ip,
        outcome: r.event.outcome,
        risk: r.risk,
        note: (r.alerts || []).map(a => `[${a.level}] ${a.typeLabel} -> ${a.action}`).join(" | ")
      }));
      $("sim-progress-fill").style.width = "100%";
      $("sim-status").textContent = `Instant run completed (${res.count} attempts).`;
      renderSimTable();
      showToast(`Executed ${scenarioId} (${res.count} attempts).`);
      await refreshState();
    } catch (err) {
      showToast("Error: " + err.message);
    }
  }

  // ---------- Admin & Demo Users ----------
  let adminInitialized = false;
  let twilioFormInitialized = false;

  function syncTwilioForm(tw) {
    if (!tw) return;
    $("twilio-sid").placeholder = tw.accountSidMasked
      ? `${tw.accountSidMasked} (leave blank to keep)`
      : "ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    $("twilio-token").placeholder = tw.hasAuthToken
      ? "•••••••• (saved — leave blank to keep)"
      : "Auth token";
    $("twilio-from").value = tw.fromNumber || "";
    $("twilio-to").value = tw.toNumber || "";
    $("twilio-min-level").value = tw.minLevel || "HIGH";
    $("twilio-enabled").checked = Boolean(tw.enabled);
  }

  function renderTwilio(tw) {
    if (!tw) return;
    if (!twilioFormInitialized) {
      twilioFormInitialized = true;
      syncTwilioForm(tw);
    }

    const badge = $("twilio-status-badge");
    const pill = $("twilio-pill-btn");
    if (!tw.enabled) {
      badge.textContent = "PAUSED";
      badge.className = "badge badge-warn";
      pill.textContent = "Twilio: PAUSED";
      pill.className = "pill pill-btn";
    } else if (tw.configured) {
      badge.textContent = `LIVE TWILIO (${tw.channel})`;
      badge.className = "badge badge-ok";
      pill.textContent = `Twilio: LIVE (${tw.channel})`;
      pill.className = "pill pill-btn pill-live";
    } else {
      badge.textContent = "SANDBOX PREVIEW";
      badge.className = "badge badge-info";
      pill.textContent = "Twilio: PREVIEW";
      pill.className = "pill pill-btn pill-live";
    }

    $("twilio-channel-label").textContent = `Mode: ${tw.mode || "PREVIEW"} • Channel: ${tw.channel || "SMS"}`;
    const feedEl = $("twilio-feed-list");
    if (!tw.history || tw.history.length === 0) {
      feedEl.innerHTML = `<div class="muted-small">No alerts dispatched yet. Click "Send Test Alert" or run an attack to see automatic SMS/WhatsApp dispatches here.</div>`;
    } else {
      feedEl.innerHTML = tw.history.map(r => {
        const stCls = r.status === "SENT" ? "badge-ok" : r.status === "SIMULATED" ? "badge-info" : "badge-danger";
        const lvlCls = r.level === "TEST" ? "badge-info" : levelBadgeClass(r.level);
        return `<div class="twilio-msg-card">
          <div class="twilio-msg-top">
            <div class="btn-group">
              <span class="badge ${lvlCls}">${esc(r.level)}</span>
              <span class="badge ${stCls}">${esc(r.status)}</span>
              <span class="mono muted-small">${esc(r.channel)} &rarr; ${esc(r.to)}</span>
            </div>
            <span class="mono muted-small">${esc(r.time)}</span>
          </div>
          <div class="twilio-msg-body">${esc(r.body || r.subject)}</div>
          <div class="muted-small" style="margin-top:5px;">${esc(r.detail)}</div>
        </div>`;
      }).join("");
    }
  }

  function renderAdmin(s) {
    // Demo users table + unlock dropdown (populate once or when needed)
    if (!adminInitialized) {
      adminInitialized = true;
      $("demo-users-tbody").innerHTML = s.demoUsers.map(u => `
        <tr>
          <td class="mono">${esc(u.username)}</td>
          <td class="mono">${esc(u.password)}</td>
          <td><button class="btn btn-sm btn-secondary" type="button" data-fill-user="${esc(u.username)}" data-fill-pass="${esc(u.password)}">Fill</button></td>
        </tr>
      `).join("");

      $("unlock-user-select").innerHTML = s.demoUsers
        .map(u => `<option value="${esc(u.username)}">${esc(u.username)}</option>`)
        .join("");
    }

    // Blocklist table
    const blBody = $("blocklist-tbody");
    if (s.blocklist.length === 0) {
      blBody.innerHTML = `<tr><td colspan="3" class="muted-small">Blocklist is empty.</td></tr>`;
    } else {
      const disabledAttr = currentUser && currentUser.role !== "ADMIN" ? "disabled" : "";
      blBody.innerHTML = s.blocklist.map(b => `<tr>
        <td class="mono">${esc(b.ip)}</td>
        <td>${esc(b.reason)}</td>
        <td><button class="btn btn-sm btn-secondary" type="button" data-unblock="${esc(b.ip)}" ${disabledAttr}>Unblock</button></td>
      </tr>`).join("");
    }

    // Config checkboxes
    $("cfg-autolock").checked = Boolean(s.config.autoLock);
    $("cfg-autoblock").checked = Boolean(s.config.autoBlock);
    $("cfg-demomode").checked = Boolean(s.config.demoMode);

    // Rules display
    const c = s.config;
    const rules = [
      ["Sliding Window", `${c.windowSec} seconds`],
      ["Brute-force Rule", `${c.bruteForceThreshold} failures / account`],
      ["IP Attack (Spray)", `${c.ipAttackThreshold} failures / IP`],
      ["Credential Stuffing", `${c.enumerationThreshold} distinct users / IP`],
      ["Distributed Attack", `${c.distributedIps}+ IPs & ${c.distributedFailures}+ failures`],
      ["Suspicious Success", `Login after ${c.suspiciousSuccessFailures}+ failures`],
      ["Account Lock Duration", `${c.lockDurationSec} seconds`]
    ];
    $("rules-grid").innerHTML = rules.map(([k, v]) => `
      <div class="rule-chip">
        <span>${esc(k)}</span>
        <strong>${esc(v)}</strong>
      </div>
    `).join("");

    renderTwilio(s.twilio);
    renderWebhook(s.webhook);
  }

  // ---------- Threat Investigation Center & CSV Export ----------
  function populateInvestigateSources(sites) {
    const sel = $("inv-source");
    if (!sel) return;
    const prev = sel.value || "ALL";
    const isAdmin = currentUser && currentUser.role === "ADMIN";
    let html = `<option value="ALL">All Sources</option>`;
    if (isAdmin) html += `<option value="GLOBAL">Global CyberShield Auth</option>`;
    for (const site of sites) {
      html += `<option value="${esc(site.siteId)}">${esc(site.name)}</option>`;
    }
    sel.innerHTML = html;
    if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
  }

  function investigateQueryString(includePivot) {
    const params = new URLSearchParams();
    const q = ($("inv-query") ? $("inv-query").value : "").trim();
    const source = $("inv-source") ? $("inv-source").value : "ALL";
    const level = $("inv-level") ? $("inv-level").value : "ALL";
    const outcome = $("inv-outcome") ? $("inv-outcome").value : "ALL";
    if (q) params.set("q", q);
    if (source && source !== "ALL") params.set("source", source);
    if (level && level !== "ALL") params.set("level", level);
    if (outcome && outcome !== "ALL") params.set("outcome", outcome);
    if (includePivot && invPivot) params.set("pivot", invPivot);
    return params.toString();
  }

  function downloadCsv(endpoint, query) {
    window.location.href = query ? `${endpoint}?${query}` : endpoint;
  }

  async function loadInvestigation() {
    try {
      const qs = investigateQueryString(true);
      const data = await apiGet(qs ? `/api/investigate?${qs}` : "/api/investigate");
      renderInvestigation(data);
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderInvestigation(data) {
    renderInvestigationCharts(data);
    const isAdmin = currentUser && currentUser.role === "ADMIN";
    const topIps = data.topIps || [];
    $("inv-top-ips-tbody").innerHTML = topIps.length
      ? topIps.map(r => `<tr>
          <td class="mono">${esc(r.ip)} ${r.blocked ? `<span class="badge badge-danger">BLOCKED</span>` : ""}</td>
          <td>${r.attempts}</td>
          <td>${r.failures + r.rejected}</td>
          <td class="muted-small">${esc((r.sources || []).join(", "))}</td>
          <td><button class="btn btn-sm btn-secondary" type="button" data-investigate-pivot="ip:${esc(r.ip)}">Investigate</button></td>
        </tr>`).join("")
      : `<tr><td colspan="5" class="muted-small">No IP activity in view.</td></tr>`;

    const topUsers = data.topUsers || [];
    $("inv-top-users-tbody").innerHTML = topUsers.length
      ? topUsers.map(r => `<tr>
          <td class="mono">${esc(r.username)}</td>
          <td>${r.attempts}</td>
          <td>${r.failures}</td>
          <td>${r.distinctIps}</td>
          <td><button class="btn btn-sm btn-secondary" type="button" data-investigate-pivot="user:${esc(r.username)}">Investigate</button></td>
        </tr>`).join("")
      : `<tr><td colspan="5" class="muted-small">No account activity in view.</td></tr>`;

    const alerts = data.alerts || [];
    $("inv-alerts-count").textContent = `${data.totalAlerts || 0} matched`;
    $("inv-alerts-tbody").innerHTML = alerts.length
      ? alerts.map(a => `<tr>
          <td class="mono">${esc(a.time)}</td>
          <td>${esc(a.sourceName)}</td>
          <td><span class="badge ${levelBadgeClass(a.level)}">${esc(a.level)}</span></td>
          <td class="mono">${esc(a.subject)}</td>
          <td class="muted-small"><strong>${esc(a.typeLabel)}</strong> — ${esc(a.explanation)}</td>
        </tr>`).join("")
      : `<tr><td colspan="5" class="muted-small">No matching alerts.</td></tr>`;

    const events = data.events || [];
    $("inv-events-count").textContent = `${data.totalEvents || 0} matched`;
    $("inv-events-tbody").innerHTML = events.length
      ? events.map(ev => `<tr>
          <td class="mono">${esc(ev.time)}</td>
          <td>${esc(ev.sourceName)}</td>
          <td class="mono"><button class="link-btn" type="button" data-investigate-pivot="user:${esc(ev.username)}">${esc(ev.username)}</button></td>
          <td class="mono"><button class="link-btn" type="button" data-investigate-pivot="ip:${esc(ev.ip)}">${esc(ev.ip)}</button></td>
          <td><span class="badge ${outcomeBadgeClass(ev.outcome)}">${esc(ev.outcome)}</span></td>
        </tr>`).join("")
      : `<tr><td colspan="5" class="muted-small">No matching login events.</td></tr>`;

    const d = data.dossier;
    const card = $("inv-dossier-card");
    if (!d) {
      card.classList.add("hidden");
      return;
    }
    card.classList.remove("hidden");
    const isIpDossier = (d.kind || "").toUpperCase() === "IP";
    $("inv-dossier-title").textContent = `${isIpDossier ? "IP" : "Account"} Dossier: ${d.entity}`;
    const peerLabel = isIpDossier ? "Targeted Usernames" : "Source IPs";
    $("inv-dossier-meta").textContent = `Sources: ${(d.sources || []).join(", ") || "none"} · ${peerLabel}: ${(d.peers || []).join(", ") || "none"}`;
    $("dos-attempts").textContent = d.attempts;
    $("dos-failures").textContent = d.failures;
    $("dos-rejected").textContent = d.rejected;

    let actionsHtml = `<button id="dos-clear-btn" class="btn btn-sm btn-ghost" type="button">Close Dossier</button>`;
    if (isAdmin && isIpDossier) {
      actionsHtml = (d.blocked
        ? `<button class="btn btn-sm btn-secondary" type="button" data-unblock="${esc(d.entity)}">Unblock IP</button>`
        : `<button class="btn btn-sm btn-danger" type="button" data-block="${esc(d.entity)}">Block IP</button>`) + actionsHtml;
    } else if (isAdmin && (d.kind || "").toUpperCase() === "USER") {
      actionsHtml = `<button class="btn btn-sm btn-secondary" type="button" data-unlock="${esc(d.entity)}">Unlock Account</button>` + actionsHtml;
    }
    $("inv-dossier-actions").innerHTML = actionsHtml;
    $("dos-clear-btn").addEventListener("click", () => {
      invPivot = "";
      loadInvestigation();
    });

    $("dos-alerts-tbody").innerHTML = (d.alerts && d.alerts.length)
      ? d.alerts.map(a => `<tr>
          <td class="mono">${esc(a.time)}</td>
          <td>${esc(a.sourceName)}</td>
          <td><span class="badge ${levelBadgeClass(a.level)}">${esc(a.level)}</span></td>
          <td class="muted-small"><strong>${esc(a.typeLabel)}</strong> (${esc(a.action)})</td>
        </tr>`).join("")
      : `<tr><td colspan="4" class="muted-small">No correlated alerts.</td></tr>`;

    $("dos-events-tbody").innerHTML = (d.events && d.events.length)
      ? d.events.map(ev => `<tr>
          <td class="mono">${esc(ev.time)}</td>
          <td>${esc(ev.sourceName)}</td>
          <td class="mono">${esc(isIpDossier ? ev.username : ev.ip)}</td>
          <td><span class="badge ${outcomeBadgeClass(ev.outcome)}">${esc(ev.outcome)}</span></td>
        </tr>`).join("")
      : `<tr><td colspan="4" class="muted-small">No recent events.</td></tr>`;
  }

  function renderWebhook(wh) {
    if (!wh) return;
    if (!webhookFormInitialized) {
      webhookFormInitialized = true;
      $("webhook-url").value = wh.url || "";
      $("webhook-min-level").value = wh.minLevel || "MEDIUM";
      $("webhook-enabled").checked = Boolean(wh.enabled);
    }
    const badge = $("webhook-status-badge");
    if (wh.configured && wh.enabled) {
      badge.textContent = "ACTIVE";
      badge.className = "badge badge-ok";
    } else if (wh.configured) {
      badge.textContent = "PAUSED";
      badge.className = "badge badge-warn";
    } else {
      badge.textContent = "OFF";
      badge.className = "badge badge-muted";
    }
    const body = $("webhook-history-tbody");
    if (!wh.history || !wh.history.length) {
      body.innerHTML = `<tr><td colspan="5" class="muted-small">No outbound webhook deliveries yet.</td></tr>`;
    } else {
      body.innerHTML = wh.history.map(r => `<tr>
        <td class="mono">${esc(r.time)}</td>
        <td><span class="badge ${r.level === "TEST" ? "badge-info" : levelBadgeClass(r.level)}">${esc(r.level)}</span></td>
        <td>${esc(r.subject)}</td>
        <td><span class="badge ${r.status === "SENT" ? "badge-ok" : "badge-danger"}">${esc(r.status)}</span></td>
        <td class="mono">${esc(r.detail)}</td>
      </tr>`).join("");
    }
  }

  // ---------- Event Wiring ----------
  function initActions() {
    // Quick topbar actions (Admin SOC)
    onEl("quick-assault-btn", "click", () => runScenarioInstant("FULL_ASSAULT"));
    onEl("quick-reset-btn", "click", async () => {
      try {
        stopSimulation("System reset.");
        await apiPost("/api/admin/reset");
        sim.rows = [];
        renderSimTable();
        if ($("sim-progress-fill")) $("sim-progress-fill").style.width = "0%";
        showToast("System reset complete.");
        await refreshState();
      } catch (err) {
        showToast(err.message);
      }
    });

    // Delegated clicks for unlock / block / unblock / alert select / fill login
    document.addEventListener("click", async (e) => {
      try {
        const unlockUser = e.target.closest("[data-unlock]");
        if (unlockUser) {
          const res = await apiPost("/api/admin/unlock", { username: unlockUser.dataset.unlock });
          showToast(res.message);
          await refreshState();
          if ($("tab-investigate").classList.contains("active")) await loadInvestigation();
          return;
        }

        const blockIp = e.target.closest("[data-block]");
        if (blockIp) {
          const res = await apiPost("/api/admin/block", { ip: blockIp.dataset.block, reason: "Blocked from dashboard" });
          showToast(res.message);
          await refreshState();
          if ($("tab-investigate").classList.contains("active")) await loadInvestigation();
          return;
        }

        const unblockIp = e.target.closest("[data-unblock]");
        if (unblockIp) {
          const res = await apiPost("/api/admin/unblock", { ip: unblockIp.dataset.unblock });
          showToast(res.message);
          await refreshState();
          if ($("tab-investigate").classList.contains("active")) await loadInvestigation();
          return;
        }

        const pivotBtn = e.target.closest("[data-investigate-pivot]");
        if (pivotBtn) {
          invPivot = pivotBtn.dataset.investigatePivot;
          activateTab("investigate");
          await loadInvestigation();
          return;
        }

        const adminInspect = e.target.closest("[data-admin-inspect-site]");
        if (adminInspect) {
          selectedSiteId = adminInspect.dataset.adminInspectSite;
          activateTab("websites");
          if (latestState) renderWebsites(latestState.sites || []);
          return;
        }

        const scanBtn = e.target.closest("[data-site-scan]");
        if (scanBtn) {
          showToast("Scanning website...");
          const res = await apiPost("/api/sites/scan", { siteId: scanBtn.dataset.siteScan });
          showToast(res.message);
          await refreshState();
          return;
        }

        const toggleBtn = e.target.closest("[data-site-toggle]");
        if (toggleBtn) {
          const enabled = toggleBtn.dataset.nextEnabled === "true";
          const res = await apiPost("/api/sites/toggle", { siteId: toggleBtn.dataset.siteToggle, enabled });
          showToast(res.message);
          await refreshState();
          return;
        }

        const delBtn = e.target.closest("[data-site-delete]");
        if (delBtn) {
          if (!confirm("Remove this website from monitoring?")) return;
          const res = await apiPost("/api/sites/delete", { siteId: delBtn.dataset.siteDelete });
          showToast(res.message);
          await refreshState();
          return;
        }

        const siteRow = e.target.closest("[data-site-select]");
        if (siteRow && latestState) {
          selectedSiteId = siteRow.dataset.siteSelect;
          renderWebsites(latestState.sites || []);
          return;
        }
      } catch (err) {
        showToast(err.message);
        return;
      }

      const alertRow = e.target.closest("[data-alert-idx]");
      if (alertRow && latestState) {
        selectedAlertIdx = parseInt(alertRow.dataset.alertIdx, 10);
        renderAlerts(latestState.alerts);
        return;
      }

      const fillBtn = e.target.closest("[data-fill-user]");
      if (fillBtn) {
        $("login-user").value = fillBtn.dataset.fillUser;
        $("login-pass").value = fillBtn.dataset.fillPass;
        showToast(`Filled credentials for '${fillBtn.dataset.fillUser}'`);
      }
    });

    // Add website form
    $("add-site-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("site-form-feedback").textContent = "Adding & scanning website...";
      try {
        const res = await apiPost("/api/sites/add", {
          name: $("site-name-input").value.trim(),
          url: $("site-url-input").value.trim(),
          alertPhone: $("site-phone-input").value.trim()
        });
        $("site-name-input").value = "";
        $("site-url-input").value = "";
        $("site-phone-input").value = "";
        if (res.site) selectedSiteId = res.site.siteId;
        $("site-form-feedback").textContent = res.message;
        showToast(res.message);
        await refreshState();
      } catch (err) {
        $("site-form-feedback").textContent = err.message;
        showToast(err.message);
      }
    });

    // Test attack on selected website
    $("site-sim-btn").addEventListener("click", async () => {
      if (!selectedSiteId) return;
      try {
        const res = await apiPost("/api/sites/simulate", {
          siteId: selectedSiteId,
          scenario: $("site-sim-scenario").value
        });
        showToast(res.message);
        await refreshState();
      } catch (err) {
        showToast(err.message);
      }
    });

    // Copy JS agent / JSON webhook & 1-click live webhook ping
    $("copy-agent-btn").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("insp-agent-code").textContent);
        showToast("Copied 1-line script tag!");
      } catch {
        showToast("Copy failed — select and copy manually.");
      }
    });
    $("copy-webhook-btn").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("insp-webhook-code").textContent);
        showToast("Copied webhook JSON!");
      } catch {
        showToast("Copy failed — select and copy manually.");
      }
    });
    $("site-webhook-ping-btn").addEventListener("click", async () => {
      if (!selectedSiteId) return;
      try {
        const res = await apiPost("/api/sites/webhook-test", {
          siteId: selectedSiteId,
          username: "live-visitor",
          success: false
        });
        showToast(`Webhook ingested (${res.event.outcome}, risk ${res.risk}/100)`);
      } catch (err) {
        showToast(err.message);
      }
    });

    // Alert level filters
    onEl("alert-filters", "click", (e) => {
      const btn = e.target.closest(".filter-btn");
      if (!btn) return;
      alertFilter = btn.dataset.level;
      selectedAlertIdx = 0;
      document.querySelectorAll(".filter-btn").forEach(b => b.classList.toggle("active", b === btn));
      if (latestState) renderAlerts(latestState.alerts);
    });

    // Simulation controls
    onEl("sim-delay", "input", (e) => {
      if ($("sim-delay-val")) $("sim-delay-val").textContent = `${e.target.value} ms`;
    });
    onEl("sim-start-btn", "click", () => startSimulation($("sim-scenario").value));
    onEl("sim-stop-btn", "click", () => stopSimulation("Stopped by user."));
    onEl("sim-instant-btn", "click", () => runScenarioInstant($("sim-scenario").value));

    // Replay controls
    onEl("replay-start-btn", "click", startReplay);
    onEl("replay-pause-btn", "click", stopReplay);
    onEl("replay-all-btn", "click", () => {
      stopReplay();
      if (latestState) syncReplayFromState(latestState.timeline);
    });
    onEl("replay-slider", "input", (e) => {
      stopReplay();
      replay.pos = parseInt(e.target.value, 10) || 0;
      renderReplayUpTo(replay.pos);
    });

    // Manual login form
    onEl("login-ip-preset", "change", (e) => {
      if (e.target.value && $("login-ip")) $("login-ip").value = e.target.value;
    });
    onEl("login-form", "submit", async (e) => {
      e.preventDefault();
      const payload = {
        username: $("login-user").value.trim(),
        password: $("login-pass").value,
        ip: $("login-ip").value.trim()
      };
      try {
        const res = await apiPost("/api/login", payload);
        $("login-pass").value = "";
        const ok = res.event.outcome === "SUCCESS";
        const box = $("login-result-box");
        box.className = "detail-box";
        const alertsHtml = (res.alerts && res.alerts.length)
          ? res.alerts.map(a => `
              <div class="detail-section">
                <h3>Alert Triggered: [${esc(a.level)}] ${esc(a.typeLabel)}</h3>
                <div><strong>Why:</strong> ${esc(a.explanation)}</div>
                <div><strong>Action:</strong> ${esc(a.action)}</div>
              </div>`).join("")
          : `<div class="detail-section"><span class="muted-small">No threat rule fired on this attempt.</span></div>`;

        box.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong class="${ok ? "text-ok" : "text-danger"}">${esc(res.message)}</strong>
            <span class="badge ${outcomeBadgeClass(res.event.outcome)}">${esc(res.event.outcome)}</span>
          </div>
          <div class="muted-small" style="margin-top:6px;">
            Current Risk Score (user/IP): <strong class="mono">${res.risk} / 100</strong>
          </div>
          ${alertsHtml}
        `;
        await refreshState();
      } catch (err) {
        const box = $("login-result-box");
        box.className = "detail-box";
        box.innerHTML = `<strong class="text-danger">${esc(err.message)}</strong>`;
      }
    });

    // Admin block IP form
    onEl("block-ip-form", "submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPost("/api/admin/block", {
          ip: $("block-ip-input").value.trim(),
          reason: $("block-reason-input").value.trim()
        });
        $("admin-feedback").textContent = res.message;
        $("block-ip-input").value = "";
        $("block-reason-input").value = "";
        await refreshState();
      } catch (err) {
        $("admin-feedback").textContent = err.message;
      }
    });

    // Admin unlock button
    onEl("unlock-user-btn", "click", async () => {
      try {
        const username = $("unlock-user-select").value;
        const res = await apiPost("/api/admin/unlock", { username });
        $("admin-feedback").textContent = res.message;
        await refreshState();
      } catch (err) {
        $("admin-feedback").textContent = err.message;
        showToast(err.message);
      }
    });

    // Config checkboxes
    onEl("cfg-autolock", "change", async (e) => {
      try {
        await apiPost("/api/admin/config", { autoLock: e.target.checked });
        showToast(`Auto-lock ${e.target.checked ? "enabled" : "disabled"}.`);
      } catch (err) {
        e.target.checked = !e.target.checked;
        showToast(err.message);
      }
    });
    onEl("cfg-autoblock", "change", async (e) => {
      try {
        await apiPost("/api/admin/config", { autoBlock: e.target.checked });
        showToast(`Auto-block ${e.target.checked ? "enabled" : "disabled"}.`);
      } catch (err) {
        e.target.checked = !e.target.checked;
        showToast(err.message);
      }
    });
    onEl("cfg-demomode", "change", async (e) => {
      try {
        const res = await apiPost("/api/admin/config", { demoMode: e.target.checked });
        demoModeEnabled = Boolean(res.demoMode);
        applyDemoModeUi();
        showToast(demoModeEnabled ? "Optional Demo Mode enabled." : "Switched to Real-World Mode.");
      } catch (err) {
        e.target.checked = !e.target.checked;
        showToast(err.message);
      }
    });
    onEl("demo-mode-pill", "click", async () => {
      try {
        const next = !demoModeEnabled;
        const res = await apiPost("/api/admin/config", { demoMode: next });
        demoModeEnabled = Boolean(res.demoMode);
        applyDemoModeUi();
        if (!demoModeEnabled) {
          const activeTab = document.querySelector(".tab.active");
          if (activeTab && activeTab.dataset.demoOnly === "true") activateTab("dashboard");
        }
        showToast(demoModeEnabled ? "Demo Mode ON (Presentation tools visible)." : "Real-World Mode ON.");
        await refreshState();
      } catch (err) {
        showToast(err.message);
      }
    });

    // Reset button in Admin tab
    onEl("admin-reset-btn", "click", async () => {
      if (!confirm("Clear all logs, alerts, locks and the IP blocklist?")) return;
      try {
        stopSimulation("System reset.");
        await apiPost("/api/admin/reset");
        sim.rows = [];
        renderSimTable();
        if ($("sim-progress-fill")) $("sim-progress-fill").style.width = "0%";
        $("admin-feedback").textContent = "System reset complete.";
        await refreshState();
      } catch (err) {
        $("admin-feedback").textContent = err.message;
        showToast(err.message);
      }
    });

    // Topbar Twilio pill jumps to Admin & Rules
    onEl("twilio-pill-btn", "click", () => {
      activateTab("admin");
    });

    // Twilio config form
    onEl("twilio-form", "submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPost("/api/admin/twilio/config", {
          accountSid: $("twilio-sid").value.trim(),
          authToken: $("twilio-token").value.trim(),
          fromNumber: $("twilio-from").value.trim(),
          toNumber: $("twilio-to").value.trim(),
          minLevel: $("twilio-min-level").value,
          enabled: $("twilio-enabled").checked
        });
        $("twilio-sid").value = "";
        $("twilio-token").value = "";
        twilioFormInitialized = false;
        $("twilio-feedback").textContent = res.message;
        showToast(res.message);
        await refreshState();
      } catch (err) {
        $("twilio-feedback").textContent = err.message;
      }
    });

    // Twilio test alert button
    onEl("twilio-test-btn", "click", async () => {
      $("twilio-feedback").textContent = "Sending test alert via Twilio...";
      try {
        const res = await apiPost("/api/admin/twilio/test");
        $("twilio-feedback").textContent = res.message;
        showToast(res.message);
        await refreshState();
      } catch (err) {
        $("twilio-feedback").textContent = err.message;
        showToast(err.message);
        await refreshState();
      }
    });

    // Outbound webhook config & test
    onEl("webhook-form", "submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPost("/api/admin/webhook/config", {
          webhookUrl: $("webhook-url").value.trim(),
          minLevel: $("webhook-min-level").value,
          enabled: $("webhook-enabled").checked
        });
        webhookFormInitialized = false;
        $("webhook-feedback").textContent = res.message;
        showToast(res.message);
        await refreshState();
      } catch (err) {
        $("webhook-feedback").textContent = err.message;
      }
    });
    onEl("webhook-test-btn", "click", async () => {
      $("webhook-feedback").textContent = "Sending test webhook...";
      try {
        const res = await apiPost("/api/admin/webhook/test");
        $("webhook-feedback").textContent = res.message;
        showToast(res.message);
        await refreshState();
      } catch (err) {
        $("webhook-feedback").textContent = err.message;
        showToast(err.message);
        await refreshState();
      }
    });

    // User password update
    onEl("user-pw-form", "submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPost("/api/auth/password", {
          currentPassword: $("pw-current").value,
          newPassword: $("pw-new").value
        });
        $("pw-current").value = "";
        $("pw-new").value = "";
        if ($("pw-feedback")) $("pw-feedback").textContent = res.message;
        showToast(res.message);
      } catch (err) {
        if ($("pw-feedback")) $("pw-feedback").textContent = err.message;
        showToast(err.message);
      }
    });

    // Threat Investigation Center & CSV Export
    onEl("inv-search-form", "submit", async (e) => {
      e.preventDefault();
      await loadInvestigation();
    });
    onEl("inv-clear-btn", "click", async () => {
      $("inv-query").value = "";
      $("inv-source").value = "ALL";
      $("inv-level").value = "ALL";
      $("inv-outcome").value = "ALL";
      invPivot = "";
      await loadInvestigation();
    });
    onEl("dash-export-events-btn", "click", () => downloadCsv("/api/export/events.csv", ""));
    onEl("alerts-export-csv-btn", "click", () => {
      const q = alertFilter && alertFilter !== "ALL" ? `level=${encodeURIComponent(alertFilter)}` : "";
      downloadCsv("/api/export/alerts.csv", q);
    });
    onEl("inv-export-events-btn", "click", () => downloadCsv("/api/export/events.csv", investigateQueryString(false)));
    onEl("inv-export-alerts-btn", "click", () => downloadCsv("/api/export/alerts.csv", investigateQueryString(false)));
  }

  // ---------- Auth Screen Matrix Rain ----------
  let authMatrixRaf = null;
  let authStripTimer = null;
  const authStripMessages = [
    "[DSA] SlidingWindow(60s) armed • PBKDF2 210k active",
    "[GUARD] 5-attempt brute-force lockout protection enabled",
    "[SSRF] DNS & private-range filter guarding all scan targets",
    "[VERIFY] Constant-time MessageDigest.isEqual check online"
  ];

  function startAuthMatrix() {
    if (PORTAL_MODE === "USER") return;
    const canvas = $("auth-matrix-canvas");
    if (!canvas || authMatrixRaf !== null) return;
    const ctx = canvas.getContext("2d");
    const glyphs = "01アイウエオカキクケコサシスセソタチツ0123456789ABCDEF#$%<>[]O(1)SHA256";
    const fontSize = 15;
    let drops = [];

    function sizeCanvas() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
      const cols = Math.ceil(canvas.width / fontSize);
      drops = Array.from({ length: cols }, () => Math.random() * -35);
    }
    sizeCanvas();
    window.addEventListener("resize", sizeCanvas);
    canvas._resizeHandler = sizeCanvas;

    function tick() {
      ctx.fillStyle = "rgba(2, 6, 4, 0.085)";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = `bold ${fontSize}px Consolas, monospace`;
      for (let i = 0; i < drops.length; i++) {
        const ch = glyphs.charAt(Math.floor(Math.random() * glyphs.length));
        ctx.fillStyle = Math.random() > 0.9 ? "#b8ffd6" : "#00ff66";
        ctx.fillText(ch, i * fontSize, drops[i] * fontSize);
        if (drops[i] * fontSize > canvas.height && Math.random() > 0.972) drops[i] = 0;
        else drops[i] += 0.65;
      }
      authMatrixRaf = requestAnimationFrame(tick);
    }
    authMatrixRaf = requestAnimationFrame(tick);

    const strip = $("auth-live-strip");
    if (strip && !authStripTimer) {
      let idx = 0;
      authStripTimer = setInterval(() => {
        idx = (idx + 1) % authStripMessages.length;
        strip.textContent = authStripMessages[idx];
      }, 2600);
    }
  }

  function stopAuthMatrix() {
    if (authMatrixRaf !== null) {
      cancelAnimationFrame(authMatrixRaf);
      authMatrixRaf = null;
    }
    if (authStripTimer) {
      clearInterval(authStripTimer);
      authStripTimer = null;
    }
    const canvas = $("auth-matrix-canvas");
    if (canvas && canvas._resizeHandler) {
      window.removeEventListener("resize", canvas._resizeHandler);
      delete canvas._resizeHandler;
    }
  }

  // ---------- Auth Screen ----------
  function setAuthMode(mode) {
    authMode = mode;
    if ($("auth-tab-login")) $("auth-tab-login").classList.toggle("active", mode === "login");
    if ($("auth-tab-register")) $("auth-tab-register").classList.toggle("active", mode === "register");
    if ($("auth-submit-btn")) {
      if (PORTAL_MODE === "ADMIN") {
        $("auth-submit-btn").textContent = "UNLOCK ADMIN SOC \u2192";
      } else {
        $("auth-submit-btn").textContent = mode === "login" ? "OPEN USER DASHBOARD \u2192" : "CREATE USER ACCOUNT \u2192";
      }
    }
    if ($("auth-password")) $("auth-password").autocomplete = mode === "login" ? "current-password" : "new-password";
    if ($("auth-error")) $("auth-error").classList.add("hidden");
  }

  function showAuthError(msg) {
    const el = $("auth-error");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function activateTab(tabName) {
    document.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t.dataset.tab === tabName));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === "tab-" + tabName));
    requestAnimationFrame(redrawVisibleCharts);
  }

  function applyRoleUi(user) {
    currentUser = user;
    $("user-pill").textContent = `${user.username} · ${user.role}`;
    const isAdmin = user.role === "ADMIN";

    document.querySelectorAll("[data-admin-only='true']").forEach(el => {
      el.classList.toggle("hidden", !isAdmin);
    });
    applyDemoModeUi();
    $("websites-tab-label").textContent = isAdmin ? "All User Websites" : "My Websites";
    $("sites-portal-title").textContent = isAdmin
      ? "Monitored Websites Across All Users"
      : "Add Your Website for Threat Detection";
    $("sites-list-title").textContent = isAdmin
      ? "All Users' Monitored Websites"
      : "Your Monitored Websites";

    activateTab(isAdmin && PORTAL_MODE === "ADMIN" ? "dashboard" : "websites");

    const setDisabled = (id, dis) => { const el = $(id); if (el) el.disabled = dis; };
    setDisabled("quick-reset-btn", !isAdmin);
    if ($("quick-reset-btn")) $("quick-reset-btn").title = isAdmin ? "Reset system" : "Admin role required";
    if ($("analyst-readonly-banner")) $("analyst-readonly-banner").classList.toggle("hidden", isAdmin);
    setDisabled("unlock-user-btn", !isAdmin);
    setDisabled("cfg-autolock", !isAdmin);
    setDisabled("cfg-autoblock", !isAdmin);
    setDisabled("admin-reset-btn", !isAdmin);
    setDisabled("twilio-test-btn", !isAdmin);
    setDisabled("webhook-test-btn", !isAdmin);
    ["#block-ip-form", "#twilio-form", "#webhook-form"].forEach(sel => {
      const btn = document.querySelector(`${sel} button[type='submit']`);
      if (btn) btn.disabled = !isAdmin;
    });
  }

  function disconnectSse() {
    if (sseSource) {
      sseSource.close();
      sseSource = null;
    }
    sseConnected = false;
  }

  function connectSse() {
    disconnectSse();
    if (typeof EventSource === "undefined") return;
    sseSource = new EventSource("/api/stream");
    sseSource.addEventListener("state", (e) => {
      sseConnected = true;
      const pill = $("conn-pill");
      pill.className = "pill pill-live";
      pill.innerHTML = `<span class="dot"></span> LIVE · SSE`;
      try {
        renderState(JSON.parse(e.data));
      } catch {
        // ignore malformed frame
      }
    });
    sseSource.onerror = () => {
      sseConnected = false;
    };
  }

  function exitToLogin(msg) {
    disconnectSse();
    clearInterval(pollTimerId);
    pollTimerId = null;
    stopSimulation("Signed out.");
    stopReplay();
    currentUser = null;
    latestState = null;
    adminInitialized = false;
    twilioFormInitialized = false;
    webhookFormInitialized = false;
    invPivot = "";
    latestInvData = null;
    document.body.classList.remove("dashboard-active");
    $("app-shell").classList.add("hidden");
    $("auth-screen").classList.remove("hidden");
    startAuthMatrix();
    if (msg) showAuthError(msg);
  }

  async function enterDashboard(user) {
    // Strict portal separation: never show Admin SOC to USER, and never dump ADMIN into User Dashboard
    if (PORTAL_MODE === "ADMIN" && user.role !== "ADMIN") {
      exitToLogin(`Access denied: '${user.username}' is a USER account. Use the User Portal (/index.html) or sign in with an ADMIN account.`);
      return;
    }
    if (PORTAL_MODE === "USER" && user.role === "ADMIN") {
      exitToLogin(`Administrator '${user.username}' must sign in at the Admin SOC Portal (/admin.html).`);
      return;
    }

    document.body.classList.add("dashboard-active");
    startAuthMatrix();
    applyRoleUi(user);
    $("auth-screen").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    $("auth-error").classList.add("hidden");
    try {
      scenarios = await apiGet("/api/scenarios");
      const opts = scenarios.map(s => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join("");
      if ($("sim-scenario")) $("sim-scenario").innerHTML = opts;
      if ($("site-sim-scenario")) $("site-sim-scenario").innerHTML = opts;
    } catch {
      showToast("Failed to load attack scenarios.");
    }
    await refreshState();
    connectSse();
    clearInterval(pollTimerId);
    pollTimerId = setInterval(() => {
      if (!sseConnected) refreshState();
    }, POLL_MS);
  }

  function initAuthUi() {
    onEl("auth-tab-login", "click", () => setAuthMode("login"));
    onEl("auth-tab-register", "click", () => setAuthMode("register"));

    document.querySelectorAll("[data-demo-auth]").forEach(btn => {
      btn.addEventListener("click", () => {
        setAuthMode("login");
        $("auth-username").value = btn.dataset.demoAuth;
        $("auth-password").value = btn.dataset.demoPass;
      });
    });

    $("auth-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("auth-error").classList.add("hidden");
      const username = $("auth-username").value.trim();
      const password = $("auth-password").value;
      const endpoint = (PORTAL_MODE !== "ADMIN" && authMode === "register") ? "/api/auth/register" : "/api/auth/login";
      try {
        const res = await apiPost(endpoint, { username, password, portal: PORTAL_MODE });
        $("auth-password").value = "";
        showToast(res.message || "Signed in.");
        await enterDashboard(res.user);
      } catch (err) {
        showAuthError(err.message);
      }
    });

    $("logout-btn").addEventListener("click", async () => {
      try {
        await apiPost("/api/auth/logout");
      } catch {
        // ignore
      }
      exitToLogin("");
    });
  }

  // ---------- Polling ----------
  async function refreshState() {
    try {
      const state = await apiGet("/api/state");
      const pill = $("conn-pill");
      pill.className = "pill pill-live";
      pill.innerHTML = sseConnected ? `<span class="dot"></span> LIVE · SSE` : `<span class="dot"></span> LIVE`;
      renderState(state);
    } catch {
      if (!currentUser) return;
      const pill = $("conn-pill");
      pill.className = "pill pill-off";
      pill.innerHTML = `<span class="dot"></span> OFFLINE`;
    }
  }

  async function boot() {
    initTabs();
    initActions();
    initAuthUi();
    startAuthMatrix();
    try {
      const me = await fetch("/api/auth/me", { cache: "no-store" }).then(r => r.json());
      demoModeEnabled = Boolean(me && me.demoMode);
      applyDemoModeUi();
      if (me && me.authenticated && me.user) {
        await enterDashboard(me.user);
        return;
      }
    } catch {
      // show login screen
    }
    exitToLogin("");
  }

  window.addEventListener("resize", () => requestAnimationFrame(redrawVisibleCharts));
  boot();
})();
