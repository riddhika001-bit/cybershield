(() => {
  const $ = id => document.getElementById(id);

  // ---------- 1. Matrix Falling Green Code Background ----------
  const matrixCanvas = $("matrix-canvas");
  const mCtx = matrixCanvas.getContext("2d");
  const glyphs = "01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホ0123456789ABCDEF#$%*<>[]{}=/\\O(1)SHA256";
  const fontSize = 15;
  let columns = 0;
  let drops = [];
  let scrollBoost = 0;

  function resizeMatrix() {
    matrixCanvas.width = window.innerWidth;
    matrixCanvas.height = window.innerHeight;
    columns = Math.ceil(matrixCanvas.width / fontSize);
    drops = Array.from({ length: columns }, () => Math.random() * -40);
  }
  resizeMatrix();
  window.addEventListener("resize", resizeMatrix);

  function stepMatrix() {
    mCtx.fillStyle = "rgba(2, 6, 4, 0.085)";
    mCtx.fillRect(0, 0, matrixCanvas.width, matrixCanvas.height);
    mCtx.font = `bold ${fontSize}px Consolas, monospace`;

    const stepSpeed = 1 + scrollBoost * 2.2;
    scrollBoost *= 0.92;

    for (let i = 0; i < drops.length; i++) {
      const ch = glyphs.charAt(Math.floor(Math.random() * glyphs.length));
      const x = i * fontSize;
      const y = drops[i] * fontSize;

      // Bright white-green phosphor tip + glowing green trail
      mCtx.fillStyle = Math.random() > 0.9 ? "#b8ffd6" : "#00ff66";
      mCtx.fillText(ch, x, y);

      if (y > matrixCanvas.height && Math.random() > 0.972) {
        drops[i] = 0;
      } else {
        drops[i] += 0.68 * stepSpeed;
      }
    }
    requestAnimationFrame(stepMatrix);
  }
  requestAnimationFrame(stepMatrix);

  // ---------- 2. Live Hacker Terminal Feed ----------
  const termLines = [
    ["tline-ok",   "[BOOT] CyberShield Java 21 HttpServer listening on :8080"],
    ["tline-dim",  "[DSA]  SlidingWindow(60_000ms) ArrayDeque initialized (O(1) amortized)"],
    ["tline-ok",   "[AUTH] PBKDF2WithHmacSHA256 active (210,000 iterations, constant-time verify)"],
    ["tline-warn", "[SCAN] SSRF guard blocked probe -> http://127.0.0.1:8080/api (400)"],
    ["tline-warn", "[INGEST] site-1 :: 203.0.113.55 failed auth on customer@shop (4/5)"],
    ["tline-crit", "[ALERT] BRUTE_FORCE fired (risk=60 HIGH) -> Account locked 30s"],
    ["tline-crit", "[BLOCK] IP 198.51.100.23 hit 10 failures -> BlocklistService.add()"],
    ["tline-ok",   "[TWILIO] Async threat dispatch sent to configured WhatsApp ops channel"],
    ["tline-ok",   "[RATE]  /api/sites/ingest throttled burst #121 via SlidingWindow (HTTP 429)"],
    ["tline-dim",  "[SOC]   Investigation Dossier + RFC 4180 CSV snapshot ready"],
  ];
  const termBody = $("live-terminal");
  let termIdx = 0;

  function pushTerminalLine() {
    const [cls, txt] = termLines[termIdx % termLines.length];
    termIdx++;
    const ts = new Date().toTimeString().slice(0, 8);
    const el = document.createElement("div");
    el.className = `tline ${cls}`;
    el.textContent = `${ts} ${txt}`;
    termBody.appendChild(el);
    while (termBody.children.length > 11) termBody.removeChild(termBody.firstChild);
  }
  for (let i = 0; i < 7; i++) pushTerminalLine();
  setInterval(pushTerminalLine, 1450);

  // ---------- 3. Scroll-Triggered Text Scramble + Reveal ----------
  const scrambleChars = "01@#%$&*ABCDEFGHIJKLMNOPQRSTUVWXYZ<>/=";
  function runScramble(el) {
    if (el.dataset.scrambling === "1") return;
    el.dataset.scrambling = "1";
    const target = el.dataset.final || el.textContent;
    let frame = 0;
    const totalFrames = 22;
    const timer = setInterval(() => {
      frame++;
      const revealCount = Math.floor((frame / totalFrames) * target.length);
      let out = "";
      for (let i = 0; i < target.length; i++) {
        if (i < revealCount || target[i] === " ") {
          out += target[i];
        } else {
          out += scrambleChars[Math.floor(Math.random() * scrambleChars.length)];
        }
      }
      el.textContent = out;
      if (frame >= totalFrames) {
        el.textContent = target;
        clearInterval(timer);
        el.dataset.scrambling = "0";
      }
    }, 28);
  }

  const revealObs = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add("visible");
        if (entry.target.classList.contains("scramble")) runScramble(entry.target);
      } else {
        // Allow subtle re-animation when scrolling back up & down
        if (entry.target.dataset.reveal !== undefined) {
          entry.target.classList.remove("visible");
        }
      }
    });
  }, { threshold: 0.16 });

  document.querySelectorAll("[data-reveal], .scramble").forEach(el => revealObs.observe(el));

  // ---------- 4. Scroll-Driven Kinetic Text + Equalizer + Signal Graph ----------
  const eqContainer = $("scroll-eq-bars");
  const eqCount = 20;
  const eqBars = [];
  for (let i = 0; i < eqCount; i++) {
    const bar = document.createElement("div");
    bar.className = "eq-bar";
    eqContainer.appendChild(bar);
    eqBars.push(bar);
  }

  const graphCanvas = $("scroll-graph-canvas");
  const gCtx = graphCanvas.getContext("2d");
  const ringCircumference = 2 * Math.PI * 48; // ~301.59

  let lastScrollY = window.scrollY;
  let scrollDirText = "IDLE";
  let dirResetTimer = null;
  let currentLabProg = 0;
  let targetLabProg = 0;
  let wavePhase = 0;

  window.addEventListener("scroll", () => {
    const y = window.scrollY;
    const delta = y - lastScrollY;
    lastScrollY = y;

    if (Math.abs(delta) > 0.5) {
      scrollBoost = Math.min(1.6, scrollBoost + Math.abs(delta) * 0.015);
      scrollDirText = delta > 0 ? "SCROLL DOWN ▲ INTENSIFYING" : "SCROLL UP ▼ DECAYING";
      $("scroll-dir-pill").textContent = `DIRECTION: ${scrollDirText}`;
      clearTimeout(dirResetTimer);
      dirResetTimer = setTimeout(() => {
        $("scroll-dir-pill").textContent = "DIRECTION: LOCKED AT FRAME";
      }, 280);
    }
  }, { passive: true });

  function computeLabProgress() {
    const lab = $("telemetry-lab");
    const rect = lab.getBoundingClientRect();
    const scrollable = Math.max(1, lab.offsetHeight - window.innerHeight);
    const passed = -rect.top;
    return Math.max(0, Math.min(1, passed / scrollable));
  }

  function drawScrollGraph(p, timePhase) {
    const w = graphCanvas.width;
    const h = graphCanvas.height;
    gCtx.clearRect(0, 0, w, h);

    // Grid lines
    gCtx.strokeStyle = "rgba(0, 255, 102, 0.12)";
    gCtx.lineWidth = 1;
    for (let gx = 0; gx < w; gx += 48) {
      gCtx.beginPath(); gCtx.moveTo(gx, 0); gCtx.lineTo(gx, h); gCtx.stroke();
    }
    for (let gy = 0; gy < h; gy += 45) {
      gCtx.beginPath(); gCtx.moveTo(0, gy); gCtx.lineTo(w, gy); gCtx.stroke();
    }

    // Threat curve directly scales with scroll progress `p` (0 -> low flatline, 1 -> huge peaks!)
    const baseY = h - 34;
    const amp = 16 + p * (h * 0.68);
    const freq = 0.015 + p * 0.025;

    // Area fill under curve
    gCtx.beginPath();
    gCtx.moveTo(0, baseY);
    for (let x = 0; x <= w; x += 6) {
      const wave = Math.sin(x * freq + timePhase) * 0.5 + 0.5;
      const harmonic = Math.sin(x * freq * 2.3 - timePhase * 1.4) * 0.35 + 0.35;
      const spike = Math.max(0, wave * 0.65 + harmonic * 0.35);
      const y = baseY - spike * amp * (0.35 + 0.65 * (x / w));
      gCtx.lineTo(x, y);
    }
    gCtx.lineTo(w, baseY);
    gCtx.closePath();

    const grad = gCtx.createLinearGradient(0, 20, 0, baseY);
    if (p > 0.62) {
      grad.addColorStop(0, "rgba(255, 59, 92, 0.45)");
      grad.addColorStop(0.55, "rgba(251, 191, 36, 0.22)");
      grad.addColorStop(1, "rgba(0, 255, 102, 0.04)");
    } else {
      grad.addColorStop(0, "rgba(0, 255, 102, 0.42)");
      grad.addColorStop(1, "rgba(0, 255, 102, 0.03)");
    }
    gCtx.fillStyle = grad;
    gCtx.fill();

    // Glowing primary signal stroke
    gCtx.beginPath();
    for (let x = 0; x <= w; x += 6) {
      const wave = Math.sin(x * freq + timePhase) * 0.5 + 0.5;
      const harmonic = Math.sin(x * freq * 2.3 - timePhase * 1.4) * 0.35 + 0.35;
      const spike = Math.max(0, wave * 0.65 + harmonic * 0.35);
      const y = baseY - spike * amp * (0.35 + 0.65 * (x / w));
      if (x === 0) gCtx.moveTo(x, y);
      else gCtx.lineTo(x, y);
    }
    gCtx.strokeStyle = p > 0.72 ? "#ff4d6d" : (p > 0.42 ? "#fbbf24" : "#00ff66");
    gCtx.lineWidth = 2.6;
    gCtx.stroke();

    // Second secondary baseline green defense waveform
    gCtx.beginPath();
    for (let x = 0; x <= w; x += 8) {
      const y = baseY - (18 + p * 62) * (0.5 + 0.5 * Math.cos(x * 0.022 - timePhase * 1.2));
      if (x === 0) gCtx.moveTo(x, y);
      else gCtx.lineTo(x, y);
    }
    gCtx.strokeStyle = "#00ff66";
    gCtx.lineWidth = 1.6;
    gCtx.stroke();

    // Progress marker line sweeping horizontally with scroll
    const scanX = Math.max(8, Math.min(w - 8, p * w));
    gCtx.strokeStyle = "rgba(139, 255, 179, 0.65)";
    gCtx.setLineDash([4, 4]);
    gCtx.beginPath();
    gCtx.moveTo(scanX, 10);
    gCtx.lineTo(scanX, baseY);
    gCtx.stroke();
    gCtx.setLineDash([]);
  }

  function updateScrollDrivenAnimations() {
    const sy = window.scrollY;
    const maxDoc = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    const docPct = Math.max(0, Math.min(1, sy / maxDoc));

    // Right-edge HUD bar increases/decreases directly with document scroll %
    $("hud-meter-fill").style.height = `${Math.round(docPct * 100)}%`;
    $("hud-pct").textContent = `${Math.round(docPct * 100)}%`;

    // Horizontal Kinetic Text Strips (move smoothly left/right without modulo snap)
    document.querySelectorAll("[data-scroll-x]").forEach(el => {
      const rate = parseFloat(el.dataset.scrollX) || 0;
      const base = el.classList.contains("kinetic-reverse") ? -240 : 0;
      const shift = Math.max(-520, Math.min(520, base + sy * rate));
      el.style.transform = `translate3d(${shift}px, 0, 0)`;
    });

    // Local section headings glide smoothly with viewport scroll
    document.querySelectorAll("[data-scroll-x-local]").forEach(el => {
      const rect = el.getBoundingClientRect();
      const offset = (window.innerHeight * 0.7 - rect.top) * 0.08;
      const clamped = Math.max(-45, Math.min(45, offset));
      const dir = el.dataset.scrollXLocal === "right" ? 1 : -1;
      el.style.transform = `translate3d(${clamped * dir}px, 0, 0)`;
    });

    // Parallax blocks
    document.querySelectorAll("[data-scroll-parallax]").forEach(el => {
      const factor = parseFloat(el.dataset.scrollParallax) || 0;
      const rect = el.getBoundingClientRect();
      const delta = (rect.top - window.innerHeight * 0.5) * factor;
      el.style.transform = `translate3d(0, ${delta}px, 0)`;
    });

    // Subtle 3D tilt on Hero Terminal as you scroll away
    const tiltEl = document.querySelector("[data-scroll-tilt]");
    if (tiltEl) {
      const tilt = Math.min(14, sy * 0.025);
      tiltEl.style.transform = `perspective(900px) rotateX(${tilt}deg)`;
    }

    // Telemetry Lab Scroll-Scrubbed Graphs (smoothly interpolated up AND down!)
    targetLabProg = computeLabProgress();
    currentLabProg += (targetLabProg - currentLabProg) * 0.14;
    wavePhase += 0.045 + currentLabProg * 0.06;

    const p = currentLabProg;
    drawScrollGraph(p, wavePhase);

    // Update Equalizer Bars height (grow up when scrolling down, drop down when scrolling up)
    const intensity = Math.round(p * 100);
    $("eq-load-text").textContent = `${intensity} / 100 INTENSITY`;
    eqBars.forEach((bar, idx) => {
      const wave = 0.45 + 0.55 * Math.abs(Math.sin(wavePhase * 1.1 + idx * 0.48));
      const hPct = Math.max(8, Math.min(100, Math.round((8 + p * 92) * wave)));
      bar.style.height = `${hPct}%`;
      bar.style.backgroundColor = hPct > 76 ? "#ff3b5c" : (hPct > 48 ? "#fbbf24" : "#00ff66");
    });

    // Scrubbed Numeric Gauges & Metric Bars
    const riskScore = Math.round(p * 94);
    const healthScore = Math.max(14, Math.round(100 - p * 82));
    const burstRps = Math.round(p * 124);
    const winFill = Math.round(p * 100);
    const blockedCount = Math.round(p * 14);
    const defenseEff = Math.round(78 + p * 22);

    $("val-threat").textContent = riskScore;
    $("val-health").textContent = healthScore;
    $("ring-threat").style.strokeDashoffset = ringCircumference * (1 - riskScore / 100);
    $("ring-threat").style.stroke = riskScore >= 75 ? "#ff3b5c" : (riskScore >= 40 ? "#fbbf24" : "#00ff66");
    $("ring-health").style.strokeDashoffset = ringCircumference * (1 - healthScore / 100);
    $("ring-health").style.stroke = healthScore < 45 ? "#ff3b5c" : (healthScore < 75 ? "#fbbf24" : "#00ff66");

    $("mval-burst").textContent = `${burstRps} /s`;
    $("mfill-burst").style.width = `${Math.min(100, (burstRps / 124) * 100)}%`;
    $("mval-window").textContent = `${winFill}%`;
    $("mfill-window").style.width = `${winFill}%`;
    $("mval-blocked").textContent = `${blockedCount} IPs`;
    $("mfill-blocked").style.width = `${Math.min(100, (blockedCount / 14) * 100)}%`;
    $("mval-defense").textContent = `${defenseEff}%`;
    $("mfill-defense").style.width = `${defenseEff}%`;

    const phaseLbl = $("graph-phase-label");
    const narr = $("phase-narration");
    if (p < 0.22) {
      phaseLbl.textContent = "PHASE 01 :: QUIET BASELINE";
      narr.textContent = "System calm. Scroll DOWN to inject automated login bursts — watch the waveform, spectrum bars, and risk ring climb in real time.";
    } else if (p < 0.58) {
      phaseLbl.textContent = "PHASE 02 :: BRUTE-FORCE ESCALATION";
      narr.textContent = "5+ rapid failures detected inside ArrayDeque(60s). Risk score surges past threshold; ThreatDetector arms 30s lockout.";
    } else if (p < 0.85) {
      phaseLbl.textContent = "PHASE 03 :: CRITICAL BOTNET SURGE";
      narr.textContent = "Credential stuffing & IP spraying hit 120 req/min rate gate! Auto-blocking hostile IPs — scroll UP anytime to reverse & watch metrics decay.";
    } else {
      phaseLbl.textContent = "PHASE 04 :: FULL MITIGATION LOCKED";
      narr.textContent = "All malicious sources blocked; Twilio & Webhook alerts fired asynchronously. Scroll UP to scrub backward through the attack curve.";
    }

    requestAnimationFrame(updateScrollDrivenAnimations);
  }
  requestAnimationFrame(updateScrollDrivenAnimations);

  // ---------- 5. Check Active CyberShield Session for CTA Label ----------
  const switchLink = $("nav-switch-link");
  if (switchLink) {
    switchLink.addEventListener("click", async (e) => {
      e.preventDefault();
      try { await fetch("/api/auth/logout", { method: "POST" }); } catch { /* ignore */ }
      window.location.href = "/index.html";
    });
  }

  fetch("/api/auth/me", { cache: "no-store" })
    .then(r => r.json())
    .then(me => {
      if (me && me.authenticated && me.user) {
        const name = me.user.username;
        const isAdm = me.user.role === "ADMIN";
        const targetHref = isAdm ? "/admin.html" : "/index.html";
        const roleLabel = isAdm ? "ADMIN SOC" : "USER DASHBOARD";
        $("nav-console-btn").textContent = `${roleLabel} (${name}) \u2192`;
        $("nav-console-btn").href = targetHref;
        if ($("nav-admin-link")) $("nav-admin-link").style.display = isAdm ? "none" : "";
        if (switchLink) switchLink.style.display = "";
        $("hero-launch-btn").href = targetHref;
        $("hero-launch-btn").firstElementChild.textContent = `OPEN ${roleLabel} (${name.toUpperCase()})`;
        $("footer-launch-btn").href = targetHref;
        $("footer-launch-btn").textContent = `RESUME ${roleLabel} (${name.toUpperCase()}) \u2192`;
      }
    })
    .catch(() => { /* ignore offline preview */ });
})();
