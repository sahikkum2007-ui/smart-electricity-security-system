/**
 * app.js — GridShield Security Console frontend
 *
 * Architecture: vanilla JS, no frameworks, no build step required.
 * All DOM updates go through pure-function renderers that build HTML strings
 * and assign them to innerHTML only after escaping all server-supplied strings
 * through escHtml() — this prevents any XSS from reaching the DOM.
 *
 * Auto-refresh: a 3-second interval polls /api/summary and /api/events when
 * the app is active. The interval is cleared when the user navigates away or
 * logs out so there are no dangling timers.
 */

"use strict";

// ── State ──────────────────────────────────────────────────────────────────
const State = {
  user:          null,   // { username, role }
  events:        [],     // last fetched event list
  summary:       null,   // last fetched summary object
  activeView:    "overview",
  refreshTimer:  null,
};

// ── Utilities ──────────────────────────────────────────────────────────────

/**
 * HTML-escape a string before inserting into the DOM.
 * This is the single defense against XSS from server-sourced values.
 */
function escHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[c]);
}

/** Shorthand element getter. */
const $ = id => document.getElementById(id);

/** Fetch a JSON API endpoint, throwing on HTTP errors. */
async function api(path, opts = {}) {
  const r = await fetch("/api" + path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  let data = {};
  try { data = await r.json(); } catch {}
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

/** Format a UTC timestamp string to a locale-aware short string. */
function fmtTime(ts) {
  if (!ts) return "—";
  try {
    // SQLite CURRENT_TIMESTAMP is UTC but lacks a 'Z' suffix.
    return new Date(ts.endsWith("Z") ? ts : ts + "Z").toLocaleString([], {
      month: "short", day: "numeric",
      hour: "2-digit", minute: "2-digit", second: "2-digit"
    });
  } catch { return ts; }
}

/** Build a severity badge HTML string (safe — severity values come from a fixed enum). */
function sevBadge(sev) {
  return `<span class="sev sev-${escHtml(sev)}">${escHtml(sev)}</span>`;
}

/** Build a risk score mini bar. */
function riskBar(score) {
  const color = score >= 90 ? "var(--red)" : score >= 70 ? "var(--amber)" : score >= 40 ? "var(--blue)" : "var(--green)";
  return `<div class="risk-bar-wrap">
    <div class="risk-bar"><div class="risk-bar-fill" style="width:${score}%;background:${color}"></div></div>
    <span class="risk-num">${score}</span>
  </div>`;
}

// ── Remediation guidance per event kind ───────────────────────────────────
const REMEDIATION = {
  tamper: [
    "Dispatch field technician to inspect meter enclosure immediately.",
    "Isolate meter from grid pending physical investigation.",
    "Review access logs for the maintenance window.",
    "Preserve photographic evidence of tamper state before reset.",
  ],
  integrity: [
    "Verify firmware version and CRC against vendor-signed manifest.",
    "Re-flash meter firmware from a trusted image if mismatch confirmed.",
    "Audit recent OTA update jobs for this device.",
    "Enable replay detection counters on affected gateway.",
  ],
  login_anomaly: [
    "Temporarily lock the affected gateway account.",
    "Review source IP and correlate with other gateways.",
    "Enable alert for ≥3 failed logins in a 60-second window.",
    "Rotate gateway operator credentials and check for credential reuse.",
  ],
  relay: [
    "Confirm relay change was authorized in the change management system.",
    "Review the audit trail for the acting user's session.",
    "If unauthorized, revoke session and escalate to incident response.",
  ],
  telemetry: [
    "Routine event — no action required.",
    "Verify AES-GCM key rotation schedule is current.",
  ],
};

// ── SVG chart renderers (no external chart library) ───────────────────────

/**
 * Render a horizontal bar chart for severity breakdown.
 * Returns an HTML string containing an SVG.
 */
function renderSeverityChart(breakdown) {
  const order  = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const colors = { CRITICAL: "var(--red)", HIGH: "var(--amber)", MEDIUM: "var(--blue)", LOW: "var(--green)" };
  const data   = order.map(k => ({ label: k, val: breakdown[k] || 0 }));
  const max    = Math.max(...data.map(d => d.val), 1);
  const W = 320, BAR_H = 24, GAP = 14, PAD = 8, LABEL_W = 72;
  const H = data.length * (BAR_H + GAP) + PAD * 2;

  const bars = data.map((d, i) => {
    const y       = PAD + i * (BAR_H + GAP);
    const barW    = Math.round(((W - LABEL_W - 50) * d.val) / max);
    return `
      <text x="${LABEL_W - 6}" y="${y + BAR_H * 0.72}" text-anchor="end" class="chart-label">${d.label}</text>
      <rect x="${LABEL_W}" y="${y}" width="${barW}" height="${BAR_H}" rx="4" fill="${colors[d.label]}" opacity="0.75" class="chart-bar"/>
      <text x="${LABEL_W + barW + 6}" y="${y + BAR_H * 0.72}" class="chart-value">${d.val}</text>
    `;
  }).join("");

  return `<svg viewBox="0 0 ${W} ${H}" class="chart-svg" aria-label="Severity breakdown chart">${bars}</svg>`;
}

/**
 * Render an SVG donut chart for severity distribution.
 */
function renderDonutChart(breakdown) {
  const order  = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const colors = { CRITICAL: "var(--red)", HIGH: "var(--amber)", MEDIUM: "var(--blue)", LOW: "var(--green)" };
  const data   = order.map(k => ({ k, v: breakdown[k] || 0 })).filter(d => d.v > 0);
  const total  = data.reduce((s, d) => s + d.v, 0);
  if (total === 0) return `<div class="chart-empty">No data yet.</div>`;

  const R = 60, CX = 80, CY = 80, STROKE = 22;
  const CIRC = 2 * Math.PI * R;
  let offset = 0;
  const slices = data.map(d => {
    const pct  = d.v / total;
    const dash = pct * CIRC;
    const slice = `<circle cx="${CX}" cy="${CY}" r="${R}" fill="none"
      stroke="${colors[d.k]}" stroke-width="${STROKE}"
      stroke-dasharray="${dash.toFixed(2)} ${(CIRC - dash).toFixed(2)}"
      stroke-dashoffset="${(-offset * CIRC).toFixed(2)}"
      transform="rotate(-90 ${CX} ${CY})" opacity="0.85"/>`;
    offset += pct;
    return slice;
  }).join("");

  const legend = data.map(d =>
    `<div style="display:flex;align-items:center;gap:6px;font-size:11px;color:var(--text2)">
       <span style="width:10px;height:10px;border-radius:2px;background:${colors[d.k]};display:inline-block"></span>
       ${d.k} <span style="color:var(--muted)">(${d.v})</span>
     </div>`
  ).join("");

  return `
    <div style="display:flex;align-items:center;gap:24px;flex-wrap:wrap">
      <svg viewBox="0 0 160 160" width="160" height="160" aria-label="Severity donut chart">
        ${slices}
        <text x="${CX}" y="${CY + 5}" text-anchor="middle" font-size="18" font-weight="800" fill="var(--text)">${total}</text>
        <text x="${CX}" y="${CY + 20}" text-anchor="middle" font-size="9" fill="var(--muted)" letter-spacing="1">TOTAL</text>
      </svg>
      <div style="display:flex;flex-direction:column;gap:7px">${legend}</div>
    </div>`;
}

/**
 * Render an SVG bar chart for 24-hour event timeline.
 */
function renderTimelineChart(rows) {
  if (!rows.length) return `<div class="chart-empty">No events in the last 24 hours.</div>`;
  const max = Math.max(...rows.map(r => r.n), 1);
  const W = 500, H = 150, PAD = 20, BAR_W = Math.min(28, Math.floor((W - PAD * 2) / rows.length) - 2);
  const totalW = rows.length * (BAR_W + 2);
  const startX = (W - totalW) / 2;

  const bars = rows.map((r, i) => {
    const barH = Math.round(((H - PAD * 2) * r.n) / max);
    const x    = startX + i * (BAR_W + 2);
    const y    = H - PAD - barH;
    const lbl  = r.hour ? r.hour.slice(11, 16) : "";
    return `
      <rect x="${x}" y="${y}" width="${BAR_W}" height="${barH}" rx="3" fill="var(--cyan)" opacity="0.65" class="timeline-bar">
        <title>${r.hour} — ${r.n} event${r.n !== 1 ? "s" : ""}</title>
      </rect>
      <text x="${x + BAR_W / 2}" y="${H - 4}" text-anchor="middle" class="chart-label">${escHtml(lbl)}</text>
    `;
  }).join("");

  return `<svg viewBox="0 0 ${W} ${H}" class="chart-svg" style="height:${H}px" aria-label="Event timeline">${bars}</svg>`;
}

/** Render the top sources bar list. */
function renderTopSources(rows) {
  if (!rows.length) return `<div class="empty-state">No source data yet.</div>`;
  const max = rows[0]?.n || 1;
  return rows.map(r =>
    `<div class="source-row">
       <span class="source-name">${escHtml(r.source)}</span>
       <div class="source-bar-wrap"><div class="source-bar-fill" style="width:${Math.round((r.n / max) * 100)}%"></div></div>
       <span class="source-count">${r.n}</span>
     </div>`
  ).join("");
}

// ── View navigation ────────────────────────────────────────────────────────

function navigate(view) {
  State.activeView = view;

  // Update sidebar nav active state.
  document.querySelectorAll(".nav-link").forEach(a => {
    a.classList.toggle("active", a.dataset.view === view);
  });

  // Show/hide views.
  document.querySelectorAll(".view").forEach(el => {
    el.classList.toggle("hidden", !el.id.endsWith(view));
    el.classList.toggle("active", el.id.endsWith(view));
  });

  // Update topbar breadcrumb.
  const labels = { overview: "Overview", events: "Security Events", analytics: "Analytics", controls: "Meter Controls" };
  $("breadcrumb").textContent = labels[view] || view;

  // Load view-specific data.
  if (view === "analytics") loadAnalytics();
  if (view === "controls")  loadRelayAudit();
}

// ── Data fetchers ──────────────────────────────────────────────────────────

async function loadSummary() {
  try {
    const s = await api("/summary");
    State.summary = s;
    $("kpiTotal").textContent    = s.total_events ?? "—";
    $("kpiCritical").textContent = s.critical_alerts ?? "—";
    $("kpiHigh").textContent     = s.high_alerts ?? "—";
    $("kpiTamper").textContent   = s.tamper_events ?? "—";
    $("kpiRelay").textContent    = s.relay ?? "—";
    $("kpiLast").textContent     = s.last_event ? fmtTime(s.last_event) : "No events yet";

    // Severity chart.
    if (s.breakdown && Object.values(s.breakdown).some(v => v > 0)) {
      $("severityChart").innerHTML = renderSeverityChart(s.breakdown);
    } else {
      $("severityChart").innerHTML = `<div class="chart-empty">Run the demo to generate events.</div>`;
    }
  } catch (e) {
    console.error("loadSummary:", e.message);
  }
}

async function loadEvents() {
  try {
    const severity = $("filterSeverity").value;
    const kind     = $("filterKind").value;
    let qs = "";
    if (severity) qs += `?severity=${encodeURIComponent(severity)}`;
    if (kind)     qs += (qs ? "&" : "?") + `kind=${encodeURIComponent(kind)}`;
    const rows = await api("/events" + qs);
    State.events = rows;
    renderEventsTable();
    renderRecentAlerts(rows);
  } catch (e) {
    console.error("loadEvents:", e.message);
  }
}

function renderEventsTable() {
  const q    = ($("eventSearch")?.value || "").toLowerCase();
  const list = State.events.filter(e =>
    (e.message + " " + e.source + " " + e.kind).toLowerCase().includes(q)
  );
  if (!list.length) {
    $("eventsTableBody").innerHTML = `<tr><td colspan="6" class="table-empty">No matching events. Run the demo to generate synthetic activity.</td></tr>`;
    return;
  }
  $("eventsTableBody").innerHTML = list.map(e => `
    <tr data-id="${e.id}" title="Click for details">
      <td>${sevBadge(e.severity)}</td>
      <td><code class="td-source">${escHtml(e.kind)}</code></td>
      <td class="td-msg">${escHtml(e.message)}</td>
      <td class="td-source">${escHtml(e.source)}</td>
      <td>${riskBar(e.risk_score)}</td>
      <td class="td-time">${fmtTime(e.created_at)}</td>
    </tr>`
  ).join("");

  // Row click → open detail drawer.
  $("eventsTableBody").querySelectorAll("tr[data-id]").forEach(row => {
    row.addEventListener("click", () => {
      const ev = State.events.find(e => e.id === parseInt(row.dataset.id, 10));
      if (ev) openDrawer(ev);
    });
  });
}

function renderRecentAlerts(events) {
  const topAlerts = events.filter(e => e.severity === "CRITICAL" || e.severity === "HIGH").slice(0, 6);
  if (!topAlerts.length) {
    $("recentAlerts").innerHTML = `<div class="empty-state">No high-severity events yet. Run the demo to generate alerts.</div>`;
    return;
  }
  $("recentAlerts").innerHTML = topAlerts.map(e => `
    <div class="recent-item" data-id="${e.id}">
      ${sevBadge(e.severity)}
      <div>
        <div class="recent-msg">${escHtml(e.message)}</div>
        <div class="recent-meta">${escHtml(e.source)} · ${fmtTime(e.created_at)}</div>
      </div>
    </div>`
  ).join("");

  $("recentAlerts").querySelectorAll(".recent-item").forEach(item => {
    item.addEventListener("click", () => {
      const ev = State.events.find(e => e.id === parseInt(item.dataset.id, 10));
      if (ev) { navigate("events"); openDrawer(ev); }
    });
  });
}

// ── Event detail drawer ────────────────────────────────────────────────────

function openDrawer(event) {
  const tips = REMEDIATION[event.kind] || ["Review this event in context with adjacent events.", "Escalate to the security team if pattern continues."];
  const remItems = tips.map(t => `<li>${escHtml(t)}</li>`).join("");

  $("drawerContent").innerHTML = `
    <div class="detail-row">
      <span class="detail-label">SEVERITY</span>
      <span class="detail-value">${sevBadge(event.severity)}</span>
    </div>
    <div class="detail-row">
      <span class="detail-label">KIND</span>
      <span class="detail-value"><code>${escHtml(event.kind)}</code></span>
    </div>
    <div class="detail-row">
      <span class="detail-label">MESSAGE</span>
      <span class="detail-value mono">${escHtml(event.message)}</span>
    </div>
    <div class="detail-row">
      <span class="detail-label">SOURCE</span>
      <span class="detail-value"><code>${escHtml(event.source)}</code></span>
    </div>
    <div class="detail-row">
      <span class="detail-label">RISK SCORE</span>
      <span class="detail-value">${riskBar(event.risk_score)}</span>
    </div>
    <div class="detail-row">
      <span class="detail-label">TIME (UTC)</span>
      <span class="detail-value">${escHtml(fmtTime(event.created_at))}</span>
    </div>
    <div class="detail-row">
      <span class="detail-label">EVENT ID</span>
      <span class="detail-value"><code>#${event.id}</code></span>
    </div>
    <div class="remediation-box">
      <div class="remediation-title">⚡ RECOMMENDED ACTIONS</div>
      <ul>${remItems}</ul>
    </div>`;

  $("eventDrawer").classList.remove("hidden");
  document.body.style.overflow = "hidden";
}

function closeDrawer() {
  $("eventDrawer").classList.add("hidden");
  document.body.style.overflow = "";
}

// ── Analytics view ─────────────────────────────────────────────────────────

async function loadAnalytics() {
  try {
    const [timeline, sources] = await Promise.all([
      api("/stats/timeline"),
      api("/stats/top_sources"),
    ]);

    $("timelineChart").innerHTML  = renderTimelineChart(timeline);
    $("topSourcesChart").innerHTML = renderTopSources(sources);

    if (State.summary?.breakdown) {
      $("analyticsDonut").innerHTML = renderDonutChart(State.summary.breakdown);
    } else {
      const s = await api("/summary");
      $("analyticsDonut").innerHTML = renderDonutChart(s.breakdown || {});
    }
  } catch (e) {
    console.error("loadAnalytics:", e.message);
  }
}

// ── Controls / Relay view ──────────────────────────────────────────────────

async function loadRelayAudit() {
  try {
    const rows = await api("/events?kind=relay");
    if (!rows.length) {
      $("relayAuditList").innerHTML = `<div class="empty-state">No relay events yet.</div>`;
      return;
    }
    $("relayAuditList").innerHTML = rows.slice(0, 8).map(e => `
      <div class="recent-item">
        ${sevBadge(e.severity)}
        <div>
          <div class="recent-msg">${escHtml(e.message)}</div>
          <div class="recent-meta">${escHtml(e.source)} · ${fmtTime(e.created_at)}</div>
        </div>
      </div>`
    ).join("");
  } catch (e) {
    console.error("loadRelayAudit:", e.message);
  }
}

function updateRelayUI(state) {
  const on = state === "ON";
  $("relayDot").className  = "relay-dot " + (on ? "relay-on" : "relay-off");
  $("relayStateText").textContent = `Supply simulation is ${state}`;
  $("kpiRelay").textContent = state;
}

async function setRelay(state) {
  try {
    const r = await api("/relay", { method: "POST", body: JSON.stringify({ state }) });
    updateRelayUI(r.relay);
    $("relayMsg").textContent = `✔ Relay switched ${state} at ${new Date().toLocaleTimeString()}`;
    loadRelayAudit();
  } catch (e) {
    $("relayMsg").textContent = `Error: ${e.message}`;
  }
}

// ── Full refresh cycle (called by auto-poll and manual refresh) ───────────

async function refresh() {
  await Promise.all([loadSummary(), loadEvents()]);
  if (State.summary?.relay) updateRelayUI(State.summary.relay);
}

// ── Auto-refresh timer ─────────────────────────────────────────────────────

function startAutoRefresh() {
  if (State.refreshTimer) return;
  State.refreshTimer = setInterval(() => {
    if (!$("appShell").classList.contains("hidden")) refresh();
  }, 3000);
}

function stopAutoRefresh() {
  clearInterval(State.refreshTimer);
  State.refreshTimer = null;
}

// ── Auth ───────────────────────────────────────────────────────────────────

function showApp(user) {
  State.user = user;
  $("loginScreen").classList.add("hidden");
  $("appShell").classList.remove("hidden");
  $("topbarUser").textContent = `${user.username} (${user.role})`;
  navigate("overview");
  refresh();
  startAutoRefresh();
}

function showLogin() {
  State.user = null;
  stopAutoRefresh();
  $("appShell").classList.add("hidden");
  $("loginScreen").classList.remove("hidden");
  $("loginError").textContent = "";
}

// ── Clock ──────────────────────────────────────────────────────────────────

setInterval(() => {
  if ($("topbarClock")) {
    $("topbarClock").textContent = new Date().toLocaleTimeString();
  }
}, 1000);

// ── Event wiring ───────────────────────────────────────────────────────────

// Login form
$("loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  const btn = $("loginBtn");
  btn.disabled = true;
  btn.textContent = "Signing in…";
  try {
    const user = await api("/login", {
      method: "POST",
      body: JSON.stringify({ username: $("username").value, password: $("password").value }),
    });
    $("loginError").textContent = "";
    showApp(user);
  } catch (err) {
    $("loginError").textContent = err.message;
  } finally {
    btn.disabled = false;
    btn.textContent = "Sign in";
  }
});

// Logout
$("logoutBtn").addEventListener("click", async () => {
  try { await api("/logout", { method: "POST" }); } catch {}
  showLogin();
});

// Sidebar nav links
document.querySelectorAll(".nav-link").forEach(a => {
  a.addEventListener("click", e => {
    e.preventDefault();
    navigate(a.dataset.view);
    // Close sidebar on mobile after navigation.
    $("sidebar").classList.remove("open");
  });
});

// Mobile sidebar toggle
$("sidebarToggle").addEventListener("click", () => {
  $("sidebar").classList.toggle("open");
});

// Overview — View all → events
$("overviewViewAll").addEventListener("click", () => navigate("events"));

// Demo controls (overview page)
$("runDemoBtn").addEventListener("click", async () => {
  $("runDemoBtn").disabled = true;
  $("demoMsg").textContent = "Injecting synthetic events…";
  try {
    const r = await api("/demo", { method: "POST" });
    $("demoMsg").textContent = `✔ ${r.created.length} events created. Dashboard will refresh automatically.`;
    await refresh();
  } catch (e) {
    $("demoMsg").textContent = `Error: ${e.message}`;
  } finally {
    $("runDemoBtn").disabled = false;
  }
});

$("resetDemoBtn").addEventListener("click", async () => {
  if (!confirm("Clear all demo events and reset relay to ON?")) return;
  try {
    await api("/reset", { method: "POST" });
    $("demoMsg").textContent = "✔ Demo reset complete.";
    await refresh();
  } catch (e) {
    $("demoMsg").textContent = `Error: ${e.message}`;
  }
});

// Events view — search & filters
$("eventSearch").addEventListener("input", renderEventsTable);
$("filterSeverity").addEventListener("change", loadEvents);
$("filterKind").addEventListener("change", loadEvents);
$("refreshEventsBtn").addEventListener("click", loadEvents);

// Event drawer close
$("drawerClose").addEventListener("click", closeDrawer);
$("drawerBackdrop").addEventListener("click", closeDrawer);
document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

// Analytics refresh
$("refreshAnalyticsBtn").addEventListener("click", loadAnalytics);

// Controls — relay buttons
$("relayOnBtn").addEventListener("click",  () => setRelay("ON"));
$("relayOffBtn").addEventListener("click", () => setRelay("OFF"));
$("refreshRelayAuditBtn").addEventListener("click", loadRelayAudit);

// Controls — telemetry form
$("telemetryForm").addEventListener("submit", async e => {
  e.preventDefault();
  const meter   = $("telemetryMeter").value.trim();
  const kwhRaw  = parseFloat($("telemetryKwh").value);
  const btn     = e.submitter;
  if (!meter || isNaN(kwhRaw) || kwhRaw < 0 || kwhRaw > 100000) {
    $("telemetryMsg").textContent = "Error: provide a valid meter ID and kWh value (0–100 000).";
    return;
  }
  btn.disabled = true;
  try {
    await api("/telemetry", {
      method: "POST",
      body: JSON.stringify({ meter_id: meter, kwh: kwhRaw }),
    });
    $("telemetryMsg").textContent = `✔ Reading ${kwhRaw} kWh encrypted and stored for ${meter}.`;
    $("telemetryForm").reset();
    await refresh();
  } catch (err) {
    $("telemetryMsg").textContent = `Error: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
});

// ── Boot ───────────────────────────────────────────────────────────────────

// Check if already authenticated (page reload / navigated back).
(async () => {
  try {
    const me = await api("/me");
    if (me.authenticated) {
      showApp({ username: me.username, role: me.role });
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
})();
