"use strict";
// All dynamic content is inserted with textContent / createTextNode (never innerHTML) => XSS-safe.
const $ = (s) => document.querySelector(s);
let token = sessionStorage.getItem("tl_token"), role = null, username = null;

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
const badge = (t) => h("span", { class: "badge " + t }, t);
async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) } });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && token) { signOut(); }
  if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Request failed (" + r.status + ")");
  return data;
}
function signOut() { token = null; sessionStorage.removeItem("tl_token"); $("#app").hidden = true; $("#gate").hidden = false; }

// ---- gate ----
const invite = new URLSearchParams(location.search).get("invite");
function showTab(reg) { $("#form-login").hidden = reg; $("#form-register").hidden = !reg; $("#tab-login").classList.toggle("on", !reg); $("#tab-register").classList.toggle("on", reg); }
$("#tab-login").onclick = () => showTab(false); $("#tab-register").onclick = () => showTab(true);
if (invite) { $("#r-invite").value = invite; showTab(true); }
$("#form-login").onsubmit = async (e) => {
  e.preventDefault(); $("#gate-msg").textContent = "";
  try { const d = await api("/api/auth/login", { method: "POST", body: JSON.stringify({ username: $("#l-user").value, password: $("#l-pass").value }) }); start(d); }
  catch (err) { $("#gate-msg").textContent = err.message; }
};
$("#form-register").onsubmit = async (e) => {
  e.preventDefault(); $("#gate-msg").textContent = "";
  try {
    await api("/api/auth/register", { method: "POST", body: JSON.stringify({ invite_token: $("#r-invite").value, username: $("#r-user").value, password: $("#r-pass").value }) });
    const d = await api("/api/auth/login", { method: "POST", body: JSON.stringify({ username: $("#r-user").value, password: $("#r-pass").value }) }); start(d);
  } catch (err) { $("#gate-msg").textContent = err.message; }
};
$("#logout").onclick = signOut;

function start(d) {
  token = d.access_token; role = d.role; username = d.username; sessionStorage.setItem("tl_token", token);
  $("#gate").hidden = true; $("#app").hidden = false; $("#who").textContent = username + " (" + role + ")";
  const tabs = [["Dashboard", dashboard], ["Analyze", analyze], ["Indicators", indicators], ["Alerts", alerts], ["MITRE ATT&CK", mitreView], ["Feeds", feedsView]];
  if (role === "admin") tabs.push(["Admin", admin], ["Audit Log", auditView]);
  api("/api/health").then((hl) => { const m = $("#ml"); m.textContent = "ML: Random Forest " + (hl.model_loaded ? "active" : "not loaded"); m.className = "pill " + (hl.model_loaded ? "on" : "off"); }).catch(() => {});
  const nav = $("#nav"); nav.replaceChildren();
  tabs.forEach(([name, fn], i) => { const b = h("button", { onclick: () => { [...nav.children].forEach((c) => c.classList.remove("on")); b.classList.add("on"); fn(); } }, name); nav.append(b); if (i === 0) b.click(); });
}
async function download(path, name, msg) {
  try {
    const r = await fetch(path, { headers: { Authorization: "Bearer " + token } });
    if (!r.ok) throw new Error("Export failed (" + r.status + ")");
    const url = URL.createObjectURL(await r.blob()), a = h("a", { href: url, download: name });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (msg) { msg.className = "ok"; msg.textContent = "downloaded " + name; }
  } catch (e) { if (msg) { msg.className = "msg"; msg.textContent = e.message; } }
}
const view = (...k) => $("#view").replaceChildren(...k);
const fail = (e) => view(h("p", { class: "msg" }, e.message));

async function dashboard() {
  try {
    const s = await api("/api/stats");
    const tile = (label, val) => h("div", { class: "card" }, h("div", { class: "muted" }, label), h("div", { class: "big" }, val));
    const dist = h("div", { class: "card" }, h("b", {}, "Risk level distribution"), ...Object.entries(s.distribution).map(([k, v]) => h("div", { class: "row" }, badge(k), v)));
    const act = h("div", { class: "card" }, h("b", {}, "7-day activity"), ...(s.activity_7d.length ? s.activity_7d.map((d) => h("div", { class: "row" }, h("span", { class: "muted" }, d.day), h("div", { class: "bar", style: "flex:1" }, h("i", { style: "width:" + Math.min(100, d.count * 10) + "%" })), d.count)) : [h("p", { class: "muted" }, "No activity yet.")]));
    const recent = await api("/api/iocs?page_size=8");
    view(h("div", { class: "grid" }, tile("Total ingested", s.total_iocs), tile("Critical (80-100)", s.distribution.Critical), tile("Mean risk score", s.mean_risk), tile("Open alerts", s.open_alerts)),
      h("div", { class: "grid", style: "margin-top:12px" }, dist, act), h("h2", {}, "Recent indicators"), iocTable(recent.items));
  } catch (e) { fail(e); }
}

function iocTable(items) {
  return h("div", { class: "card tablewrap" }, h("table", {}, h("tr", {}, ...["Indicator", "Type", "Category", "Verdict", "Score", "MITRE"].map((x) => h("th", {}, x))),
    ...items.map((i) => h("tr", {}, h("td", { class: "mono" }, i.value), h("td", {}, i.type), h("td", {}, i.category), h("td", {}, badge(i.verdict)), h("td", {}, i.risk_score.toFixed(1)), h("td", {}, i.mitre_technique || "N/A")))));
}

function factorView(factors) {
  return h("table", {}, h("tr", {}, ...["Factor", "Value", "Base wt", "Renorm wt", "Contribution"].map((x) => h("th", {}, x))),
    ...Object.entries(factors).map(([k, f]) => f.available === false ? h("tr", {}, h("td", {}, k), h("td", { colspan: 4, class: "muted" }, "unavailable: " + f.reason))
      : h("tr", {}, h("td", {}, k), h("td", {}, f.val), h("td", {}, f.base_weight), h("td", {}, f.renormalized_weight), h("td", {}, f.contribution))));
}

function resultCard(r) {
  const fired = r.factors.reputation_rules.fired || {};
  return h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "mono" }, r.value), badge(r.verdict), h("b", {}, r.risk_score.toFixed(1) + " / 100")),
    h("p", {}, "Type: " + r.type + " | Category: " + r.category + " | Sightings: " + r.sightings + (r.mitre ? " | " + r.mitre.id + " " + r.mitre.name + " - " + r.mitre.defense : "")),
    r.alert_id ? h("p", { class: "msg" }, "Alert #" + r.alert_id + " is open for this indicator.") : null,
    r.intel ? h("p", {}, h("b", {}, "Threat intel: "), Object.entries(r.intel.sources).map(([n, d]) => n + " " + Object.entries(d).map(([k, v]) => k + "=" + v).join(", ")).join(" | "))
      : h("p", { class: "muted" }, r.intel_enabled ? "Threat intel: no result for this indicator." : "Threat intel enrichment is off (set VT_API_KEY and/or ABUSEIPDB_API_KEY)."),
    h("div", { class: "tablewrap" }, factorView(r.factors)),
    Object.keys(fired).length ? h("div", {}, h("b", {}, "Rules fired"), ...Object.entries(fired).map(([k, v]) => h("div", { class: "muted" }, k + ": " + v))) : null);
}

function batchResult(d) {
  const rows = d.results.map((r) => h("tr", {}, h("td", { class: "mono" }, r.value), h("td", {}, r.type), h("td", {}, r.category), h("td", {}, badge(r.verdict)), h("td", {}, r.risk_score.toFixed(1)), h("td", {}, r.mitre ? r.mitre.id : "N/A"), h("td", {}, r.alert_id ? "#" + r.alert_id : "")));
  return h("div", { class: "card" }, h("div", { class: "row" }, h("b", {}, d.submitted + " submitted"), h("span", { class: "ok" }, d.analysed + " analysed"), h("span", { class: d.rejected ? "msg" : "muted" }, d.rejected + " rejected")),
    d.results.length ? h("div", { class: "tablewrap" }, h("table", {}, h("tr", {}, ...["Indicator", "Type", "Category", "Verdict", "Score", "MITRE", "Alert"].map((x) => h("th", {}, x))), ...rows)) : null,
    d.errors.length ? h("div", {}, h("b", {}, "Rejected"), ...d.errors.map((e) => h("div", { class: "muted" }, h("span", { class: "mono" }, e.indicator), " - " + e.error))) : null);
}

function analyze() {
  const input = h("input", { placeholder: "IP, domain, URL or MD5/SHA-1/SHA-256 (defanged hxxp / [.] accepted)" });
  const many = h("textarea", { placeholder: "One indicator per line (max 100)", hidden: "" });
  const mode = h("input", { type: "checkbox" });
  const cat = h("select", {}, ...["", "Phishing", "Malware", "C2", "Scanning", "Suspicious"].map((c) => h("option", { value: c }, c || "Category: auto-detect")));
  const out = h("div", {}), msg = h("p", { class: "msg" });
  mode.onchange = () => { input.hidden = mode.checked; many.hidden = !mode.checked; };
  const go = async () => {
    msg.textContent = ""; out.replaceChildren();
    try {
      if (mode.checked) {
        const list = many.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
        if (!list.length) throw new Error("Enter at least one indicator");
        if (list.length > 100) throw new Error("Batch limit is 100 indicators (you entered " + list.length + ")");
        out.append(batchResult(await api("/api/iocs/analyze", { method: "POST", body: JSON.stringify({ indicators: list, category: cat.value || null }) })));
      } else {
        out.append(resultCard(await api("/api/iocs/analyze", { method: "POST", body: JSON.stringify({ indicator: input.value, category: cat.value || null }) })));
      }
    } catch (e) { msg.textContent = e.message; }
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  view(h("div", { class: "card" }, h("label", { class: "toggle" }, mode, "Batch mode (paste many indicators)"), input, many, cat, h("button", { class: "btn", onclick: go }, "Analyze"), msg), out);
  if (role === "viewer") msg.textContent = "Viewer accounts are read-only; analysis will be rejected.";
}

const TECHNIQUES = {
  "T1566": ["Initial Access", "Phishing", "Block at email gateway / web proxy."],
  "T1071": ["Command and Control", "Application Layer Protocol", "Add to egress firewall blocklist."],
  "T1046": ["Discovery", "Network Service Discovery", "Apply rate-limit or drop rules at the perimeter."],
  "T1190": ["Initial Access", "Exploit Public-Facing Application", "Update IPS signatures."],
  "T1105": ["Command and Control", "Ingress Tool Transfer", "Block URL/domain at proxy; hunt for downloads."],
  "T1568.002": ["Command and Control", "Dynamic Resolution: Domain Generation Algorithms", "Sinkhole / block at DNS."],
  "T1059": ["Execution", "Command and Scripting Interpreter", "Push the hash to endpoint EDR agents for blocking / isolation."],
  "T1486": ["Impact", "Data Encrypted for Impact", "Push the hash to endpoint EDR agents for system isolation."],
};

async function mitreView() {
  try {
    const d = await api("/api/iocs?page_size=100"), groups = {};
    d.items.filter((i) => i.mitre_technique).forEach((i) => (groups[i.mitre_technique] ||= []).push(i));
    const ids = Object.keys(groups).sort((a, b) => groups[b].length - groups[a].length);
    const cards = ids.map((id) => { const t = TECHNIQUES[id] || ["", "", ""], items = groups[id];
      return h("div", { class: "card" }, h("div", { class: "row" }, h("b", {}, id), h("span", { class: "muted" }, t[0]), h("span", { class: "badge Unknown" }, items.length + " IOC" + (items.length === 1 ? "" : "s"))),
        h("div", {}, t[1]), h("p", { class: "muted" }, "Defence: " + t[2]),
        ...items.slice(0, 5).map((i) => h("div", { class: "row" }, h("span", { class: "mono" }, i.value), badge(i.verdict), i.risk_score.toFixed(1))),
        items.length > 5 ? h("p", { class: "muted" }, "+" + (items.length - 5) + " more") : null); });
    view(h("h2", {}, "MITRE ATT&CK coverage"), h("p", { class: "muted" }, "Techniques mapped from the " + d.items.length + " most recent indicators."),
      ids.length ? h("div", { class: "grid" }, ...cards) : h("p", { class: "muted" }, "No mapped techniques yet - analyze or sync some indicators first."));
  } catch (e) { fail(e); }
}

async function indicators() {
  const q = h("input", { placeholder: "Search indicators..." }), v = h("select", {}, ...["", "Malicious", "Suspicious", "Benign", "Unknown"].map((x) => h("option", { value: x }, x || "All verdicts")));
  const box = h("div", {});
  const load = async () => { try { const d = await api("/api/iocs?page_size=100&q=" + encodeURIComponent(q.value) + "&verdict=" + encodeURIComponent(v.value)); box.replaceChildren(h("p", { class: "muted" }, d.total + " indicators"), iocTable(d.items)); } catch (e) { box.replaceChildren(h("p", { class: "msg" }, e.message)); } };
  const emsg = h("span", { class: "muted" });
  const exp = (fmt, name) => () => download("/api/iocs?format=" + fmt + "&q=" + encodeURIComponent(q.value) + "&verdict=" + encodeURIComponent(v.value), name, emsg);
  q.oninput = load; v.onchange = load;
  view(h("div", { class: "row" }, q, v), h("div", { class: "row" }, h("button", { class: "btn small ghost", id: "exp-csv", onclick: exp("csv", "threatlens_iocs.csv") }, "Export CSV"),
    h("button", { class: "btn small ghost", id: "exp-stix", onclick: exp("stix", "threatlens_iocs.stix.json") }, "Export STIX 2.1"), emsg), box); load();
}

async function alerts() {
  try {
    const list = await api("/api/alerts");
    const rows = list.map((a) => {
      const sel = h("select", {}, ...["Open", "Investigating", "Resolved"].map((s) => h("option", { value: s, ...(s === a.status ? { selected: "" } : {}) }, s)));
      const notes = h("input", { value: a.notes || "", placeholder: "Analyst notes" }), msg = h("span", { class: "msg" });
      const save = h("button", { class: "btn small", onclick: async () => { try { await api("/api/alerts/" + a.id, { method: "PATCH", body: JSON.stringify({ status: sel.value, notes: notes.value }) }); msg.className = "ok"; msg.textContent = "saved"; } catch (e) { msg.className = "msg"; msg.textContent = e.message; } } }, "Save");
      return h("tr", {}, h("td", {}, "#" + a.id), h("td", { class: "mono" }, a.ioc_value), h("td", {}, badge(a.severity)), h("td", {}, a.risk_score.toFixed(1)), h("td", {}, sel), h("td", {}, notes), h("td", {}, save, msg));
    });
    const amsg = h("span", { class: "muted" });
    view(h("div", { class: "row" }, h("h2", { style: "flex:1" }, "Alerts (score >= 60)"), amsg, h("button", { class: "btn small ghost", id: "exp-alerts", onclick: () => download("/api/alerts?format=csv", "threatlens_alerts.csv", amsg) }, "Export CSV")), h("div", { class: "card tablewrap" }, h("table", {}, h("tr", {}, ...["ID", "Indicator", "Severity", "Score", "Status", "Notes", ""].map((x) => h("th", {}, x))), ...rows)));
  } catch (e) { fail(e); }
}

async function feedsView() {
  try {
    const f = await api("/api/feeds/status"), msg = h("pre", { class: "mono muted" });
    const btn = role === "admin" ? h("button", { class: "btn", onclick: async () => { msg.textContent = "Syncing..."; try { msg.textContent = JSON.stringify((await api("/api/feeds/sync", { method: "POST" })).results, null, 1); } catch (e) { msg.textContent = e.message; } } }, "Sync now") : h("p", { class: "muted" }, "Only admins can trigger a sync.");
    view(h("h2", {}, "Threat feeds"), h("div", { class: "card tablewrap" }, h("table", {}, h("tr", {}, ...["Feed", "Category", "Last sync", "Records", "Status"].map((x) => h("th", {}, x))),
      ...f.map((x) => h("tr", {}, h("td", {}, x.name), h("td", {}, x.category), h("td", {}, x.last_sync || "never"), h("td", {}, x.ioc_count), h("td", {}, x.status))))), btn, msg);
  } catch (e) { fail(e); }
}

async function admin() {
  const out = h("pre", { class: "mono" }), label = h("input", { placeholder: "Invite label" }), r = h("select", {}, ...["analyst", "viewer", "admin"].map((x) => h("option", { value: x }, x))), uses = h("input", { type: "number", value: "1", min: "1" });
  view(h("h2", {}, "Create invite"), h("div", { class: "card" }, label, r, uses, h("button", { class: "btn", onclick: async () => { try { const d = await api("/api/invites", { method: "POST", body: JSON.stringify({ label: label.value, role: r.value, max_uses: +uses.value }) }); out.textContent = "Invite link:\n" + location.origin + "/?invite=" + d.token; } catch (e) { out.textContent = e.message; } } }, "Generate"), out));
}

async function auditView() {
  try {
    const d = await api("/api/auditlogs?limit=100");
    view(h("div", { class: "row" }, h("h2", { style: "flex:1" }, "Audit log"), h("button", { class: "btn small ghost", onclick: auditView }, "Refresh")),
      h("div", { class: "card tablewrap" }, h("table", {}, h("tr", {}, ...["Time", "User", "Action", "Details", "IP"].map((x) => h("th", {}, x))), ...d.map((l) => h("tr", {}, h("td", {}, l.timestamp), h("td", {}, l.username), h("td", {}, l.action), h("td", {}, l.details), h("td", {}, l.ip_address))))));
  } catch (e) { fail(e); }
}

if (token) { api("/api/auth/me").then((m) => start({ access_token: token, role: m.role, username: m.username })).catch(() => {}); }
