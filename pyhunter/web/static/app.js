"use strict";
/* PyHunter - tableau de bord (lecture seule).
 * Sécurité : les rapports contiennent des données contrôlées par l'attaquant (noms DNS, comptes,
 * lignes de journal). Tout le DOM est construit avec textContent / createTextNode : jamais d'insertion
 * de HTML brut, d'évaluation de code ni de style en ligne (la CSP les interdit). Les liens externes sont validés avant usage. */
(function () {

/* ------------------------------------------------------------------ constantes */
const SEVERITIES = ["critique", "haute", "moyenne", "faible"];
const SEV_LABEL = { critique: "Critique", haute: "Haute", moyenne: "Moyenne", faible: "Faible" };
const SEV_RANK = { critique: 3, haute: 2, moyenne: 1, faible: 0 };
const VERDICT_LABEL = { malveillant: "Malveillant", suspect: "Suspect", sain: "Sain", inconnu: "Inconnu",
  interne: "Interne", non_enrichi: "Non enrichi", invalide: "Invalide", erreur: "Erreur" };
const VERDICT_RANK = { malveillant: 5, suspect: 4, erreur: 3, invalide: 2, non_enrichi: 2, inconnu: 1, sain: 0, interne: 0 };
const VERDICT_COLOR = { malveillant: "critique", suspect: "haute", sain: "faible" };   // le reste : neutre
const TABS = [
  { id: "soc", label: "Vue SOC" }, { id: "synthese", label: "Synthèse" }, { id: "incidents", label: "Incidents" },
  { id: "alertes", label: "Alertes" }, { id: "ioc", label: "IOC" },
  { id: "mitre", label: "MITRE ATT&CK" }, { id: "preuves", label: "Preuves & méthode" },
];
const TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Initial Access / Persistence",
  "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
  "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"];
const ROW_CAP = 500;
const MAX_FILE = 100 * 1024 * 1024;
const MAX_HASH_FILE = 300 * 1024 * 1024;

const state = {
  report: null, name: "", reports: [], tab: "soc",
  alertFilter: { q: "", sev: "", rule: "", inc: "" }, sort: { key: "debut", dir: 1 },
  iocVerdict: "", drawerList: [], drawerIndex: -1, lastFocus: null,
};

/* ------------------------------------------------------------------ utilitaires DOM */
const $ = (id) => document.getElementById(id);

function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return n;
}

const SVGNS = "http://www.w3.org/2000/svg";
function svg(tag, props, ...kids) {
  const n = document.createElementNS(SVGNS, tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined) continue;
    if (k === "text") n.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, String(v));
  }
  for (const kid of kids.flat()) if (kid) n.append(kid);
  return n;
}

const arr = (v) => (Array.isArray(v) ? v : []);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

function fmtTime(iso) { return iso ? String(iso).replace("T", " ").replace("Z", "") : "—"; }
function fmtDur(ms) {
  if (!isFinite(ms) || ms < 0) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}
function fmtSize(n) {
  if (!isFinite(n)) return "—";
  if (n < 1024) return `${n} o`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} Ko`;
  return `${(n / 1048576).toFixed(1)} Mo`;
}
function safeUrl(url, prefix) { return typeof url === "string" && url.startsWith(prefix) ? url : null; }
function attackUrl(id) {
  return /^T\d{4}(\.\d{3})?$/.test(id) ? `https://attack.mitre.org/techniques/${id.replace(".", "/")}/` : null;
}
function vtUrl(type, value) {
  if (!/^[A-Za-z0-9.:_-]+$/.test(value)) return null;
  const seg = type === "ip" ? "ip-address" : type === "domain" ? "domain" : null;
  return seg ? `https://www.virustotal.com/gui/${seg}/${encodeURIComponent(value)}` : null;
}
function extLink(href, text) {
  return href ? el("a", { href, target: "_blank", rel: "noopener noreferrer", text }) : el("span", { text });
}

function sevBadge(s) { return el("span", { class: `badge bg-${s}`, text: SEV_LABEL[s] || s }); }
function verdictBadge(v) {
  return el("span", { class: `badge bg-${VERDICT_COLOR[v] || "neutre"}`, text: VERDICT_LABEL[v] || v });
}
function worstVerdict(a) {
  let best = "";
  for (const c of a.cti) if (!best || (VERDICT_RANK[c.statut] || 0) > (VERDICT_RANK[best] || 0)) best = c.statut;
  return VERDICT_LABEL[best] ? best : "";
}

let toastTimer = null;
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 2400);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copié dans le presse-papiers"); }
  catch (e) { toast("Copie impossible dans ce contexte"); }
}
function copyBtn(text, label) {
  return el("button", { class: "icon-btn", type: "button", "aria-label": `Copier ${label || text}`,
    title: "Copier", onclick: (ev) => { ev.stopPropagation(); copy(text); }, text: "Copier" });
}
function download(filename, content, mime) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = el("a", { href: url, download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function csvSafe(v) {              // neutralise l'injection de formules (= + - @) dans Excel/LibreOffice
  const s = v === null || v === undefined ? "" : String(v);
  return /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
}
function csvCell(v) { return `"${csvSafe(v).replace(/"/g, '""')}"`; }

/* ------------------------------------------------------------------ normalisation (entrée non fiable) */
function normalize(raw) {
  if (!isObj(raw) || !Array.isArray(raw.alertes))
    throw new Error("Ce fichier n'est pas un rapport PyHunter (clé « alertes » absente).");
  const r = { meta: isObj(raw.meta) ? raw.meta : {}, incidents: [], alertes: [], ioc: [],
    mitre: arr(raw.mitre_attack).filter(isObj), actions: arr(raw.actions_recommandees).map(String) };
  r.alertes = raw.alertes.filter(isObj).map((a, i) => ({
    ...a, _i: i, id: String(a.id ?? "?"), titre: String(a.titre ?? ""),
    severite: SEV_RANK[a.severite] !== undefined ? a.severite : "faible",
    preuves: arr(a.preuves).map(String), reponse: arr(a.reponse).map(String),
    cti: arr(a.cti).filter(isObj), iocs: arr(a.iocs).filter(isObj), incident: String(a.incident || ""),
    t0: Date.parse(a.debut), t1: Date.parse(a.fin), nombre: Number(a.nombre) || 0,
    src_ip: String(a.src_ip ?? "—"), dst_ip: a.dst_ip ? String(a.dst_ip) : "", resume: String(a.resume ?? ""),
    attack: String(a.attack ?? ""), seuil: String(a.seuil ?? ""), source: String(a.source ?? ""),
    debut: String(a.debut ?? ""), fin: String(a.fin ?? ""),
  }));
  r.alertes.forEach((a) => {
    a._hay = [a.id, a.titre, a.resume, a.src_ip, a.dst_ip, a.attack, a.incident, a.preuves.join(" ")]
      .join("\n").toLowerCase();
  });
  r.ioc = arr(raw.ioc).filter(isObj).map((i) => ({
    ...i, type: String(i.type ?? ""), valeur: String(i.valeur ?? ""),
    statut: VERDICT_LABEL[i.statut] ? i.statut : "inconnu",
  }));
  r.incidents = arr(raw.incidents).filter(isObj).map((n) => ({
    ...n, id: String(n.id ?? ""), severite: SEV_RANK[n.severite] !== undefined ? n.severite : "faible",
    adresses: arr(n.adresses).map(String), tactiques: arr(n.tactiques).map(String),
    alertes: arr(n.alertes).map(String), chronologie: arr(n.chronologie).filter(isObj),
    debut: String(n.debut ?? ""), fin: String(n.fin ?? ""),
  }));
  r.counts = {};
  SEVERITIES.forEach((s) => { r.counts[s] = r.alertes.filter((a) => a.severite === s).length; });
  r.malicious = r.ioc.filter((i) => i.statut === "malveillant").length;
  return r;
}

/* ------------------------------------------------------------------ composants communs */
function empty(msg) { return el("p", { class: "empty", text: msg }); }
function panel(title, ...body) {
  return el("section", { class: "panel" }, title ? el("h3", { text: title }) : null, ...body);
}
function kv(pairs) {
  const dl = el("dl", { class: "kv" });
  for (const [k, v] of pairs) dl.append(el("dt", { text: k }), el("dd", {}, v === "" || v === null || v === undefined ? "—" : v));
  return dl;
}
function hbarRow(label, value, max, color, onClick) {
  const fill = el("span", { class: `hbar-fill bg-${color}` });
  fill.style.width = `${max ? Math.max(3, (value / max) * 100) : 0}%`;
  return el(onClick ? "button" : "div", { class: "hbar", type: onClick ? "button" : null, onclick: onClick },
    el("span", { class: "hbar-label", text: label }), el("span", { class: "hbar-track" }, fill),
    el("span", { class: "hbar-val", text: String(value) }));
}

/* ------------------------------------------------------------------ graphiques SVG */
function donut(counts, total) {
  const R = 52, C = 2 * Math.PI * R;
  const root = svg("svg", { viewBox: "0 0 140 140", class: "donut", role: "img",
    "aria-label": `Répartition des ${total} alertes par sévérité` });
  const g = svg("g", { transform: "rotate(-90 70 70)" });
  g.append(svg("circle", { cx: 70, cy: 70, r: R, class: "donut-bg", "stroke-width": 18, fill: "none" }));
  let offset = 0;
  for (const s of SEVERITIES) {
    const n = counts[s]; if (!n) continue;
    const len = (n / total) * C;
    g.append(svg("circle", { cx: 70, cy: 70, r: R, fill: "none", "stroke-width": 18, class: `stroke-${s}`,
      "stroke-dasharray": `${len} ${C - len}`, "stroke-dashoffset": -offset }));
    offset += len;
  }
  root.append(g,
    svg("text", { x: 70, y: 70, class: "donut-n", "text-anchor": "middle", "dominant-baseline": "central", text: String(total) }),
    svg("text", { x: 70, y: 90, class: "donut-l", "text-anchor": "middle", text: "alertes" }));
  return root;
}

function timelineChart(r, onPick) {
  const items = r.alertes.filter((a) => isFinite(a.t0));
  if (!items.length) return empty("Aucune alerte horodatée.");
  let min = Math.min(...items.map((a) => a.t0));
  let max = Math.max(...items.map((a) => (isFinite(a.t1) ? a.t1 : a.t0)));
  if (max - min < 60000) { min -= 30000; max += 30000; } else { const pad = (max - min) * 0.04; min -= pad; max += pad; }
  const lanes = [...new Set(items.map((a) => a.id))].sort();
  const W = 920, laneH = 36, left = 92, right = 16, top = 10, axis = 28, H = top + lanes.length * laneH + axis;
  const x = (t) => left + ((t - min) / (max - min)) * (W - left - right);
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "group",
    "aria-label": "Chronologie des alertes par règle" });
  lanes.forEach((id, i) => {
    const y = top + i * laneH;
    root.append(svg("line", { x1: left, x2: W - right, y1: y + laneH, y2: y + laneH, class: "grid" }),
      svg("text", { x: left - 8, y: y + laneH / 2, class: "lane-label", "text-anchor": "end",
        "dominant-baseline": "central", text: id }));
  });
  for (let k = 0; k <= 5; k++) {
    const t = min + ((max - min) * k) / 5, px = x(t);
    root.append(svg("line", { x1: px, x2: px, y1: top, y2: H - axis, class: "grid v" }),
      svg("text", { x: px, y: H - 8, class: "tick", "text-anchor": k === 5 ? "end" : "middle",
        text: new Date(t).toISOString().slice(11, 19) }));
  }
  items.forEach((a) => {
    const i = lanes.indexOf(a.id);
    const x0 = x(a.t0), w = Math.max(9, x(isFinite(a.t1) ? a.t1 : a.t0) - x0);
    const rect = svg("rect", { x: x0, y: top + i * laneH + 7, width: w, height: laneH - 14, rx: 4,
      class: `bar fill-${a.severite}`, tabindex: 0, role: "button",
      "aria-label": `${a.id} ${SEV_LABEL[a.severite]} depuis ${a.src_ip}, ${fmtTime(a.debut)}`,
      onclick: () => onPick(a),
      onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); onPick(a); } } },
      svg("title", { text: `${a.id} · ${SEV_LABEL[a.severite]}\n${a.src_ip}\n${fmtTime(a.debut)} → ${fmtTime(a.fin)}` }));
    root.append(rect);
  });
  return el("div", { class: "chart-wrap" }, root);
}

/* ------------------------------------------------------------------ navigation */
function setTab(id) {
  state.tab = id;
  history.replaceState(null, "", `#${id}`);
  closeDrawer(true);
  render();
  window.scrollTo(0, 0);
}
function goAlerts(filter) {
  state.alertFilter = Object.assign({ q: "", sev: "", rule: "", inc: "" }, filter);
  setTab("alertes");
}
function goIoc(verdict) { state.iocVerdict = verdict || ""; setTab("ioc"); }
function alertsFor(list) { return [...list].sort((a, b) => (a.t0 || 0) - (b.t0 || 0)); }

/* ------------------------------------------------------------------ vue : synthèse */
function viewSynthese(r) {
  const root = el("div", { class: "stack" });
  const comp = r.incidents.filter((i) => i.compromission_probable);
  if (comp.length) root.append(el("div", { class: "banner danger", role: "status" },
    el("strong", { text: `${comp.length} incident(s) avec compromission probable` }),
    ` : ${comp.map((i) => i.id).join(", ")}. À traiter en priorité. `,
    el("button", { class: "link", type: "button", onclick: () => setTab("incidents"), text: "Voir les incidents" })));
  if (!r.alertes.length) root.append(el("div", { class: "banner ok", text: "Aucune alerte : aucun seuil de règle n'a été franchi." }));

  const kpi = (label, value, cls, onClick) => el(onClick ? "button" : "div",
    { class: `kpi ${cls || ""}`, type: onClick ? "button" : null, onclick: onClick },
    el("span", { class: "kpi-v", text: String(value) }), el("span", { class: "kpi-l", text: label }));
  root.append(el("div", { class: "kpis" },
    kpi("Incidents", r.incidents.length, "", () => setTab("incidents")),
    kpi("Alertes", r.alertes.length, "", () => goAlerts({})),
    ...SEVERITIES.map((s) => kpi(SEV_LABEL[s], r.counts[s], `accent-${s}`, () => goAlerts({ sev: s }))),
    kpi("IOC malveillants", r.malicious, r.malicious ? "accent-critique" : "", () => goIoc("malveillant")),
    kpi("Événements analysés", r.meta.evenements_total ?? "—", "")));

  const total = r.alertes.length;
  const legend = el("ul", { class: "legend" }, SEVERITIES.map((s) => el("li", {},
    el("button", { class: "link", type: "button", onclick: () => goAlerts({ sev: s }) },
      el("span", { class: `dot bg-${s}` }), `${SEV_LABEL[s]} : ${r.counts[s]}`))));
  root.append(el("div", { class: "cols" },
    panel("Répartition par sévérité", total ? el("div", { class: "donut-row" }, donut(r.counts, total), legend) : empty("Aucune alerte.")),
    panel("Sources les plus actives", topSources(r))));

  root.append(panel("Chronologie des alertes (cliquer une barre pour le détail)",
    timelineChart(r, (a) => openAlert(a, alertsFor(r.alertes)))));

  const tacs = {};
  r.mitre.forEach((t) => { const k = String(t.tactique ?? "Inconnue"); tacs[k] = (tacs[k] || 0) + (Number(t.alertes) || 0); });
  const tacMax = Math.max(0, ...Object.values(tacs));
  root.append(el("div", { class: "cols" },
    panel("Tactiques ATT&CK observées", Object.keys(tacs).length
      ? el("div", { class: "hbars" }, Object.entries(tacs).sort((a, b) => b[1] - a[1])
        .map(([k, v]) => hbarRow(k, v, tacMax, "accent", () => setTab("mitre")))) : empty("Aucune technique observée.")),
    panel("Actions prioritaires", r.actions.length
      ? el("ol", { class: "actions" }, r.actions.slice(0, 6).map((a) => el("li", { text: a }))) : empty("Aucune action recommandée."))));
  return root;
}

function topSources(r) {
  const by = new Map();
  r.alertes.forEach((a) => {
    const e = by.get(a.src_ip) || { n: 0, sev: "faible" };
    e.n++; if (SEV_RANK[a.severite] > SEV_RANK[e.sev]) e.sev = a.severite;
    by.set(a.src_ip, e);
  });
  const rows = [...by.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, 6);
  if (!rows.length) return empty("Aucune source.");
  const max = rows[0][1].n;
  return el("div", { class: "hbars" }, rows.map(([ip, e]) => hbarRow(ip, e.n, max, e.sev, () => goAlerts({ q: ip }))));
}

/* ------------------------------------------------------------------ vue : incidents */
function viewIncidents(r) {
  if (!r.incidents.length) return empty("Aucun incident corrélé.");
  const root = el("div", { class: "stack" },
    el("p", { class: "note", text: "Regroupement par adresse IP commune : indice de corrélation à valider par l'analyste, pas une preuve d'unicité de l'attaquant." }));
  r.incidents.forEach((inc) => {
    const members = r.alertes.filter((a) => a.incident === inc.id);
    const dur = Date.parse(inc.fin) - Date.parse(inc.debut);
    const steps = el("ol", { class: "vtimeline" }, inc.chronologie.map((c) => {
      const tech = String(c.technique ?? ""), match = r.alertes.find((a) => a.id === c.regle && a.debut === c.debut);
      return el("li", { class: `step accent-${SEV_RANK[c.severite] !== undefined ? c.severite : "faible"}` },
        el("time", { text: fmtTime(String(c.debut ?? "")) }),
        el("div", {}, el("strong", { text: String(c.regle ?? "") }), ` · ${String(c.titre ?? "")}`),
        el("div", { class: "muted" }, `${String(c.tactique ?? "")} · `, extLink(attackUrl(tech), tech)),
        match ? el("button", { class: "link", type: "button", onclick: () => openAlert(match, alertsFor(members)), text: "Détail de l'alerte" }) : null);
    }));
    root.append(el("article", { class: `card accent-${inc.severite}` },
      el("header", { class: "card-head" },
        el("h3", { text: inc.id }), sevBadge(inc.severite),
        inc.compromission_probable ? el("span", { class: "badge bg-critique", text: "Compromission probable" }) : null,
        el("span", { class: "grow" }),
        el("button", { class: "btn small", type: "button", onclick: () => goAlerts({ inc: inc.id }), text: `Voir les ${members.length} alerte(s)` })),
      el("p", { class: "muted" }, `${fmtTime(inc.debut)} → ${fmtTime(inc.fin)} (${fmtDur(dur)}) · ${inc.tactiques.join(" → ")}`),
      el("div", { class: "chips" }, inc.adresses.map((ip) => el("button", { class: "chip", type: "button",
        title: "Filtrer les alertes sur cette adresse", onclick: () => goAlerts({ q: ip }), text: ip }))),
      steps));
  });
  return root;
}

/* ------------------------------------------------------------------ vue : alertes */
function filteredAlerts(r) {
  const f = state.alertFilter, q = f.q.trim().toLowerCase();
  const list = r.alertes.filter((a) => (!f.sev || a.severite === f.sev) && (!f.rule || a.id === f.rule) &&
    (!f.inc || a.incident === f.inc) && (!q || a._hay.includes(q)));
  const { key, dir } = state.sort;
  const val = { sev: (a) => SEV_RANK[a.severite], debut: (a) => a.t0 || 0, id: (a) => a.id, incident: (a) => a.incident,
    src: (a) => a.src_ip, nombre: (a) => a.nombre }[key] || ((a) => a.t0 || 0);
  list.sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * dir; });
  return list;
}

function viewAlertes(r) {
  const f = state.alertFilter;
  const search = el("input", { type: "search", id: "alert-search", placeholder: "Rechercher (IP, règle, compte, preuve…)  [/]",
    "aria-label": "Rechercher dans les alertes", value: f.q, oninput: (ev) => { f.q = ev.target.value; renderAlertTable(r); } });
  const select = (id, label, opts, key) => el("select", { id, "aria-label": label,
    onchange: (ev) => { f[key] = ev.target.value; renderAlertTable(r); } },
    el("option", { value: "", text: label }),
    opts.map(([v, t]) => el("option", { value: v, text: t, selected: f[key] === v ? true : null })));
  const rules = [...new Set(r.alertes.map((a) => a.id))].sort().map((v) => [v, v]);
  const incs = r.incidents.map((i) => [i.id, i.id]);
  const root = el("div", { class: "stack" },
    el("div", { class: "toolbar" }, search,
      select("f-sev", "Toutes sévérités", SEVERITIES.map((s) => [s, SEV_LABEL[s]]), "sev"),
      select("f-rule", "Toutes règles", rules, "rule"),
      select("f-inc", "Tous incidents", incs, "inc"),
      el("button", { class: "btn", type: "button", onclick: () => { state.alertFilter = { q: "", sev: "", rule: "", inc: "" }; render(); }, text: "Réinitialiser" }),
      el("button", { class: "btn", type: "button", id: "btn-csv", text: "Exporter CSV" })),
    el("p", { id: "alert-count", class: "muted", "aria-live": "polite" }),
    el("div", { id: "alert-table", class: "table-wrap" }));
  queueMicrotask(() => renderAlertTable(r));
  return root;
}

function renderAlertTable(r) {
  const list = filteredAlerts(r);
  state.visible = list;
  const shown = list.slice(0, ROW_CAP);
  $("alert-count").textContent = `${list.length} alerte(s) sur ${r.alertes.length}` +
    (list.length > ROW_CAP ? ` · affichage limité aux ${ROW_CAP} premières lignes, affinez les filtres` : "");
  $("btn-csv").onclick = () => exportCsv(list);
  const cols = [["sev", "Sévérité"], ["debut", "Début (UTC)"], ["id", "Règle"], ["incident", "Incident"],
    ["src", "Source"], [null, "Cible"], ["nombre", "Nb"], [null, "Résumé"], [null, "CTI"]];
  const head = el("tr", {}, cols.map(([key, label]) => {
    if (!key) return el("th", { scope: "col", text: label });
    const active = state.sort.key === key;
    return el("th", { scope: "col", "aria-sort": active ? (state.sort.dir > 0 ? "ascending" : "descending") : "none" },
      el("button", { class: "th-btn", type: "button", onclick: () => {
        state.sort = { key, dir: active ? -state.sort.dir : 1 }; renderAlertTable(r); },
      text: label + (active ? (state.sort.dir > 0 ? " ▲" : " ▼") : "") }));
  }));
  const body = el("tbody", {}, shown.map((a) => {
    const w = worstVerdict(a);
    const tr = el("tr", { class: `row accent-${a.severite}`, tabindex: 0, "aria-label": `${a.id}, ${SEV_LABEL[a.severite]}, ouvrir le détail`,
      onclick: () => openAlert(a, list),
      onkeydown: (ev) => { if (ev.key === "Enter") openAlert(a, list); } },
      el("td", {}, sevBadge(a.severite)), el("td", { class: "mono nowrap", text: fmtTime(a.debut) }),
      el("td", {}, el("strong", { text: a.id })), el("td", { text: a.incident || "—" }),
      el("td", { class: "mono", text: a.src_ip }), el("td", { class: "mono", text: a.dst_ip || "—" }),
      el("td", { class: "num", text: String(a.nombre) }), el("td", { class: "summary", text: a.resume }),
      el("td", {}, w ? verdictBadge(w) : "—"));
    return tr;
  }));
  const wrap = $("alert-table");
  wrap.replaceChildren(list.length ? el("table", { class: "data" }, el("thead", {}, head), body) : empty("Aucune alerte ne correspond aux filtres."));
}

function exportCsv(list) {
  const cols = ["id", "titre", "severite", "attack", "src_ip", "dst_ip", "debut", "fin", "nombre", "incident", "resume"];
  const lines = [cols.join(",")].concat(list.map((a) => cols.map((c) => csvCell(a[c])).join(",")));
  download("alertes_filtrees.csv", "\uFEFF" + lines.join("\r\n"), "text/csv;charset=utf-8");
  toast(`${list.length} alerte(s) exportée(s)`);
}

/* ------------------------------------------------------------------ tiroir de détail */
function openAlert(a, list) {
  state.drawerList = list && list.includes(a) ? list : [a];
  state.drawerIndex = state.drawerList.indexOf(a);
  if (!state.lastFocus) state.lastFocus = document.activeElement;
  renderDrawer();
}
function closeDrawer(silent) {
  const d = $("drawer");
  if (d.hidden) return;
  d.hidden = true; d.replaceChildren();
  document.body.classList.remove("drawer-open");
  if (!silent && state.lastFocus && state.lastFocus.focus) state.lastFocus.focus();
  state.lastFocus = null;
}
function stepDrawer(delta) {
  const i = state.drawerIndex + delta;
  if (i >= 0 && i < state.drawerList.length) { state.drawerIndex = i; renderDrawer(); }
}
function renderDrawer() {
  const a = state.drawerList[state.drawerIndex], d = $("drawer");
  if (!a) return;
  const tech = attackUrl(a.attack);
  const dur = a.t1 - a.t0;
  d.replaceChildren(
    el("header", { class: `drawer-head accent-${a.severite}` },
      el("div", {}, el("h2", { id: "drawer-title", text: `${a.id} · ${a.titre}` }), el("div", { class: "chips" }, sevBadge(a.severite), a.incident ? el("span", { class: "badge bg-neutre", text: a.incident }) : null)),
      el("div", { class: "drawer-nav" },
        el("button", { class: "btn small", type: "button", "aria-label": "Alerte précédente", disabled: state.drawerIndex <= 0 ? true : null, onclick: () => stepDrawer(-1), text: "←" }),
        el("span", { class: "muted", text: `${state.drawerIndex + 1}/${state.drawerList.length}` }),
        el("button", { class: "btn small", type: "button", "aria-label": "Alerte suivante", disabled: state.drawerIndex >= state.drawerList.length - 1 ? true : null, onclick: () => stepDrawer(1), text: "→" }),
        el("button", { class: "btn small", type: "button", id: "drawer-close", "aria-label": "Fermer le détail", onclick: () => closeDrawer(), text: "Fermer" }))),
    el("div", { class: "drawer-body" },
      el("p", { class: "lead", text: a.resume }),
      kv([["Période (UTC)", `${fmtTime(a.debut)} → ${fmtTime(a.fin)} (${fmtDur(dur)})`], ["Règle déclenchée", a.seuil],
        ["Source de données", a.source], ["Adresse source", el("span", { class: "mono" }, a.src_ip, " ", copyBtn(a.src_ip))],
        ["Cible", a.dst_ip ? el("span", { class: "mono", text: a.dst_ip }) : "—"], ["Volume", String(a.nombre)],
        ["ATT&CK", el("span", {}, extLink(tech, a.attack), " · ", String(state.report.mitre.find((t) => t.id === a.attack)?.nom ?? ""))]]),
      el("h3", { text: "Renseignement (CTI)" }),
      a.cti.length ? el("ul", { class: "cti" }, a.cti.map((c) => el("li", {},
        el("span", { class: "mono", text: String(c.valeur ?? "") }), " ", verdictBadge(VERDICT_LABEL[c.statut] ? c.statut : "inconnu"),
        el("span", { class: "muted", text: ` ${c.malicious ?? "—"} moteur(s) malveillant(s) · source : ${c.source ?? "—"}${c.erreur ? " · " + c.erreur : ""}` }))))
        : empty("Aucun IOC associé."),
      el("h3", {}, "Preuves ", copyBtn(a.preuves.join("\n"), "les preuves")),
      el("pre", { class: "evidence", tabindex: 0, text: a.preuves.join("\n") || "—" }),
      el("h3", { text: "Réponse recommandée" }),
      a.reponse.length ? el("ol", { class: "actions" }, a.reponse.map((x) => el("li", { text: x }))) : empty("Aucune action définie pour cette règle."),
      a.incident ? el("button", { class: "btn", type: "button", onclick: () => goAlerts({ inc: a.incident }), text: `Toutes les alertes de ${a.incident}` }) : null));
  d.hidden = false;
  document.body.classList.add("drawer-open");
  $("drawer-close").focus();
}

/* ------------------------------------------------------------------ vue : IOC */
function viewIoc(r) {
  if (!r.ioc.length) return empty("Aucun indicateur de compromission.");
  const links = new Map();
  r.alertes.forEach((a) => a.iocs.forEach((i) => {
    const k = `${i.type}:${String(i.valeur ?? "").toLowerCase()}`;
    if (!links.has(k)) links.set(k, new Set());
    links.get(k).add(a.id);
  }));
  const counts = {};
  r.ioc.forEach((i) => { counts[i.statut] = (counts[i.statut] || 0) + 1; });
  const chip = (v, label, n) => el("button", { class: `chip ${state.iocVerdict === v ? "active" : ""}`, type: "button",
    "aria-pressed": String(state.iocVerdict === v), onclick: () => { state.iocVerdict = v; render(); }, text: `${label} (${n})` });
  const list = r.ioc.filter((i) => !state.iocVerdict || i.statut === state.iocVerdict)
    .sort((a, b) => (VERDICT_RANK[b.statut] || 0) - (VERDICT_RANK[a.statut] || 0));
  const rows = list.map((i) => {
    const rules = [...(links.get(`${i.type}:${i.valeur.toLowerCase()}`) || [])].sort();
    return el("tr", {},
      el("td", { text: i.type }),
      el("td", { class: "mono" }, i.valeur, " ", copyBtn(i.valeur)),
      el("td", {}, verdictBadge(i.statut), i.perime ? el("span", { class: "muted", text: " (périmé)" }) : null),
      el("td", { class: "num", text: `${i.malicious ?? "—"} / ${i.suspicious ?? "—"}` }),
      el("td", { text: String(i.pays ?? "—") }), el("td", { text: String(i.proprietaire ?? "—") }),
      el("td", {}, String(i.source ?? "—"), i.erreur ? el("div", { class: "muted", text: String(i.erreur) }) : null),
      el("td", {}, el("div", { class: "chips" }, rules.map((id) => el("button", { class: "chip", type: "button",
        onclick: () => goAlerts({ rule: id, q: i.valeur }), text: id })))),
      el("td", {}, i.statut === "interne" ? "—" : extLink(vtUrl(i.type, i.valeur), "VirusTotal ↗")));
  });
  return el("div", { class: "stack" },
    el("p", { class: "note", text: "« Non enrichi », « invalide » ou « inconnu » ne signifie pas « sain » : l'absence de verdict n'est pas une preuve d'innocuité." }),
    el("div", { class: "chips" }, chip("", "Tous", r.ioc.length),
      Object.keys(VERDICT_LABEL).filter((v) => counts[v]).map((v) => chip(v, VERDICT_LABEL[v], counts[v]))),
    el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["Type", "Valeur", "Verdict", "Malv. / susp.", "Pays", "Propriétaire", "Source", "Règles liées", "Lien"]
        .map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows))));
}

/* ------------------------------------------------------------------ vue : MITRE */
function viewMitre(r) {
  if (!r.mitre.length) return empty("Aucune technique ATT&CK observée.");
  const groups = new Map();
  r.mitre.forEach((t) => { const k = String(t.tactique ?? "Inconnue"); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(t); });
  const order = (k) => { const i = TACTIC_ORDER.indexOf(k); return i < 0 ? 99 : i; };
  const max = Math.max(1, ...r.mitre.map((t) => Number(t.alertes) || 0));
  const cols = [...groups.entries()].sort((a, b) => order(a[0]) - order(b[0])).map(([tactic, techs]) =>
    el("section", { class: "tactic" }, el("h3", { text: tactic }),
      techs.map((t) => {
        const n = Number(t.alertes) || 0, heat = Math.min(4, Math.ceil((n / max) * 4));
        return el("article", { class: `tile heat-${heat}` },
          el("div", { class: "tile-id" }, extLink(safeUrl(t.url, "https://attack.mitre.org/"), String(t.id ?? ""))),
          el("div", { text: String(t.nom ?? "") }),
          el("div", { class: "muted", text: `${n} alerte(s) · ${arr(t.regles).join(", ")}` }),
          el("button", { class: "link", type: "button", onclick: () => goAlerts({ q: String(t.id ?? "") }), text: "Voir les alertes" }));
      })));
  return el("div", { class: "stack" },
    el("p", { class: "note", text: "Techniques observées, groupées par tactique. L'intensité de la couleur reflète le nombre d'alertes." }),
    el("div", { class: "matrix" }, cols));
}

/* ------------------------------------------------------------------ vue : preuves & méthode */
function viewPreuves(r) {
  const m = r.meta, integ = arr(m.integrite).filter(isObj);
  const result = el("div", { id: "verify-result", "aria-live": "polite" });
  const picker = el("input", { type: "file", id: "verify-file", "aria-label": "Fichier à vérifier",
    onchange: async (ev) => {
      const f = ev.target.files[0]; if (!f) return;
      result.replaceChildren();
      if (!(window.crypto && crypto.subtle)) return result.append(el("div", { class: "banner warn", text: "Calcul SHA-256 indisponible dans ce contexte (HTTPS ou localhost requis)." }));
      if (f.size > MAX_HASH_FILE) return result.append(el("div", { class: "banner warn", text: `Fichier trop volumineux pour un calcul dans le navigateur (> ${fmtSize(MAX_HASH_FILE)}).` }));
      result.append(el("p", { class: "muted", text: "Calcul en cours…" }));
      const digest = await crypto.subtle.digest("SHA-256", await f.arrayBuffer());
      const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
      const hit = integ.filter((x) => String(x.sha256).toLowerCase() === hex);
      result.replaceChildren(hit.length
        ? el("div", { class: "banner ok" }, el("strong", { text: "Intégrité confirmée : " }), `${f.name} correspond à ${hit.map((x) => `${x.role} (${x.fichier})`).join(", ")}.`)
        : el("div", { class: "banner danger" }, el("strong", { text: "Aucune correspondance : " }), "ce fichier a été modifié ou n'est pas celui qui a été analysé."),
      el("p", { class: "mono muted", text: `SHA-256 calculé : ${hex}` }));
    } });
  return el("div", { class: "stack" },
    panel("Rapport", kv([["Outil", `${m.outil ?? "PyHunter"} ${m.version ?? ""}`], ["Généré le (UTC)", fmtTime(m.genere_le)],
      ["Fichier de règles", String(m.regles ?? "—")], ["Mode d'enrichissement", String(m.mode_enrichissement ?? "—")],
      ["Événements analysés", String(m.evenements_total ?? "—")], ["Écartés par l'allowlist", String(m.ignores_allowlist ?? 0)],
      ["Entrées", Object.entries(isObj(m.entrees) ? m.entrees : {}).map(([k, v]) => `${k} (${v})`).join(" · ")]])),
    panel("Intégrité des preuves (chaîne de conservation)", integ.length
      ? el("div", { class: "table-wrap" }, el("table", { class: "data" },
        el("thead", {}, el("tr", {}, ["Rôle", "Fichier", "Taille", "Modifié le (UTC)", "SHA-256"].map((h) => el("th", { scope: "col", text: h })))),
        el("tbody", {}, integ.map((x) => el("tr", {}, el("td", { text: String(x.role ?? "") }), el("td", { text: String(x.fichier ?? "") }),
          el("td", { class: "num", text: fmtSize(Number(x.taille_octets)) }), el("td", { class: "mono nowrap", text: fmtTime(x.modifie_le) }),
          el("td", { class: "mono hash" }, String(x.sha256 ?? ""), " ", copyBtn(String(x.sha256 ?? ""), "l'empreinte")))))))
      : empty("Ce rapport ne contient pas d'empreintes (généré par une version antérieure à 1.1).")),
    panel("Vérifier un fichier", el("p", { class: "muted", text: "Sélectionnez un fichier local : son SHA-256 est calculé dans votre navigateur (rien n'est envoyé) puis comparé aux empreintes ci-dessus." }), picker, result),
    panel("Limites de l'analyse", el("ul", { class: "limits" },
      ["Les détections reposent sur des seuils configurables : faux positifs et faux négatifs restent possibles, à valider par l'analyste.",
       "Un brute force distribué ou très lent (sous le seuil par adresse) n'est pas détecté.",
       "L'entropie DNS n'est pas fiable sur des noms courts ; la détection exige plusieurs requêtes suspectes.",
       "Les incidents sont regroupés par adresse commune : un hôte partagé peut relier à tort deux attaques distinctes.",
       "Un IOC non enrichi n'est pas un IOC sain."].map((t) => el("li", { text: t })))));
}

/* ================================================================== VUE SOC (ajout)
 * Vue globale pour l'analyste : niveau de menace (calcul transparent), progression de l'attaque sur la
 * kill chain ATT&CK, file de traitement priorisée avec triage persistant, plan de réponse, activité dans
 * le temps, entités, mode « live » et mode mur d'écran. Même règle de sécurité que le reste : tout le DOM
 * passe par textContent, et les commandes de confinement ne sont construites qu'à partir d'IP validées. */
const TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
  "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection",
  "Command and Control", "Exfiltration", "Impact"];
const LEVEL_LABEL = { critique: "CRITIQUE", haute: "ÉLEVÉ", moyenne: "MODÉRÉ", faible: "FAIBLE" };
const SEV_POINTS = { critique: 25, haute: 12, moyenne: 5, faible: 2 };
const STATUSES = [["nouveau", "Nouveau"], ["en_cours", "En cours"], ["confine", "Confiné"],
  ["resolu", "Résolu"], ["faux_positif", "Faux positif"]];
const CLOSED = new Set(["resolu", "faux_positif"]);
const LIVE_MS = 10000;
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6 = /^[0-9a-fA-F:]{2,39}$/;

const isoSec = (ms) => new Date(ms).toISOString().slice(0, 19).replace("T", " ");   // sans millisecondes

/* ---------- utilitaires réseau ---------- */
function ipVersion(ip) { return IPV4.test(ip) ? 4 : (IPV6.test(ip) && ip.includes(":") ? 6 : 0); }
function isInternalIp(ip) {
  if (IPV4.test(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  return /^(fe80|fc|fd|::1)/i.test(ip);
}
function blockCommands(ip) {          // uniquement pour une IP externe valide : jamais de texte libre dans la commande
  const v = ipVersion(ip);
  if (!v || isInternalIp(ip)) return [];
  return [
    ["Linux (nftables)", v === 4 ? `nft add rule inet filter input ip saddr ${ip} drop` : `nft add rule inet filter input ip6 saddr ${ip} drop`],
    ["Linux (iptables)", `${v === 4 ? "iptables" : "ip6tables"} -I INPUT -s ${ip} -j DROP`],
    ["Windows (pare-feu)", `netsh advfirewall firewall add rule name="PyHunter block ${ip}" dir=in action=block remoteip=${ip}`],
  ];
}

/* ---------- modèle de risque : formule simple et affichée (pas de score opaque) ---------- */
function riskModel(r) {
  const parts = [];
  let raw = 0;
  SEVERITIES.forEach((s) => {
    const n = r.counts[s];
    if (n) { raw += n * SEV_POINTS[s]; parts.push([`${n} alerte(s) ${SEV_LABEL[s].toLowerCase()} × ${SEV_POINTS[s]}`, n * SEV_POINTS[s]]); }
  });
  if (r.incidents.some((i) => i.compromission_probable)) { raw += 20; parts.push(["Compromission probable", 20]); }
  if (r.malicious) { raw += 10; parts.push(["IOC malveillant(s) confirmé(s)", 10]); }
  const score = Math.min(100, raw);
  return { raw, score, parts, level: score >= 75 ? "critique" : score >= 50 ? "haute" : score >= 25 ? "moyenne" : "faible" };
}
function socModel(r) {
  const ext = new Set(), int = new Set();
  r.alertes.forEach((a) => [a.src_ip, a.dst_ip].forEach((ip) => {
    if (ip && ipVersion(ip)) (isInternalIp(ip) ? int : ext).add(ip);
  }));
  const t0 = Math.min(...r.alertes.filter((a) => isFinite(a.t0)).map((a) => a.t0));
  const t1 = Math.max(...r.alertes.filter((a) => isFinite(a.t1)).map((a) => a.t1));
  return { ext, int, t0, t1, span: isFinite(t0) && isFinite(t1) ? t1 - t0 : NaN };
}

/* ---------- triage persistant (localStorage, par rapport) ---------- */
function triageKey() {
  const m = state.report.meta;
  return `pyhunter:triage:${m.genere_le || ""}:${m.evenements_total || 0}:${state.report.alertes.length}`;
}
function loadTriage() {
  try { const t = JSON.parse(localStorage.getItem(triageKey()) || "{}"); return isObj(t) ? t : {}; }
  catch (e) { return {}; }
}
function saveTriage(t) {
  try { localStorage.setItem(triageKey(), JSON.stringify(t)); }
  catch (e) { toast("Stockage local indisponible : le triage ne sera pas conservé"); }
}
function triageOf(id) {
  const t = loadTriage()[id];
  const e = isObj(t) ? t : {};
  return { statut: STATUSES.some((s) => s[0] === e.statut) ? e.statut : "nouveau",
    note: typeof e.note === "string" ? e.note.slice(0, 2000) : "", checks: isObj(e.checks) ? e.checks : {} };
}
function updateTriage(id, patch) {
  const all = loadTriage();
  all[id] = Object.assign(triageOf(id), patch);
  saveTriage(all);
}

/* ---------- priorisation des incidents ---------- */
function priorityRows(r) {
  return r.incidents.map((inc) => {
    const alerts = r.alertes.filter((a) => a.incident === inc.id);
    const malicious = alerts.some((a) => a.cti.some((c) => c.statut === "malveillant"));
    const score = Math.min(100, SEV_RANK[inc.severite] * 15 + (inc.compromission_probable ? 25 : 0)
      + (malicious ? 15 : 0) + Math.min(15, alerts.length * 2));
    const top = [...alerts].sort((a, b) => SEV_RANK[b.severite] - SEV_RANK[a.severite])[0];
    return { inc, alerts, malicious, score, statut: triageOf(inc.id).statut, next: top && top.reponse[0] ? top.reponse[0] : "" };
  }).sort((a, b) => (CLOSED.has(a.statut) - CLOSED.has(b.statut)) || b.score - a.score);
}
function prioClass(score) { return score >= 75 ? "critique" : score >= 50 ? "haute" : score >= 25 ? "moyenne" : "faible"; }

/* ---------- composants graphiques ---------- */
function gauge(rm) {
  const d = "M 10 64 A 50 50 0 0 1 110 64";
return svg("svg", { viewBox: "0 0 120 74", width: 170, height: 105, class: "gauge", role: "img",
    "aria-label": `Niveau de menace ${LEVEL_LABEL[rm.level]}, score ${rm.score} sur 100` },
    svg("path", { d, class: "gauge-bg", fill: "none", "stroke-width": 12, "stroke-linecap": "round", pathLength: 100 }),
    svg("path", { d, class: `gauge-fg stroke-${rm.level}`, fill: "none", "stroke-width": 12, "stroke-linecap": "round",
      pathLength: 100, "stroke-dasharray": `${rm.score} 100` }),
    svg("text", { x: 60, y: 56, class: "gauge-n", "text-anchor": "middle", text: String(rm.score) }),
    svg("text", { x: 60, y: 71, class: "gauge-l", "text-anchor": "middle", text: "/ 100" }));
}

function killChain(r) {
  const counts = {}, techs = {};
  r.mitre.forEach((t) => String(t.tactique ?? "").split(" / ").map((s) => s.trim()).filter(Boolean).forEach((tac) => {
    counts[tac] = (counts[tac] || 0) + (Number(t.alertes) || 0);
    (techs[tac] = techs[tac] || []).push(String(t.id ?? ""));
  }));
  const observed = TACTICS.filter((t) => counts[t]);
  const deepest = observed[observed.length - 1];
  const steps = TACTICS.map((t) => el("li", { class: `chain-step${counts[t] ? " on" : ""}${t === deepest ? " deepest" : ""}` },
    el("span", { class: "chain-name", text: t }),
    el("span", { class: "chain-n", text: counts[t] ? `${counts[t]} alerte(s)` : "—" }),
    counts[t] ? el("span", { class: "chain-t mono", text: [...new Set(techs[t])].join(" ") }) : null));
  const note = deepest
    ? `Étape la plus avancée observée : « ${deepest} » (${observed.length} tactique(s) sur ${TACTICS.length}). L'ordre de la chaîne est celui d'ATT&CK, pas la chronologie réelle (voir l'onglet Incidents).`
    : "Aucune tactique ATT&CK observée.";
  return el("div", {}, el("ol", { class: "chain" }, steps), el("p", { class: "note", text: note }));
}

function activityChart(r) {
  const items = r.alertes.filter((a) => isFinite(a.t0));
  if (!items.length) return empty("Aucune alerte horodatée.");
  let min = Math.min(...items.map((a) => a.t0));
  let max = Math.max(...items.map((a) => (isFinite(a.t1) ? a.t1 : a.t0)));
  if (max - min < 60000) { min -= 30000; max += 30000; }
  const N = 24, step = (max - min) / N;
  const buckets = Array.from({ length: N }, () => ({ critique: 0, haute: 0, moyenne: 0, faible: 0 }));
  items.forEach((a) => {
    const end = isFinite(a.t1) ? a.t1 : a.t0;
    const i0 = Math.max(0, Math.floor((a.t0 - min) / step)), i1 = Math.min(N - 1, Math.floor((end - min) / step));
    for (let i = i0; i <= i1; i++) buckets[i][a.severite]++;
  });
  const totals = buckets.map((b) => SEVERITIES.reduce((s, k) => s + b[k], 0));
  const maxT = Math.max(1, ...totals);
  const W = 920, H = 190, left = 34, right = 10, top = 10, axis = 26, bw = (W - left - right) / N;
  const y = (v) => top + (H - top - axis) * (1 - v / maxT);
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img",
    "aria-label": "Alertes actives par tranche de temps, empilées par sévérité" });
  const ticks = maxT <= 6 ? Array.from({ length: maxT + 1 }, (_, i) => i) : [0, Math.round(maxT / 3), Math.round((2 * maxT) / 3), maxT];
  ticks.forEach((v) => root.append(svg("line", { x1: left, x2: W - right, y1: y(v), y2: y(v), class: "grid" }),
    svg("text", { x: left - 6, y: y(v), class: "tick", "text-anchor": "end", "dominant-baseline": "central", text: String(v) })));
  buckets.forEach((b, i) => {
    let acc = 0;
    ["faible", "moyenne", "haute", "critique"].forEach((s) => {
      if (!b[s]) return;
      root.append(svg("rect", { x: left + i * bw + 1, y: y(acc + b[s]), width: Math.max(1, bw - 2), height: y(acc) - y(acc + b[s]),
        class: `fill-${s}` }, svg("title", { text: `${new Date(min + i * step).toISOString().slice(11, 19)} · ${SEV_LABEL[s]} : ${b[s]}` })));
      acc += b[s];
    });
  });
  for (let k = 0; k <= 4; k++) {
    const t = min + ((max - min) * k) / 4;
    root.append(svg("text", { x: left + ((W - left - right) * k) / 4, y: H - 8, class: "tick",
      "text-anchor": k === 4 ? "end" : k === 0 ? "start" : "middle", text: new Date(t).toISOString().slice(11, 19) }));
  }
  return el("div", { class: "chart-wrap" }, root);
}

/* ---------- panneaux ---------- */
function situationPanel(r, m, rm, rows) {
  const open = rows.filter((x) => !CLOSED.has(x.statut));
  const comp = open.filter((x) => x.inc.compromission_probable).length;
  const detail = el("details", { class: "calc" }, el("summary", { text: "Détail du calcul" }),
    el("ul", {}, rm.parts.map(([label, pts]) => el("li", {}, `${label} = `, el("strong", { text: `+${pts}` }))),
      el("li", { class: "muted", text: `Total ${rm.raw}${rm.raw > 100 ? ", plafonné à 100" : ""}. Seuils : ≥ 75 critique, ≥ 50 élevé, ≥ 25 modéré.` })));
  return el("section", { class: "panel situation" },
    el("div", { class: "sit-gauge" }, gauge(rm), el("div", {},
      el("div", { class: "muted", text: "Niveau de menace" }), el("div", { class: `lvl lvl-${rm.level}`, text: LEVEL_LABEL[rm.level] }), detail)),
    el("div", { class: "sit-info" }, kv([
      ["Période analysée", isFinite(m.t0) ? `${isoSec(m.t0)} → ${isoSec(m.t1)} UTC (${fmtDur(m.span)})` : "—"],
      ["Rapport", state.name || "—"], ["Généré le (UTC)", fmtTime(r.meta.genere_le)],
      ["Entrées", Object.entries(isObj(r.meta.entrees) ? r.meta.entrees : {}).map(([k, v]) => `${k} (${v})`).join(" · ") || "—"]])),
    el("div", { class: "sit-todo" },
      el("div", { class: "todo-n", text: String(open.length) }),
      el("div", { class: "muted", text: `incident(s) à traiter${comp ? ` · dont ${comp} avec compromission probable` : ""}` }),
      el("button", { class: "btn", type: "button", onclick: () => { const q = $("soc-queue"); if (q) q.scrollIntoView({ behavior: "smooth" }); },
        text: "Ouvrir la file prioritaire" })));
}

function socKpis(r, m, rows) {
  const open = rows.filter((x) => !CLOSED.has(x.statut)).length;
  const hot = r.counts.critique + r.counts.haute;
  const kpi = (label, value, sub, cls, go) => el(go ? "button" : "div", { class: `kpi ${cls || ""}`, type: go ? "button" : null, onclick: go },
    el("span", { class: "kpi-v", text: String(value) }), el("span", { class: "kpi-l", text: label }), sub ? el("span", { class: "kpi-s", text: sub }) : null);
  return el("div", { class: "kpis kpis-soc" },
    kpi("Incidents ouverts", open, `${r.incidents.length} au total`, open ? "accent-haute" : "accent-faible", () => { const q = $("soc-queue"); if (q) q.scrollIntoView({ behavior: "smooth" }); }),
    kpi("Alertes critiques + hautes", hot, `${r.alertes.length} alerte(s)`, hot ? "accent-critique" : "", () => goAlerts({})),
    kpi("Sources externes", m.ext.size, "adresses distinctes", m.ext.size ? "accent-haute" : "", () => goAlerts({})),
    kpi("Hôtes internes impliqués", m.int.size, "adresses privées", m.int.size ? "accent-moyenne" : ""),
    kpi("IOC malveillants", `${r.malicious}/${r.ioc.length}`, "selon la CTI", r.malicious ? "accent-critique" : "", () => goIoc("malveillant")),
    kpi("Techniques ATT&CK", r.mitre.length, "observées", "", () => setTab("mitre")),
    kpi("Durée observée", fmtDur(m.span), "première → dernière alerte", ""),
    kpi("Événements analysés", r.meta.evenements_total ?? "—", "toutes sources", ""));
}

function queuePanel(r, rows) {
  const head = ["Priorité", "Incident", "Sévérité", "Statut", "Entités", "Première action recommandée", ""];
  const body = rows.map((x) => {
    const sel = el("select", { class: "status", "aria-label": `Statut de ${x.inc.id}`,
      onchange: (ev) => { updateTriage(x.inc.id, { statut: ev.target.value }); render(); } },
      STATUSES.map(([v, t]) => el("option", { value: v, text: t, selected: x.statut === v ? true : null })));
    return el("tr", { class: `${CLOSED.has(x.statut) ? "closed " : ""}${state.socSel === x.inc.id ? "selected" : ""}` },
      el("td", {}, el("span", { class: `prio bg-${prioClass(x.score)}`, title: "Score de priorité (0-100)", text: String(x.score) })),
      el("td", {}, el("strong", { text: x.inc.id }), x.inc.compromission_probable ? el("div", {}, el("span", { class: "badge bg-critique", text: "Compromission probable" })) : null,
        x.malicious ? el("div", {}, el("span", { class: "badge bg-haute", text: "CTI malveillante" })) : null),
      el("td", {}, sevBadge(x.inc.severite)), el("td", {}, sel),
      el("td", { class: "mono" }, x.inc.adresses.join(", ")),
      el("td", { class: "summary", text: x.next || "—" }),
      el("td", { class: "nowrap" },
        el("button", { class: "btn small", type: "button", onclick: () => { state.socSel = x.inc.id; render(); const p = $("soc-response"); if (p) p.scrollIntoView({ behavior: "smooth" }); }, text: "Plan de réponse" }), " ",
        el("button", { class: "btn small", type: "button", onclick: () => goAlerts({ inc: x.inc.id }), text: "Alertes" })));
  });
  return el("section", { class: "panel", id: "soc-queue" },
    el("div", { class: "panel-head" }, el("h3", { text: "File de traitement prioritaire" }), el("span", { class: "grow" }),
      el("button", { class: "btn small", type: "button", onclick: exportTriage, text: "Exporter le triage (JSON)" })),
    el("p", { class: "note", text: "Priorité = sévérité + compromission probable + CTI malveillante + volume d'alertes. Le statut et les notes sont conservés localement dans ce navigateur." }),
    rows.length ? el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, head.map((h) => el("th", { scope: "col", text: h })))), el("tbody", {}, body))) : empty("Aucun incident corrélé."));
}

function responsePanel(r, rows) {
  const row = rows.find((x) => x.inc.id === state.socSel);
  if (!row) return null;
  const tri = triageOf(row.inc.id);
  const actions = [...new Set(row.alerts.flatMap((a) => a.reponse))];
  const done = actions.filter((_, i) => tri.checks[i]).length;
  const bar = el("span", { class: "progress-fill" });
  bar.style.width = `${actions.length ? (done / actions.length) * 100 : 0}%`;
  const list = el("ul", { class: "checklist" }, actions.map((text, i) => el("li", {}, el("label", {},
    el("input", { type: "checkbox", checked: tri.checks[i] ? true : null, onchange: (ev) => {
      const checks = Object.assign({}, triageOf(row.inc.id).checks);
      if (ev.target.checked) checks[i] = true; else delete checks[i];
      updateTriage(row.inc.id, { checks }); render();
    } }), " ", text))));
  const attackers = row.inc.adresses.filter((ip) => ipVersion(ip) && !isInternalIp(ip));
  const internals = row.inc.adresses.filter((ip) => ipVersion(ip) && isInternalIp(ip));
  const contain = el("div", { class: "contain" },
    el("h4", { text: "Confinement" }),
    el("p", { class: "note", text: "Commandes proposées à titre indicatif : elles ne sont jamais exécutées par PyHunter. Vérifiez qu'il ne s'agit pas d'une adresse légitime avant de bloquer." }),
    attackers.map((ip) => el("details", {}, el("summary", {}, el("span", { class: "mono", text: ip }), " : bloquer la source externe"),
      blockCommands(ip).map(([label, cmd]) => el("div", { class: "cmd" }, el("span", { class: "muted", text: label }),
        el("code", { class: "mono", text: cmd }), copyBtn(cmd, `la commande ${label}`))))),
    internals.length ? el("p", { class: "muted", text: `Hôte(s) interne(s) à isoler du réseau et à investiguer : ${internals.join(", ")}.` }) : null,
    !attackers.length && !internals.length ? empty("Aucune adresse exploitable.") : null);
  const note = el("textarea", { class: "note-input", rows: 4, maxlength: 2000, "aria-label": `Notes d'investigation ${row.inc.id}`,
    placeholder: "Notes d'investigation (conservées localement)…", text: tri.note,
    onchange: (ev) => { updateTriage(row.inc.id, { note: ev.target.value }); toast("Note enregistrée"); } });
  return el("section", { class: "panel", id: "soc-response" },
    el("div", { class: "panel-head" }, el("h3", { text: `Plan de réponse : ${row.inc.id}` }), sevBadge(row.inc.severite), el("span", { class: "grow" }),
      el("span", { class: "muted", id: "soc-progress", text: `${done}/${actions.length} action(s) réalisée(s)` })),
    el("div", { class: "progress" }, bar),
    el("div", { class: "cols" }, el("div", {}, el("h4", { text: "Checklist" }), actions.length ? list : empty("Aucune action définie."), el("h4", { text: "Notes" }), note), contain));
}

function entitiesPanel(r) {
  const by = new Map();
  r.alertes.forEach((a) => {
    if (!a.src_ip || a.src_ip === "—") return;
    const e = by.get(a.src_ip) || { ip: a.src_ip, n: 0, sev: "faible", rules: new Set(), last: -Infinity, cti: "" };
    e.n++; e.rules.add(a.id);
    if (SEV_RANK[a.severite] > SEV_RANK[e.sev]) e.sev = a.severite;
    if (isFinite(a.t1)) e.last = Math.max(e.last, a.t1);
    a.cti.forEach((c) => {
      if (String(c.valeur) === a.src_ip && VERDICT_LABEL[c.statut] && (VERDICT_RANK[c.statut] ?? 0) > (e.cti ? VERDICT_RANK[e.cti] : -1)) e.cti = c.statut;
    });
    by.set(a.src_ip, e);
  });
  const rows = [...by.values()].sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || b.n - a.n);
  if (!rows.length) return panel("Entités les plus actives", empty("Aucune entité."));
  return el("section", { class: "panel" }, el("h3", { text: "Entités les plus actives" }),
    el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["Entité", "Type", "Alertes", "Règles", "Sévérité max", "Verdict CTI", "Dernière activité (UTC)", ""].map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows.map((e) => el("tr", {},
        el("td", { class: "mono" }, e.ip, copyBtn(e.ip)),
        el("td", {}, el("span", { class: `badge ${isInternalIp(e.ip) ? "bg-moyenne" : "bg-haute"}`, text: isInternalIp(e.ip) ? "Interne" : "Externe" })),
        el("td", { class: "num", text: String(e.n) }),
        el("td", {}, el("div", { class: "chips" }, [...e.rules].sort().map((id) => el("button", { class: "chip", type: "button", onclick: () => goAlerts({ rule: id, q: e.ip }), text: id })))),
        el("td", {}, sevBadge(e.sev)), el("td", {}, e.cti ? verdictBadge(e.cti) : "—"),
        el("td", { class: "mono nowrap", text: isFinite(e.last) ? isoSec(e.last) : "—" }),
        el("td", {}, el("button", { class: "btn small", type: "button", onclick: () => goAlerts({ q: e.ip }), text: "Alertes" }))))))));
}

function exportTriage() {
  const r = state.report, rows = priorityRows(r);
  const out = { exporte_le: new Date().toISOString(), rapport: state.name, genere_le: r.meta.genere_le || "",
    niveau_de_menace: riskModel(r).level,
    incidents: rows.map((x) => {
      const t = triageOf(x.inc.id), acts = [...new Set(x.alerts.flatMap((a) => a.reponse))];
      return { id: x.inc.id, priorite: x.score, severite: x.inc.severite, statut: t.statut, note: t.note,
        actions_realisees: acts.filter((_, i) => t.checks[i]), actions_restantes: acts.filter((_, i) => !t.checks[i]) };
    }) };
  download("triage_pyhunter.json", JSON.stringify(out, null, 2), "application/json");
  toast("Triage exporté");
}

function viewSoc(r) {
  if (!r.alertes.length) return el("div", { class: "banner ok", text: "Aucune alerte : aucun seuil de règle n'a été franchi." });
  const m = socModel(r), rm = riskModel(r), rows = priorityRows(r);
  if (!rows.some((x) => x.inc.id === state.socSel)) {
    const first = rows.find((x) => !CLOSED.has(x.statut)) || rows[0];
    state.socSel = first ? first.inc.id : "";
  }
  return el("div", { class: "stack soc" },
    situationPanel(r, m, rm, rows), socKpis(r, m, rows),
    panel("Progression de l'attaque (kill chain MITRE ATT&CK)", killChain(r)),
    queuePanel(r, rows), responsePanel(r, rows),
    panel("Activité dans le temps (alertes actives par tranche, empilées par sévérité)", activityChart(r)),
    entitiesPanel(r));
}

/* ---------- mode live et mode mur d'écran ---------- */
function setWall(on) {
  document.documentElement.classList.toggle("wall", on);
  const b = $("btn-wall"); if (b) b.setAttribute("aria-pressed", String(on));
  if (on && state.tab !== "soc" && state.report) setTab("soc");
}
async function toggleWall() {
  const on = !document.documentElement.classList.contains("wall");
  setWall(on);
  try {
    if (on) await document.documentElement.requestFullscreen();
    else if (document.fullscreenElement) await document.exitFullscreen();
  } catch (e) { /* plein écran refusé : le mode mur d'écran reste actif dans la fenêtre */ }
}
function showLiveBanner(list) {
  const old = $("live-banner"); if (old) old.remove();
  const newest = list[0];
  const b = el("div", { id: "live-banner", class: "live-banner", role: "alert" },
    el("strong", { text: "Nouveau rapport disponible" }), ` : ${newest.nom} (${newest.alertes} alerte(s)) `,
    el("button", { class: "btn small", type: "button", text: "Charger", onclick: async () => {
      state.reports = list; fillSelect(); $("report-select").value = newest.id; b.remove(); await loadReport(newest.id); } }),
    el("button", { class: "btn small", type: "button", text: "Ignorer", onclick: () => { state.dismissed = `${newest.id}:${newest.modifie}`; b.remove(); } }));
  document.body.append(b);
}
async function pollReports() {
  if (document.hidden) return;
  const badge = $("live-badge");
  try {
    const list = (await fetchJson("/api/reports")).rapports || [];
    badge.className = "live on";
    badge.title = `Dernière vérification : ${new Date().toLocaleTimeString()}`;
    const cur = state.reports.find((x) => x.nom === state.name), newest = list[0];
    if (cur && newest && (newest.id !== cur.id || newest.modifie > cur.modifie) && state.dismissed !== `${newest.id}:${newest.modifie}`) showLiveBanner(list);
  } catch (e) { badge.className = "live off"; badge.title = "Serveur injoignable (mode fichier local ?)"; }
}
function initSoc() {
  const tools = document.querySelector(".tools");
  tools.prepend(el("span", { id: "live-badge", class: "live off", title: "Surveillance des nouveaux rapports (toutes les 10 s)", text: "● Live" }));
  tools.insertBefore(el("button", { id: "btn-wall", class: "btn", type: "button", "aria-pressed": "false", onclick: toggleWall, text: "Mode SOC" }), $("btn-theme"));
  document.addEventListener("fullscreenchange", () => { if (!document.fullscreenElement) setWall(false); });
  setTimeout(pollReports, 2000);                       // premier contrôle rapide : le badge passe au vert sans attendre 10 s
  setInterval(pollReports, LIVE_MS);
}

/* ------------------------------------------------------------------ rendu principal */
function renderTabs() {
  $("tabs").replaceChildren(...TABS.map((t) => {
    const n = t.id === "incidents" ? state.report.incidents.length : t.id === "alertes" ? state.report.alertes.length
      : t.id === "ioc" ? state.report.ioc.length : t.id === "mitre" ? state.report.mitre.length : null;
    return el("button", { class: "tab", type: "button", role: "tab", id: `tab-${t.id}`, "aria-selected": String(state.tab === t.id),
      "aria-controls": "main", onclick: () => setTab(t.id) }, t.label, n !== null ? el("span", { class: "count", text: String(n) }) : null);
  }));
}
function render() {
  const main = $("main");
  if (!state.report) { renderTabsEmpty(); return; }
  const r = state.report;
  renderTabs();
  const views = { soc: viewSoc, synthese: viewSynthese, incidents: viewIncidents, alertes: viewAlertes, ioc: viewIoc, mitre: viewMitre, preuves: viewPreuves };
  main.setAttribute("aria-labelledby", `tab-${state.tab}`);
  main.replaceChildren((views[state.tab] || viewSynthese)(r));
}
function renderTabsEmpty() { $("tabs").replaceChildren(); }

function showEmpty(message) {
  state.report = null; renderTabsEmpty();
  $("main").replaceChildren(el("div", { class: "welcome" },
    message ? el("div", { class: "banner danger", role: "alert", text: message }) : null,
    el("h1", { text: "Aucun rapport chargé" }),
    el("p", { text: "Glissez-déposez un fichier rapport.json n'importe où dans cette page, ou utilisez « Ouvrir un rapport… »." }),
    el("p", { class: "muted", text: "Pour produire un rapport :" }),
    el("pre", { class: "evidence", text: "python -m pyhunter demo\npython -m pyhunter serve --dir rapport_demo" })));
}

/* ------------------------------------------------------------------ chargement */
function adopt(raw, name) {
  const r = normalize(raw);
  state.report = r; state.name = name;
  state.alertFilter = { q: "", sev: "", rule: "", inc: "" }; state.iocVerdict = "";
  closeDrawer(true);
  document.title = `PyHunter · ${name}`;
  render();
}
async function fetchJson(url) {
  const resp = await fetch(url, { headers: { Accept: "application/json" } });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}
async function loadReport(id) {
  try {
    const meta = state.reports.find((x) => x.id === id);
    adopt(await fetchJson(`/api/report?id=${encodeURIComponent(id)}`), meta ? meta.nom : id);
  } catch (e) { showEmpty(`Chargement impossible : ${e.message}`); }
}
async function loadFile(file) {
  if (!file) return;
  if (file.size > MAX_FILE) return showEmpty(`Fichier trop volumineux (> ${fmtSize(MAX_FILE)}).`);
  try {
    adopt(JSON.parse(await file.text()), file.name);
    const sel = $("report-select");
    sel.hidden = false;
    let opt = [...sel.options].find((o) => o.value === "__local__");
    if (!opt) { opt = el("option", { value: "__local__" }); sel.append(opt); }
    opt.textContent = `Fichier local : ${file.name}`; sel.value = "__local__";
  } catch (e) { showEmpty(e instanceof SyntaxError ? "Ce fichier n'est pas un JSON valide." : e.message); }
}
function fillSelect() {
  const sel = $("report-select");
  sel.replaceChildren(...state.reports.map((x) => el("option", { value: x.id, text: `${x.nom} · ${x.alertes} alerte(s)` })));
  sel.hidden = state.reports.length === 0;
}

/* ------------------------------------------------------------------ thème & événements */
function effectiveTheme() {
  return document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
}
function applyTheme(t) {
  if (t) document.documentElement.dataset.theme = t;
  else { try { const s = localStorage.getItem("pyhunter-theme"); if (s === "light" || s === "dark") document.documentElement.dataset.theme = s; } catch (e) { /* stockage indisponible */ } }
}
function wire() {
  $("btn-open").onclick = () => $("file-input").click();
  $("file-input").onchange = (ev) => { loadFile(ev.target.files[0]); ev.target.value = ""; };
  $("report-select").onchange = (ev) => { if (ev.target.value !== "__local__") loadReport(ev.target.value); };
  $("btn-print").onclick = () => window.print();
  $("btn-theme").onclick = () => {
    const next = effectiveTheme() === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem("pyhunter-theme", next); } catch (e) { /* ignoré */ }
  };
  let depth = 0;
  const hasFiles = (ev) => ev.dataTransfer && [...ev.dataTransfer.types].includes("Files");
  window.addEventListener("dragenter", (ev) => { if (hasFiles(ev)) { depth++; $("dropzone").hidden = false; } });
  window.addEventListener("dragover", (ev) => { if (hasFiles(ev)) ev.preventDefault(); });
  window.addEventListener("dragleave", () => { depth = Math.max(0, depth - 1); if (!depth) $("dropzone").hidden = true; });
  window.addEventListener("drop", (ev) => {
    if (!hasFiles(ev)) return;
    ev.preventDefault(); depth = 0; $("dropzone").hidden = true; loadFile(ev.dataTransfer.files[0]);
  });
  window.addEventListener("hashchange", () => {
    const t = location.hash.slice(1);
    if (state.report && TABS.some((x) => x.id === t) && t !== state.tab) { state.tab = t; render(); }
  });
  document.addEventListener("keydown", (ev) => {
    const typing = /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName);
    if (ev.key === "Escape") closeDrawer();
    else if (!$("drawer").hidden && !typing && ev.key === "ArrowLeft") stepDrawer(-1);
    else if (!$("drawer").hidden && !typing && ev.key === "ArrowRight") stepDrawer(1);
    else if (ev.key === "/" && !typing && state.report) {
      ev.preventDefault();
      if (state.tab !== "alertes") setTab("alertes");
      const s = $("alert-search"); if (s) s.focus();
    }
  });
}

async function init() {
  applyTheme(); wire(); initSoc();
  
  const wanted = location.hash.slice(1);
  if (TABS.some((t) => t.id === wanted)) state.tab = wanted;
  try { state.reports = (await fetchJson("/api/reports")).rapports || []; } catch (e) { state.reports = []; }
  fillSelect();
  if (state.reports.length) await loadReport(state.reports[0].id); else showEmpty();
}
init();

})();
