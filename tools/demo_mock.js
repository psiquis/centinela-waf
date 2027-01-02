// The API of the SOC server, played in the browser for the static demo. No request leaves the page: this replaces
// fetch before the console starts. DEMO_DATA is what the real API answered over sample data (see
// tools/build_static_demo.py); what a decision changes comes from there too. Reloading starts again.
(() => {
window.OAW_STATIC_DEMO = true;

const HOUR = 3600, DAY = 86400;
const now = () => Math.floor(Date.now() / 1000);

// every date of the sample data is moved so that it happened relative to now
const delta = Math.floor((now() - DEMO_DATA.epoch) / 600) * 600;
const near = (n) => n > DEMO_DATA.epoch - 400 * DAY && n < DEMO_DATA.epoch + 400 * DAY;
function shift(x) {
  if (typeof x === "number") return Number.isInteger(x) && near(x) ? x + delta : x;
  if (typeof x === "string") {
    return x.replace(/\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?(\.\d+)?(Z|\+00:00)/g, (d, _s, _f, zone) => new Date(Date.parse(d) + delta * 1000).toISOString().replace(/\.\d+Z$/, zone))
      .replace(/\b1[67]\d{8}\b/g, (n) => String(Number(n) + delta));
  }
  if (Array.isArray(x)) return x.map(shift);
  if (x && typeof x === "object") return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, shift(v)]));
  return x;
}
const DB = shift(DEMO_DATA);

const copy = (x) => JSON.parse(JSON.stringify(x));
let session = null, serial = 1000;
const alerts = new Map(Object.entries(DB.alerts).map(([id, a]) => [id, {
  first: a.data, states: a.states, previews: a.previews || {}, chosen: null, at: 0, notes: copy(a.data.notes), history: copy(a.data.history), assignee: a.data.assignee,
}]));
const tenants = DB.tenants, connections = DB.connections, users = DB.users, adminAudit = DB.admin_audit;
const profiles = DB.profiles;
const retargeted = new Set();

// ---------- answers and errors ----------
class Refused {
  constructor(status, code, error, params = {}) { Object.assign(this, { status, code, error, params }); }
}
const notFound = () => new Refused(404, "not_found", "that does not exist");
const need = (value, code = "write_reason", error = "Write the reason.", params = {}) => {
  if (!String(value || "").trim()) throw new Refused(422, code, error, params);
  return String(value).trim();
};

const me = () => session.user;
const visible = (id) => session.tenants.some((c) => c.id === id);
const tenantName = (id) => tenants.find((c) => c.id === id)?.name || id;
const tenantOf = (id) => tenants.find((c) => c.id === id && visible(id)) || (() => { throw notFound(); })();
const canDecide = () => session.permissions.decide;
const audit = (action, object, detail = "") => adminAudit.push({ id: ++serial, date: now(), user: me(), action, object, detail });

// ---------- alerts ----------
function targetBlock(block, service) {
  const [tid, sid] = service.split("/");
  const config = tenants.find((c) => c.id === tid)?.services.find((s) => s.id === sid)?.config;
  if (!config) return block;
  const target = config.target || {}, { fields: specs, one_of: oneOf } = DB.targets[config.waf] || { fields: [], one_of: {} };
  const fields = specs.filter((f) => !f.optional || target[f.key]).map((f) => ({ key: f.key, value: target[f.key] || "" }));
  let missing = specs.filter((f) => !f.optional && !target[f.key]).map((f) => f.key);
  missing.push(...Object.keys(oneOf).filter((need) => !oneOf[need].some((k) => target[k])));
  if (config.waf === "cloudflare") {
    fields.push({ key: "zone_id", value: config.zone || "" }, { key: "phase", value: DB.phase });
    if (config.zone) missing = missing.filter((k) => k !== "zone_name");
    else missing.push("zone_id");
  }
  return block.minimal ? block : { ...block, fields, missing };
}

function view(id) {
  const a = alerts.get(id);
  if (!a || !visible(a.first.tenant)) throw notFound();
  const x = { ...a.first, ...a.states[a.at].set, notes: a.notes, history: a.history, assignee: a.assignee };
  if (retargeted.has(x.service)) x.deploy_to = targetBlock(x.deploy_to, x.service);
  if (document.documentElement.lang === "es") Object.assign(x, DB.spanish[id]);
  x.can_decide = canDecide();
  // approved with another of the measured rules or another action: what the server previewed is what is shown
  if (a.chosen && ["approved", "expired"].includes(x.status)) {
    const v = a.chosen;
    Object.assign(x, { rule: v.rule, neutral_rule: v.neutral_rule, rule_summary: v.rule_summary, can_apply: x.can_apply && v.can_apply,
      deploy_to: { ...x.deploy_to, action: v.deploy_to.action, effect: v.deploy_to.effect }, choices: { ...x.choices, chosen: { ...x.choices.chosen, ...v.chosen } } });
  }
  if (!x.can_decide) x.choices = { ...x.choices, open: false };
  if (!x.can_decide) Object.assign(x, { assignable: [], can_mark_applied: false, can_mark_withdrawn: false, can_withdraw: false });
  return x;
}
const allAlerts = () => [...alerts.keys()].filter((id) => visible(alerts.get(id).first.tenant)).map(view);
const scoped = (q) => {
  const tenant = q.get("tenant");
  if (tenant) tenantOf(tenant);
  return allAlerts().filter((x) => !tenant || x.tenant === tenant);
};

const ORDERS = {
  priority: (a, b) => a.priority - b.priority || b.window_start - a.window_start || b.created - a.created,
  recent: (a, b) => b.window_start - a.window_start || b.created - a.created,
  age: (a, b) => a.window_start - b.window_start || a.created - b.created,
};

function page(q, items) {
  const at = Number(q.get("page") || 1), size = Number(q.get("per_page") || 50);
  return { at, size, items: items.slice((at - 1) * size, at * size) };
}

function queue(q) {
  let list = scoped(q);
  if (q.get("withdraw") === "manual") list = list.filter((x) => x.applied && x.manual && ["expired", "rejected", "legitimate", "handled_elsewhere"].includes(x.status));
  const status = q.get("status"), priority = q.get("priority"), assignee = q.get("assignee");
  if (status) list = list.filter((x) => x.status === status);
  if (priority) list = list.filter((x) => x.priority === Number(priority));
  if (assignee) list = list.filter((x) => (assignee === "nobody" ? !x.assignee : x.assignee === me()));
  list.sort(ORDERS[q.get("order") || "priority"]);
  const p = page(q, list);
  return { total: list.length, page: p.at, per_page: p.size, pending_count: allAlerts().filter((x) => x.status === "pending").length, proposals: p.items };
}

const previewKey = (x, alternative, action) => `${alternative || 0}/${action || x.choices.actions.find((o) => o.default)?.name}`;

function step(id, action, reason, ticket = "", body = {}) {
  const a = alerts.get(id), from = view(id), next = a.states[a.at].next[action];
  if (!canDecide()) throw new Refused(403, "read_only_tenant", "you can only view this client");
  if (!next) throw new Refused(422, "action_not_valid", "that action is not possible now", { options: Object.keys(a.states[a.at].next).join(", ") });
  if (action !== "mark_withdrawn" && action !== "mark_applied" && action !== "reject") need(reason);
  const approving = ["approve", "apply"].includes(action) && from.status === "pending", choosing = body.alternative != null || body.waf_action != null;
  if (choosing && !approving) throw new Refused(422, "choice_only_pending", "the rule and the action are chosen when approving an alert that is waiting, not afterwards");
  const net = from.choices.shared_network;
  if (approving && net && !body.confirm_shared_network) throw new Refused(422, "shared_network_unconfirmed_unknown", "confirm the shared network", { asn: net.asn, name: net.name });
  let chose = null;
  if (choosing) {
    const key = previewKey(from, body.alternative, body.waf_action);
    if (!a.previews[key]) throw new Refused(422, "alternative_not_valid", "that is not one of the rules measured for this alert", { maximum: from.choices.alternatives.length - 1 });
    const plain = key === previewKey(from);
    a.chosen = plain ? null : a.previews[key];
    if (!plain) chose = { kind: a.chosen.chosen.kind, action: a.chosen.chosen.action };
  }
  a.at = next.to;
  for (const line of next.history) {
    const typed = line.reason === "demo";
    a.history.push({ ...line, date: now(), user: me(), ...(typed ? { reason: reason || "", reason_code: "", reason_params: {}, ticket } : {}), ...(chose && line.action === "approved" ? { choice: chose } : {}) });
  }
  const x = view(id);
  return { ok: true, status: x.status, expires: x.status === "approved" ? x.expires || from.expires : null, applied: !!x.applied };
}

function alertRoute(id, action, body, q) {
  const x = view(id), a = alerts.get(id);
  if (!action) return x;
  if (action === "preview") {
    const v = x.status === "pending" && x.choices.open && a.previews[previewKey(x, q.get("alternative"), q.get("waf_action"))];
    if (!v) throw new Refused(400, "choice_only_pending", "the rule and the action are chosen when approving an alert that is waiting, not afterwards");
    return v;
  }
  if (action === "download") return { ok: true };
  if (action === "decide") return step(id, body.action, String(body.reason || "").trim(), String(body.ticket || "").trim(), body);
  if (!canDecide()) throw new Refused(403, "read_only_tenant", "you can only view this client");
  if (action === "assign") {
    a.assignee = body.user || null;
    a.history.push({ date: now(), user: me(), action: body.user ? "assigned" : "unassigned", reason: body.user || "", reason_code: "", reason_params: {} });
    return { ok: true, assignee: a.assignee };
  }
  if (action === "note") {
    a.notes.push({ date: now(), user: me(), text: need(body.text, "write_reason") });
    return { ok: true };
  }
  if (action === "known-actor") {
    const actor = addActor(x.service, body);
    step(id, "legitimate", actor.note);
    return { ok: true, id: actor.id, status: "legitimate" };
  }
  throw notFound();
}

// ---------- overview, metrics, report, audit ----------
function overview() {
  return {
    tenants: tenants.filter((c) => visible(c.id)).map((c) => {
      const mine = allAlerts().filter((x) => x.tenant === c.id), pending = mine.filter((x) => x.status === "pending");
      const services = { total: 0, watching: 0, error: 0, other: 0 };
      for (const s of c.services) {
        if (!s.active || !c.active) continue;
        services.total += 1;
        services[s.status === "error" ? "error" : s.status === "ok" ? "watching" : "other"] += 1;
      }
      const seen = mine.flatMap((x) => [x.last_seen, ...x.history.map((e) => e.date)]);
      return {
        id: c.id, name: c.name, active: c.active,
        pending: Object.fromEntries([1, 2, 3].map((p) => [p, pending.filter((x) => x.priority === p).length])),
        oldest_pending: pending.length ? Math.min(...pending.map((x) => x.created)) : null,
        live_rules: mine.filter((x) => x.applied).length,
        last_activity: seen.length ? Math.max(...seen) : null, services,
      };
    }),
  };
}

const STATUSES = ["pending", "approved", "rejected", "legitimate", "handled_elsewhere", "expired"];
const DECISIONS = ["approved", "rejected", "legitimate", "handled_elsewhere"];
const decisionOf = (x) => x.history.find((e) => DECISIONS.includes(e.action));

function metrics(q) {
  const since = Number(q.get("since") || now() - 30 * DAY);
  const list = scoped(q).filter((x) => x.created >= since);
  const summarise = (items) => {
    const t = items.map((x) => [x, decisionOf(x)]).filter((p) => p[1]).map(([x, d]) => d.date - x.created).sort((a, b) => a - b);
    const lines = items.flatMap((x) => x.history);
    return {
      statuses: Object.fromEntries(STATUSES.map((s) => [s, items.filter((x) => x.status === s).length])),
      total: items.length, decided: t.length,
      median_seconds: t.length ? Math.floor((t[Math.floor((t.length - 1) / 2)] + t[Math.floor(t.length / 2)]) / 2) : null,
      p90_seconds: t.length ? t[Math.ceil(0.9 * t.length) - 1] : null,
      rules_created: lines.filter((e) => e.action === "applied").length,
      rules_withdrawn: lines.filter((e) => e.action === "withdrawn").length,
    };
  };
  const ids = [...new Set(list.map((x) => x.tenant))].sort();
  return { since, tenants: ids.map((id) => ({ tenant: id, name: tenantName(id), ...summarise(list.filter((x) => x.tenant === id)) })), total: summarise(list), panel: reviewerMetrics(list, !!q.get("tenant")) };
}

// the same count as review.tally of the server; with so few alerts closed every weight is still 1
const OUTCOMES = { approved: "attack", handled_elsewhere: "attack", rejected: "benign", legitimate: "benign" };
function reviewerMetrics(list, one) {
  const found = new Map();
  let reviewed = 0;
  for (const x of list.filter((y) => y.panel)) {
    const outcome = OUTCOMES[x.history.filter((e) => DECISIONS.includes(e.action)).at(-1)?.action];
    if (outcome) reviewed += 1;
    for (const r of x.panel.reviewers) {
      const key = r.role + " " + r.model;
      if (!found.has(key)) found.set(key, { role: r.role, model: r.model, asked: 0, answered: 0, abstained: 0, compared: 0, agreed: 0, unsure: 0, latencies: [], weight: one ? 1 : null });
      const c = found.get(key);
      c.asked += 1;
      c.answered += 1;
      c.latencies.push(r.latency_ms);
      if (r.verdict === "unsure") c.unsure += 1;
      else if (outcome) { c.compared += 1; c.agreed += r.verdict === outcome ? 1 : 0; }
    }
  }
  const reviewers = [...found.values()].sort((a, b) => MODELS.roles.indexOf(a.role) - MODELS.roles.indexOf(b.role)).map(({ latencies, ...c }) => ({ ...c, median_latency_ms: latencies.sort((a, b) => a - b)[Math.floor(latencies.length / 2)] }));
  return { reviewed_alerts: reviewed, needed: 30, reviewers };
}

const cell = (x) => {
  let text = x == null ? "" : String(x);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
};
const iso = (t) => (t ? new Date(t * 1000).toISOString().replace(/\.\d+Z$/, "Z") : "");

function report(q) {
  const since = Number(q.get("since") || now() - 30 * DAY);
  const head = ["id", "tenant", "service", "window_start", "created", "decision", "status", "priority", "times", "decided_at", "who", "reason", "seconds_to_decide", "client", "domain", "waf", "target", "console_path", "initial_action", "removal"];
  const rows = scoped(q).filter((x) => x.created >= since).map((x) => {
    const d = decisionOf(x), to = x.deploy_to;
    return [x.id, x.tenant, x.service, iso(x.window_start), iso(x.created), x.decision, x.status, x.priority, x.times, iso(d?.date), d?.user, d?.reason,
      d ? d.date - x.created : "", to.client, to.domain, to.waf_name, to.fields.filter((f) => f.value).map((f) => `${f.key}=${f.value}`).join("; "), to.path.message, to.action, to.removal.message];
  });
  const name = `open-autonomous-waf-${q.get("tenant") || "all"}-${iso(since).slice(0, 10)}.csv`;
  const text = [head, ...rows].map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n";
  return new Response(text, { status: 200, headers: { "Content-Type": "text/csv", "Content-Disposition": `attachment; filename="${name}"` } });
}

function auditLog(q) {
  const tenant = q.get("tenant");
  const lines = scoped(q).flatMap((x) => x.history.map((e) => ({ id: 0, proposal: x.id, tenant: x.tenant, service: x.service, ...e }))).sort((a, b) => a.date - b.date);
  const admin = session.permissions.administer
    ? adminAudit.filter((e) => !tenant || new RegExp(`:${tenant}(/|$)`).test(e.object)).slice().sort((a, b) => a.date - b.date || a.id - b.id) : [];
  const size = Number(q.get("per_page") || 50), at = Number(q.get("page") || 1);
  const last = (items) => items.slice(Math.max(0, items.length - at * size), Math.max(0, items.length - (at - 1) * size));
  return { decisions: last(lines), administration: last(admin), page: at, per_page: size, total_decisions: lines.length, total_administration: admin.length };
}

// ---------- services: known actors and releases ----------
function addActor(service, body) {
  const actor = { id: "d" + ++serial, asn: body.asn || 0, ua: body.ua || "", note: need(body.note, "actor_note_required", "Write who it is, in fewer than 200 characters."),
    expires: body.expires ? Math.floor(Date.parse(body.expires) / 1000) : null, person: me(), created: now() };
  if (!actor.asn && !actor.ua) throw new Refused(422, "actor_needs_network_or_ua", "Give the network (ASN), the User-Agent or both.");
  (DB.actors[service] ||= { actors: [], from_configuration: [] }).actors.push(actor);
  audit("add", `actor:${service}/${actor.id}`, `note=${actor.note}`);
  return actor;
}

function serviceRoute(tid, sid, rest, method, body) {
  const tenant = tenantOf(tid), name = `${tid}/${sid}`;
  const s = tenant.services.find((x) => x.id === sid);
  if (!s) throw notFound();
  const [what, ident, verb] = rest;
  if (what === "actors") {
    const list = (DB.actors[name] ||= { actors: [], from_configuration: [] });
    if (method === "GET") return list;
    if (!ident) return { ok: true, id: addActor(name, body).id };
    if (verb === "remove") list.actors = list.actors.filter((a) => a.id !== ident);
    audit("remove", `actor:${name}/${ident}`);
    return { ok: true };
  }
  if (what === "deployments") {
    const list = (DB.deployments[name] ||= []);
    if (method === "GET") return { deployments: list };
    if (!ident) {
      const until = now() + Number(body.hours || 4) * HOUR;
      list.push({ id: ++serial, since: now(), until, person: me(), reason: need(body.reason) });
      audit("add", `deployment:${name}`, `hours=${body.hours}, reason=${body.reason}`);
      return { ok: true, until };
    }
    DB.deployments[name] = list.filter((d) => String(d.id) !== ident);
    audit("remove", `deployment:${name}`, `id=${ident}`);
    return { ok: true };
  }
  throw notFound();
}

// ---------- threat intelligence: the downloaded lists ----------
const feedIds = { crawlers: ["Known crawlers", "crawlers", 1412], monitoring: ["Monitoring services", "crawlers", 210], gateways: ["Security gateways", "gateway", 1180], relay: ["iCloud Private Relay", "relay", 41200], hosting: ["Cloud and hosting", "hosting", 9600], ipsum: ["IPsum (level 3)", "reported", 17893], drop: ["Spamhaus DROP", "reported", 1742], tor: ["Tor exit nodes", "tor", 1338] };
const feedSettings = { enabled: [], hour: 4, own: [] };
function feedsRoute(rest, method, body) {
  if (rest === "update") return { ok: true };
  if (method === "POST") { Object.assign(feedSettings, { enabled: body.enabled, hour: body.hour, own: body.own }); return { ok: true }; }
  const now = Math.floor(Date.now() / 1000);
  return { hour: feedSettings.hour, own: feedSettings.own, feeds: Object.entries(feedIds).map(([id, [name, kind, entries]]) => {
    const on = feedSettings.enabled.includes(id);
    return { id, name, kind, enabled: on, entries: on ? entries : 0, updated: on ? now : 0, tried: on ? now : 0, failed: [], waiting: false };
  }) };
}

// ---------- threat intelligence: the client's own key ----------
const intelKeys = {};
function intelRoute(tid, provider, rest, method, body) {
  const slot = `${tid}/${provider}`;
  const saved = intelKeys[slot] || {};
  if (method === "GET") return { providers: [["abuseipdb", "AbuseIPDB"], ["virustotal", "VirusTotal"], ["greynoise", "GreyNoise"]].map(([id, name]) => ({ id, name, enabled: !!(intelKeys[`${tid}/${id}`] || {}).enabled, has_key: !!(intelKeys[`${tid}/${id}`] || {}).has_key })) };
  if (rest[0] === "test") return { ok: true, error: "" };
  if (rest[0] === "remove") { delete intelKeys[slot]; return { ok: true }; }
  if (body.enabled && !body.key && !saved.has_key) throw new Refused(422, "intel_key_missing", "Enter the API key of the service.");
  intelKeys[slot] = { enabled: body.enabled !== false, has_key: saved.has_key || !!body.key };
  return { ok: true };
}

// ---------- clients, connections and services ----------
const slugOk = (id) => /^[a-z0-9][a-z0-9_-]{0,39}$/.test(id || "");
const badId = (what) => new Refused(422, "identifier_not_valid", `${what} identifier not valid: use lowercase letters, numbers and hyphens`, { what });

function validateTarget(waf, target) {
  for (const f of DB.targets[waf]?.fields || []) {
    const value = String(target?.[f.key] || "").trim();
    if (value && !(f.choices.length ? f.choices.includes(value) : new RegExp(`^(?:${f.pattern.replaceAll("\\w", "[\\p{L}\\p{N}_]")})$`, "u").test(value))) {
      throw new Refused(422, "target_field_not_valid", `Deployment target: the value of ${f.key} is not valid.`, { field: f.key });
    }
  }
}

const blank = { error: "", error_code: "", error_params: {}, note: "", note_code: "", note_params: {}, origin_warning: "", origin_warning_code: "", origin_warning_params: {} };

function serviceEntry(tid, sid, config, before) {
  const direct = config.waf === "cloudflare" && config.allow_apply;
  const why = direct ? "" : config.waf === "cloudflare" ? "Creating the rule from Open Autonomous WAF is not switched on for this service." : "Creating the rule from Open Autonomous WAF only works with Cloudflare and with the chosen domain.";
  return {
    ...(before || { id: sid, name: `${tid}/${sid}`, active: true, status: "learning", last_window: null, lag_minutes: null, history_pct: 0, stale_history: 0, warnings: [], ...blank }),
    waf: config.waf, waf_name: session.wafs[config.waf]?.name || config.waf, domain: config.domain || "", connection: config.connection,
    can_apply: !!direct, not_applicable_reason: why, not_applicable_reason_code: direct ? "" : config.waf === "cloudflare" ? "apply_disabled_service" : "apply_needs_provider_and_domain",
    not_applicable_reason_params: direct || config.waf === "cloudflare" ? {} : { names: "Cloudflare" }, config,
  };
}

const publicData = (data) => Object.fromEntries(Object.entries(data || {}).filter((x) => x[1] !== "" && x[1] !== null));
const usedBy = (tid, cid) => tenantOf(tid).services.filter((s) => s.config?.connection === cid || s.config?.waf_connection === cid).map((s) => s.id);
const channels = (requested) => (requested || []).map((n) => ({ type: n.type, signed: !!n.signature, ca: n.ca || "", allow_http: !!n.allow_http, configured: true }));

function testConnection(tid, cid, body) {
  const x = connections[tid].find((c) => c.id === cid);
  if (!x) throw notFound();
  if (x.failing || (x.check.state === "failing" && !x.edited)) {
    x.check = { state: "failing", date: now() };
    throw new Refused(502, "remote_unreachable", "Cannot connect to the log source. Check the address, the network and the certificate.", { name: x.type === "splunk" ? "Splunk" : x.type === "xsiam" ? "Cortex XSIAM" : "OpenSearch" });
  }
  if (x.type !== "cloudflare" && !body.config && !usedBy(tid, cid).length) throw new Refused(422, "test_needs_service_config", "This connection is tested with a service.");
  x.check = { state: "verified", date: now() };
  if (x.type === "cloudflare" && !body.config && !usedBy(tid, cid).length) return { ok: true, zones: 2 };
  return { ok: true, requests: 1284, unreadable: 0, without_ja4: 0, without_asn: 0, minutes: 10, mitigated: 0, missing_fields: [] };
}

function addTenant(body) {
  if (!slugOk(body.id)) throw badId("tenant");
  if (tenants.some((c) => c.id === body.id)) throw new Refused(422, "tenant_exists", `client ${body.id} already exists`, { name: body.id });
  const c = { id: body.id, name: need(body.name, "field_text_length", "Name: enter a text of at most 100 characters.", { field: "Name", maximum: 100 }), contact: body.contact || "", language: body.language || "en", active: true, use_llm: body.use_llm !== false,
    notifications: channels(body.notifications), health: { ok: true, notifications: [] }, services: [] };
  tenants.push(c);
  tenants.sort((a, b) => a.id.localeCompare(b.id));
  connections[c.id] = [];
  session.tenants.push({ id: c.id, name: c.name, active: true });
  for (const s of Object.values(DB.sessions)) if (s.role === "admin" && s !== session) s.tenants.push({ id: c.id, name: c.name, active: true });
  audit("add", `tenant:${c.id}`, `name=${c.name}`);
  return { ok: true, id: c.id };
}

function updateTenant(tid, body) {
  const c = tenantOf(tid);
  for (const k of ["name", "contact", "use_llm", "active", "language"]) if (k in body) c[k] = body[k];
  if (body.notifications) c.notifications = channels(body.notifications);
  for (const s of session.tenants) if (s.id === tid) Object.assign(s, { name: c.name, active: c.active });
  audit("change", `tenant:${tid}`, `changed=${Object.keys(body).join(",")}`);
  return { ok: true };
}

function tenantRoute(parts, method, body) {
  const [tid, kind, ident, ...rest] = parts;
  const c = tenantOf(tid);
  if (kind === "services" && rest.length) return serviceRoute(tid, ident, rest, method, body);
  if (!session.permissions.administer) throw new Refused(403, "admin_required", "you need to be an administrator");
  if (!kind) return updateTenant(tid, body);
  if (kind === "intel") return intelRoute(tid, ident, rest, method, body);
  if (kind === "zones") return { zones: [{ id: "4f6a9c1e2b7d48a0b3c5d9e1f2a4b6c8", name: `${tid}.example`, plan: "enterprise" }, { id: "9b2d7f41c6a84e0f8d35a1c7e9046b2d", name: `${tid}-labs.example`, plan: "pro" }] };
  if (kind === "connections") {
    const list = connections[tid];
    if (method === "GET") return { connections: list.map((x) => ({ ...x, services: usedBy(tid, x.id) })) };
    if (rest[0] === "test") return testConnection(tid, ident, body);
    if (rest[0] === "sites") return body.namespace ? { load_balancers: ["www-lb", "api-lb"] } : { namespaces: ["production", "clinical"] };
    if (!ident) {
      if (!slugOk(body.id)) throw badId("connection");
      if (list.some((x) => x.id === body.id)) throw new Refused(422, "connection_exists", `connection ${body.id} already exists`, { name: body.id });
      // whatever was typed as a secret is dropped here: the demo keeps none
      list.push({ id: body.id, type: body.type, data: publicData(body.data), active: true, has_secret: !!body.secret, services: [], check: { state: "unverified", date: null } });
      audit("add", `connection:${tid}/${body.id}`, `type=${body.type}`);
      return { ok: true };
    }
    const x = list.find((y) => y.id === ident);
    if (!x) throw notFound();
    if (body.data) Object.assign(x, { data: publicData(body.data), edited: true, check: { state: "unverified", date: null } });
    if (body.secret) Object.assign(x, { has_secret: true, edited: true });
    if ("active" in body) x.active = body.active;
    audit("change", `connection:${tid}/${ident}`);
    return { ok: true };
  }
  if (kind === "services") {
    const sid = ident || body.id;
    const before = c.services.find((s) => s.id === sid);
    if (ident && rest[0] === "history") return { ok: true };
    if (ident && !before) throw notFound();
    if (!ident) {
      if (!slugOk(body.id)) throw badId("service");
      if (before) throw new Refused(422, "service_exists", `service ${tid}/${sid} already exists`, { name: `${tid}/${sid}` });
    }
    if ("active" in body && Object.keys(body).length === 1) {
      Object.assign(before, { active: body.active, status: body.active ? "learning" : "removed" });
      audit("change", `service:${tid}/${sid}`, "changed=active");
      return { ok: true };
    }
    const config = { ...(before?.config || {}), ...body };
    delete config.id;
    for (const [k, v] of Object.entries(config)) if (v === null) delete config[k];
    validateTarget(config.waf, config.target);
    const entry = serviceEntry(tid, sid, config, before);
    if (before) Object.assign(before, entry);
    else c.services.push(entry);
    retargeted.add(`${tid}/${sid}`);
    audit(before ? "change" : "add", `service:${tid}/${sid}`, `waf=${config.waf}, domain=${config.domain || ""}`);
    return { ok: true };
  }
  throw notFound();
}

// ---------- models ----------
const provider = (id, name, url, more = {}) => ({ id, name, url, needs_secret: true, needs_url: false, hosted: true, schema: "strict", ...more });
const modelConnection = (id, kind, url, state, more = {}) => ({ id, provider: kind, url, allow_http: false, ca: "", has_secret: true, read_only: false, check: { state, date: state === "unverified" ? null : now() - HOUR }, ...more });
const MODELS = {
  providers: [
    provider("anthropic", "Anthropic", "https://api.anthropic.com"), provider("openai", "OpenAI", "https://api.openai.com/v1"), provider("openrouter", "OpenRouter", "https://openrouter.ai/api/v1"), provider("xai", "xAI", "https://api.grok.com/v1"),
    provider("deepseek", "DeepSeek", "https://api.deepseek.com", { schema: "prompt" }),
    provider("openai_compatible", "OpenAI-compatible", "", { needs_secret: false, needs_url: true, schema: "prompt" }), provider("ollama", "Ollama", "http://ollama.internal:11434", { needs_secret: false, hosted: false }),
  ],
  roles: ["traffic", "advocate", "rule", "writer"],
  connections: [
    modelConnection("local", "ollama", "http://ollama.internal:11434", "verified", { allow_http: true, has_secret: false }), modelConnection("claude", "anthropic", "https://api.anthropic.com", "verified"),
    modelConnection("openai", "openai", "https://api.openai.com/v1", "verified"), modelConnection("router", "openrouter", "https://openrouter.ai/api/v1", "verified"), modelConnection("grok", "xai", "https://api.grok.com/v1", "failing"), modelConnection("deepseek", "deepseek", "https://api.deepseek.com", "unverified", { has_secret: false }),
  ],
  agents: { traffic: { connection: "local", model: "qwen4:35b" }, advocate: { connection: "claude", model: "claude-opus-5-6" }, rule: { connection: "local", model: "qwen4:35b" }, writer: { connection: "claude", model: "claude-opus-5-6" } },
  agents_source: "console", timeout_seconds: 80, budget_seconds: 120,
  presets: [["hosted", true, "hosted", "other_hosted"], ["all_local", false, "local", "local"], ["mixed", false, "local", "hosted"], ["single", false, "any", "any"]].map(([id, recommended, own, other]) => ({ id, recommended, uses: { traffic: own, advocate: other, rule: own, writer: other } })),
};
const OFFERED = { local: ["qwen4:35b", "llama3.3:70b"], claude: ["claude-opus-5-6", "claude-sonnet-5"], openai: ["example-large", "example-small"], router: ["vendor-a/example-large", "vendor-b/example-small"] };
const PINGS = { local: [90, 210], claude: [180, 640], openai: [160, 580], router: [210, 720] };

function modelRoute([what, id, verb], method, body) {
  if (!session.permissions.administer) throw new Refused(403, "admin_required", "you need to be an administrator");
  if (!what) return { ...MODELS, connections: MODELS.connections.map((x) => ({ ...x, used_by: Object.entries(MODELS.agents).filter(([, a]) => a?.connection === x.id).map(([role]) => role) })) };
  if (what === "agents") {
    if (method === "POST" && body.agents) MODELS.agents = body.agents;
    if (method === "POST") Object.assign(MODELS, { agents_source: body.reset ? "file" : "console" });
    audit("change", "model:agents");
    return { ok: true, agents: MODELS.agents, agents_source: MODELS.agents_source };
  }
  const x = MODELS.connections.find((c) => c.id === id);
  if (!id) {
    if (!slugOk(body.id)) throw badId("connection");
    if (MODELS.connections.some((c) => c.id === body.id)) throw new Refused(422, "connection_exists", `connection ${body.id} already exists`, { name: body.id });
    MODELS.connections.push(modelConnection(body.id, body.provider, body.url || MODELS.providers.find((p) => p.id === body.provider).url, "unverified", { has_secret: !!body.secret, allow_http: !!body.allow_http }));
    audit("add", `model:${body.id}`);
    return { ok: true, id: body.id };
  }
  if (!x) throw notFound();
  if (verb === "models") return { models: OFFERED[id] || [] };
  if (verb === "test") {
    if (!PINGS[id]) {
      x.check = { state: "failing", date: now() };
      throw new Refused(502, "", x.has_secret ? "The provider answered 401. Check the key and save it again." : "The key of the model provider is missing.");
    }
    x.check = { state: "verified", date: now() };
    return { ok: true, models: OFFERED[id], list_ms: PINGS[id][0], ping_ms: body.model ? PINGS[id][1] : null };
  }
  if (verb === "remove") {
    if (Object.values(MODELS.agents).some((a) => a?.connection === id)) throw new Refused(422, "", "An agent uses this connection: assign it another one first.");
    MODELS.connections.splice(MODELS.connections.indexOf(x), 1);
    audit("remove", `model:${id}`);
    return { ok: true };
  }
  if (body.url !== undefined) x.url = body.url || MODELS.providers.find((p) => p.id === x.provider).url;
  if (body.secret) Object.assign(x, { has_secret: true, check: { state: "unverified", date: null } });
  audit("change", `model:${id}`);
  return { ok: true };
}

// ---------- the mail server of the platform: nothing is ever sent from the demo ----------
let mailServer = null;
function mailRoute(verb, method, body) {
  if (session.role !== "admin") throw new Refused(403, "forbidden", "only an administrator can do this");
  if (method === "GET") return { server: mailServer, source: mailServer ? "console" : "none", used_by: [] };
  if (verb === "test") return { ok: true, delivery: "demo", error: "" };
  if (verb === "remove") mailServer = null;
  else {
    const { password, current_password, ...kept } = body;
    mailServer = { port: 587, user: "", from_name: "", reply_to: "", ca: "", allow_plain: false, ...kept, has_password: !!password };
  }
  session.mail_server = !!mailServer;
  return { ok: true };
}

// ---------- access profiles ----------
const holders = (id) => users.filter((u) => (u.profiles || []).includes(id) && u.active).map((u) => u.name);
// role and clients that the profiles of someone add up to; one client with two roles is refused
function profileAccess(name, ids) {
  const given = new Map();
  for (const p of ids.map((id) => profiles.find((x) => x.id === id))) {
    for (const c of p.tenants) {
      const other = given.get(c) || p;
      if (other.role !== p.role) throw new Refused(422, "profile_conflict", "two roles on one client", { user: name, client: tenantName(c), first: other.name, second: p.name });
      given.set(c, other);
    }
  }
  const role = ids.some((id) => profiles.find((x) => x.id === id).role === "analyst") ? "analyst" : "read-only";
  return { role, tenants: [...given.keys()], read_only: role === "analyst" ? [...given].filter(([, p]) => p.role === "read-only").map(([c]) => c) : [] };
}
function profileRoute(id, action, method, body) {
  if (!session.permissions.administer) throw new Refused(403, "admin_required", "you need to be an administrator");
  if (method === "GET") return { profiles: profiles.map((p) => ({ ...p, users: holders(p.id) })) };
  const p = profiles.find((x) => x.id === id);
  if (id && !p) throw notFound();
  if (action === "remove") {
    if (holders(id).length) throw new Refused(422, "profile_in_use", "the profile is in use", { users: holders(id).join(", ") });
    profiles.splice(profiles.indexOf(p), 1);
    for (const u of users) u.profiles = (u.profiles || []).filter((x) => x !== id);
    audit("remove", `profile:${id}`, `name=${p.name}`);
    return { ok: true };
  }
  if (profiles.some((x) => x !== p && x.name.toLowerCase() === body.name.toLowerCase())) throw new Refused(422, "profile_exists", `there is already a profile called ${body.name}`, { name: body.name });
  const saved = p || { id: `p${profiles.length}${Date.now().toString(16).slice(-6)}` };
  const before = { ...saved };
  Object.assign(saved, { name: body.name, role: body.role, tenants: body.tenants || [] });
  if (!p) profiles.push(saved);
  const theirs = users.filter((u) => (u.profiles || []).includes(saved.id));
  try {
    const next = theirs.map((u) => profileAccess(u.name, u.profiles));
    theirs.forEach((u, i) => Object.assign(u, next[i]));
  } catch (error) {
    Object.assign(saved, before); // a conflict saves nothing
    throw error;
  }
  audit(p ? "change" : "add", `profile:${saved.id}`, `name=${saved.name}, role=${saved.role}, tenants=${saved.tenants.join(",")}`);
  return { ok: true, id: saved.id };
}

// ---------- users ----------
const fromProfiles = (name, body) => (body.profiles?.length ? profileAccess(name, body.profiles) : { read_only: [] });
function userRoute(name, method, body) {
  if (!session.permissions.administer) throw new Refused(403, "admin_required", "you need to be an administrator");
  if (method === "GET") return { users };
  if (!name) {
    if (!slugOk(body.name)) throw new Refused(422, "username_not_valid", "user name not valid: use lowercase letters, numbers and . _ @ -");
    if (users.some((u) => u.name === body.name)) throw new Refused(422, "user_exists", `user ${body.name} already exists`, { name: body.name });
    // the password that was typed is not kept: nobody can sign in with it here
    const made = { name: body.name, role: body.role, tenants: body.tenants || [], profiles: body.profiles || [], active: true, locked: false, locked_until: null, ...fromProfiles(body.name, body) };
    users.push(made);
    audit("add", `user:${body.name}`, `role=${made.role}, tenants=${made.tenants.join(",")}`);
    return { ok: true, name: body.name };
  }
  const u = users.find((x) => x.name === name);
  if (!u) throw notFound();
  const next = { ...u };
  for (const k of ["role", "tenants", "active", "profiles"]) if (k in body) next[k] = body[k];
  Object.assign(u, next, fromProfiles(name, next));
  if (body.unlock) Object.assign(u, { locked: false, locked_until: null });
  audit("change", `user:${name}`, `changed=${Object.keys(body).filter((k) => k !== "password").join(",") || "password"}`);
  return { ok: true };
}

// ---------- API tokens: made up here, and they open nothing ----------
const apiTokens = [];
function tokenRoute(id, method, body) {
  const mine = () => apiTokens.filter((k) => k.user === me());
  if (method !== "POST") return { tokens: mine().reverse(), scopes: ["read", "decide"], days: 90 };
  if (id) {
    const k = mine().find((x) => x.id === id);
    if (!k) throw notFound();
    k.state = "revoked";
    audit("token_revoke", `token:${k.id}`, `user=${k.user}, name=${k.name}`);
    return { ok: true };
  }
  const days = body.days ?? 90;
  if (!Number.isInteger(days) || days < 1 || days > 365) throw new Refused(422, "token_days", "the token has to expire in 1 to 365 days", { maximum: 365 });
  const k = { id: (++serial).toString(16).padStart(12, "0"), user: me(), name: need(body.name, "token_name", "give the token a name of up to 100 characters", { maximum: 100 }),
    scope: body.scope === "decide" ? "decide" : "read", created: now(), expires: now() + days * 86400, last_used: null, last_ip: "", state: "active" };
  apiTokens.push(k);
  audit("token_add", `token:${k.id}`, `user=${k.user}, name=${k.name}, scope=${k.scope}, days=${days}`);
  return { ...k, token: `oaw_${k.id}_this-demo-token-opens-nothing` };
}

// ---------- routes ----------
function route(method, path, q, body) {
  if (path === "login") {
    if (!DB.sessions[body.role]) throw new Refused(401, "login_required", "you have to sign in");
    session = copy(DB.sessions[body.role]);
    session.tenants = tenants.filter((c) => body.role === "admin" || session.tenants.some((x) => x.id === c.id)).map((c) => ({ id: c.id, name: c.name, active: c.active }));
    return { user: session.user, role: session.role };
  }
  if (!session) throw new Refused(401, "login_required", "you have to sign in");
  const [head, ...rest] = path.split("/").map(decodeURIComponent);
  if (head === "logout") { session = null; return { ok: true }; }
  if (head === "session") return session;
  if (head === "my-password") return { ok: true };
  if (head === "my-tokens") return tokenRoute(rest[0], method, body);
  if (head === "queue") return queue(q);
  if (head === "proposals") return alertRoute(rest[0], rest[1], body, q);
  if (head === "overview") return overview();
  if (head === "metrics") return metrics(q);
  if (head === "report") return report(q);
  if (head === "audit") return auditLog(q);
  if (head === "templates") return DB.templates;
  if (head === "query") {
    const found = DB.queries[`${q.get("type")}|${q.get("template")}`];
    if (!found) throw notFound();
    const fill = (text) => text.replaceAll("DEMOINDEX", q.get("index")).replaceAll("demo-domain.example", q.get("domain"));
    return { ...found, ...(found.query ? { query: fill(found.query) } : {}) };
  }
  if (head === "models") return modelRoute(rest, method, body);
  if (head === "feeds") return feedsRoute(rest[0], method, body);
  if (head === "mail-server") return mailRoute(rest[0], method, body);
  if (head === "profiles") return profileRoute(rest[0], rest[1], method, body);
  if (head === "users") return userRoute(rest[0], method, body);
  if (head === "tenants" && !rest.length) return method === "POST" ? addTenant(body) : { tenants: tenants.filter((c) => visible(c.id)) };
  if (head === "tenants") return tenantRoute(rest, method, body);
  throw notFound();
}

const answer = (status, data) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

window.fetch = async (url, options = {}) => {
  const [path, query = ""] = String(url).replace(/^\/api\//, "").split("?");
  try {
    const body = options.body ? JSON.parse(options.body) : {};
    const r = route(options.method || "GET", path, new URLSearchParams(query), body);
    return r instanceof Response ? r : answer(200, copy(r));
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    return answer(e.status, { error: e.error, code: e.code, params: e.params });
  }
};
})();
