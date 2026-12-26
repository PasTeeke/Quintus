import test from "node:test";
import assert from "node:assert/strict";

process.env.JWT_SECRET = "a1b2".repeat(16);
const src = new URL("../src/", import.meta.url).href;
const { OPTIONS, DEFAULT_PROFILES, parseOption, parseChanges, parseProfiles, resolveOptions, effective, parseAssetSettings, LEVELS, serializeOption } = await import(src + "options.js");
const { assess, mergeReports } = await import(src + "recon/findings.js");
const { diffReports, diffReportsStructured } = await import(src + "recon/diff.js");
const { checkTarget, isAllowed, runScan } = await import(src + "recon/orchestrator.js");
const { usefulRuns } = await import(src + "store/scans.js");
const { generateVariants, stopSignal } = await import(src + "recon/scanners.js");
const { isDue, wallClock, dueModules, inWindow } = await import(src + "services/scheduler.js");
const { webhookBody, formatText, atLeast } = await import(src + "services/notifier.js");
const { linkPayload, cpeProduct } = await import(src + "services/louloute.js");
const { linkAuth, LINK_KEY_MIN } = await import(src + "link.js");
const defaults = resolveOptions({});
const ok = (data) => ({ status: "ok", data });
const report = (modules) => ({ started_at: new Date().toISOString(), resolution: { status: "ok", data: {} }, modules });

test("chaque valeur d'origine est acceptée par son propre contrôle et survit à l'enregistrement", () => {
  for (const o of OPTIONS) assert.deepEqual(parseOption(o.key, serializeOption(o.default)), o.default, o.key);
  assert.deepEqual(parseProfiles(DEFAULT_PROFILES).map((p) => p.id), DEFAULT_PROFILES.map((p) => p.id));
});

test("aucun réglage ne peut glisser une option à un outil", () => {
  for (const [key, bad] of [["nmap_port_list", "80 -oN /tmp/x"], ["nmap_port_list", "-p-"], ["nmap_port_list", "0"], ["nmap_port_list", "90-80"], ["nuclei_tags", "-config"], ["dir_extensions", ".php -o x"],
    ["dir_words", "-w"], ["sub_words", "a b"], ["user_agent", "x\r\nHost: y"], ["scope", "-oN"], ["max_parallel", 0], ["max_parallel", ""], ["nmap_timing", "9"], ["webhook_url", "file:///etc/passwd"], ["risky_ports", "99999=5 x"]])
    assert.throws(() => parseOption(key, bad), undefined, `${key} ${bad}`);
  assert.deepEqual(parseOption("scope", "a.fr, 10.0.0.0/8"), ["a.fr", "10.0.0.0/8"]);
  assert.ok(parseChanges({ enable_vulns: true }, { profileOnly: true }).errors.enable_vulns, "un profil ne lève pas l'interdiction des tests intrusifs");
  assert.ok(parseChanges({ inconnu: 1 }).errors.inconnu);
});

test("les exclusions priment sur le périmètre", () => {
  const cfg = { scope: ["exemple.fr"], exclude: ["prod.exemple.fr"] };
  assert.equal(isAllowed("www.exemple.fr", cfg), true);
  assert.equal(isAllowed("a.prod.exemple.fr", cfg), false);
  assert.equal(isAllowed("faux-exemple.fr", cfg), false);
  assert.throws(() => checkTarget("-oN/tmp/x", { scope: [], exclude: [] }));
});

test("le score suit les réglages et les constats ignorés", () => {
  const r = report({ ports: ok([{ port: 3389 }]), vulns: ok([{ name: "X", severity: "critical", matched_at: "h" }]) });
  assert.equal(assess(r, defaults).risk.score, 52);
  assert.equal(assess(r, { ...defaults, score_critical: 0 }).risk.score, 12);
  assert.equal(assess(r, { ...defaults, risky_ports: ["3389=50 RDP"] }).risk.score, 90);
  const ignored = assess(r, defaults, new Set(["vuln:X@h"]));
  assert.equal(ignored.risk.score, 12);
  assert.equal(ignored.findings.filter((f) => f.ignored).length, 1);
  assert.equal(assess(report({ dns: ok({ mail: { spf: null, dmarc: false } }) }), defaults).findings.length, 1);
});

test("un scan partiel n'efface rien et ne crée pas de fausse alerte", () => {
  const full = report({ ports: ok([{ port: 22 }]), web: ok([]) }), partial = report({ dns: ok({ A: ["1.2.3.4"] }), ports: { status: "error" } });
  assert.deepEqual(mergeReports([partial, full]).modules.ports.data, [{ port: 22 }]);
  assert.deepEqual(diffReports(full, partial, defaults), []);
  assert.deepEqual(diffReports(partial, full, defaults), []);
  assert.equal(diffReports(full, report({ ports: ok([{ port: 22 }, { port: 80 }]) }), defaults)[0].title, "Nouveau port ouvert : 80");
  const narrow = report({ ports: { ...ok([]), tested: "custom 80" } });
  assert.deepEqual(diffReports(full, narrow, defaults), [], "un port non testé n'est pas un port fermé");
  assert.equal(diffReports(full, report({ ports: ok([]) }), defaults)[0].type, "port_gone");
  assert.equal(diffReportsStructured(full, partial).categories.find((c) => c.key === "dns").added[0], "A 1.2.3.4");
});

test("un certificat bientôt expiré alerte une fois par seuil", () => {
  const at = (days, cert) => ({ started_at: new Date(Date.now() + days * 864e5).toISOString(), modules: { tls: ok([{ port: 443, issuer: "x", not_after: new Date(Date.now() + cert * 864e5 + 3600e3).toISOString() }]) } });
  assert.equal(diffReports(at(-1, 20), at(0, 20), defaults).length, 1);
  assert.equal(diffReports(at(-1, 15), at(0, 15), defaults).length, 0);
  assert.equal(diffReports(at(-1, 6), at(0, 6), defaults).length, 1);
});

test("la fréquence suit le jour du fuseau choisi", () => {
  assert.equal(wallClock("Europe/Paris", new Date("2026-05-31T22:30:00Z")), Date.UTC(2026, 5, 1, 0, 30)); // déjà lundi 1er juin à Paris
  const monday1st = { day: 1, date: 1 };
  assert.equal(isDue("daily", monday1st, "3"), true);
  assert.equal(isDue("weekly", monday1st, "3"), false);
  assert.equal(isDue("weekly", monday1st, "1"), true);
  assert.equal(isDue("monthly", { day: 2, date: 2 }, "1"), false);
});

test("les alertes sont filtrées, triées et neutralisées", () => {
  const items = [{ target: "a.fr", severity: "low", title: "x" }, { target: "a.fr", severity: "critical", title: "<!channel> y" }];
  assert.deepEqual(items.filter(atLeast("high")).map((i) => i.severity), ["critical"]);
  assert.match(formatText("T", items), /^T\n\[critique\]/);
  assert.ok(!webhookBody("slack", "T", items).text.includes("<!channel>"));
  assert.deepEqual(webhookBody("discord", "T", items).allowed_mentions, { parse: [] });
  assert.equal(webhookBody("json", "T", items).items.length, 2);
});

test("une clé inconnue est refusée, même remise à zéro", () => {
  assert.ok(parseChanges({ inconnu: null }).errors.inconnu);
});

test("l'actif prime sur le profil, qui prime sur les réglages généraux", () => {
  const context = { options: { ...defaults, default_profile: "standard" }, profiles: DEFAULT_PROFILES };
  const own = parseAssetSettings({ modules: ["typosquat", "dns", "faux"], overrides: { nmap_ports: "custom", nuclei_rate: 1, every_vulns: 168 } });
  const cfg = effective(context, { profile: "approfondi", ...own });
  assert.deepEqual([cfg.modules, cfg.nmap_ports, cfg.nuclei_rate, cfg.nmap_timeout], [["dns", "typosquat"], "custom", 1, 480]);
  assert.deepEqual(effective(context, { modules: "", overrides: {} }).modules, DEFAULT_PROFILES[1].modules);
  const chosen = effective(context, { ...own }, "discret");
  assert.deepEqual([chosen.modules, chosen.nuclei_rate], [DEFAULT_PROFILES[0].modules, 1], "un profil choisi à la main garde le débit réduit de l'actif");
  for (const bad of ["enable_vulns", "scope", "key_nvd", "inconnu"]) assert.throws(() => parseAssetSettings({ overrides: { [bad]: true } }), undefined, bad);
});

test("les niveaux n'emploient que des valeurs permises, et Normal est le réglage d'origine", () => {
  for (const [m, list] of Object.entries(LEVELS)) for (const { name, values } of list) for (const [k, v] of Object.entries(values)) {
    assert.deepEqual(parseOption(k, v), v, `${m} ${name} ${k}`);
    assert.equal(OPTIONS.find((o) => o.key === k).module, m, k);
    if (name === "Normal") assert.deepEqual(v, defaults[k], k);
  }
});

test("chaque module suit son propre délai", () => {
  const cfg = { ...defaults, timezone: "Europe/Paris", monitor_time: "08:00", monitor_frequency: "daily", enable_vulns: true, modules: ["dns", "ports", "vulns"], every_ports: 6, every_vulns: 168 };
  const at = (s) => new Date(`2026-06-${s}:00Z`); // 08:00 à Paris = 06:00Z
  const due = (moduleRuns, now) => dueModules({ createdAt: at("01T00:00"), lastScanAt: at("01T00:00"), moduleRuns }, cfg, at(now));
  const ran = { dns: at("10T06:00"), ports: at("10T06:00"), vulns: at("10T06:05") };
  assert.deepEqual(due(ran, "10T11:59"), []);
  assert.deepEqual(due(ran, "10T12:00"), ["ports"]);
  assert.deepEqual(due({ ...ran, ports: at("11T05:00") }, "11T06:00"), ["dns"]);
  assert.deepEqual(due({ ...ran, ports: at("17T05:00") }, "17T06:00"), ["dns", "vulns"], "7 jours plus tard, malgré 5 minutes de retard");
  assert.ok(!due(ran, "16T06:00").includes("vulns"));
  assert.ok(due({}, "10T07:00").includes("vulns"), "jamais lancé : au premier rendez-vous");
  cfg.enable_vulns = false;
  assert.ok(!due(ran, "30T06:00").includes("vulns"));
});

test("un module rare reste connu entre des scans fréquents", () => {
  const runs = [...Array.from({ length: 200 }, (_, i) => ({ id: i, modules: "ports" })), { id: 200, modules: "ports,vulns" }];
  assert.deepEqual(usefulRuns(runs, 2).map((r) => r.id), [0, 1, 200]);
  const cert = (at, modules) => ({ ...report(modules), started_at: at });
  assert.equal(mergeReports([cert("2026-06-10", { ports: ok([]) }), cert("2026-06-01", { tls: ok([]) })]).modules.tls.at, "2026-06-01");
});

test("les ressemblances décochées ne sont pas testées", () => {
  const v = generateVariants("acme", "fr", ["fr", "com"], ["login"], ["TLD alternatif", "mot-clé"]);
  assert.deepEqual([v.has("acme.com"), v.has("acme-login.fr"), v.has("acm.fr")], [true, true, false]);
});

test("la plage horaire passe minuit et suit les jours permis", () => {
  const at = (iso) => new Date(iso), o = { ...defaults, timezone: "UTC", window_from: "22:00", window_to: "06:00" };
  assert.ok(inWindow({ ...o, window_from: "", window_to: "" }, at("2026-03-02T12:00:00Z")));
  assert.ok(inWindow(o, at("2026-03-02T23:00:00Z")) && inWindow(o, at("2026-03-03T05:59:00Z")));
  assert.ok(!inWindow(o, at("2026-03-03T06:00:00Z")) && !inWindow(o, at("2026-03-03T12:00:00Z")));
  assert.ok(!inWindow({ ...o, window_days: ["6", "0"] }, at("2026-03-02T23:00:00Z")), "lundi refusé");
  assert.ok(inWindow({ ...o, window_from: "09:00", window_to: "" }, at("2026-03-02T23:00:00Z")));
});

test("un scan arrêté garde ce qui est fini et ne rend pas de résultat coupé", async () => {
  const stop = new AbortController(), cfg = { ...effective({ options: defaults, profiles: DEFAULT_PROFILES }, null, "standard"), one_by_one: true, module_pause: 60, wordlists: {}, keys: {} };
  setTimeout(() => stop.abort(new Error("Arrêté à la demande")), 200);
  const t = Date.now(), rep = await stopSignal.run(stop.signal, () => runScan("127.0.0.1", ["whois", "tls"], cfg));
  assert.ok(Date.now() - t < 3000, "la pause est interrompue");
  assert.equal(rep.stopped, "Arrêté à la demande");
  assert.equal(rep.modules.tls.status, "error");
});

test("Louloute reçoit les constats graves, les sosies et les logiciels, sans ce qui est ignoré", () => {
  const r = mergeReports([report({ ports: ok([{ port: 3389, cpe: "cpe:/a:apache:http_server:2.4.1" }, { port: 22, cpe: "" }]), vulns: ok([{ name: "X", severity: "critical", matched_at: "h" }, { name: "Y", severity: "low", matched_at: "h" }]), typosquat: ok({ results: [{ domain: "exernple.fr", ip: "1.2.3.4" }] }) })]);
  const p = linkPayload("exemple.fr", { report: r, ...assess(r, defaults, new Set(["port:3389"])) }, defaults);
  assert.deepEqual(p.alerts.map((a) => a.key), ["vuln:X@h"]);
  assert.equal(p.alerts[0].at, r.started_at);
  assert.deepEqual(p.lookalikes.map((l) => l.domain), ["exernple.fr"]);
  assert.deepEqual(p.products, ["apache:http_server"]);
  assert.equal(cpeProduct("cpe:2.3:o:linux:linux_kernel:5"), "linux:linux_kernel");
  const none = linkPayload("exemple.fr", { report: r, findings: [] }, { ...defaults, louloute_send: [] });
  assert.deepEqual([none.alerts, none.products], [null, null], "un contenu non partagé ne vide rien de l'autre côté");
  assert.deepEqual(linkPayload("exemple.fr", null, defaults), { target: "exemple.fr", alerts: [], lookalikes: [], products: [] }, "actif supprimé : tout est clos");
});

test("la liaison reste fermée sans clé, avec une clé courte ou une clé fausse", async () => {
  const call = async (key, sent) => { let out = "ok"; const res = { status: (c) => ({ json: () => { out = c; } }) }; await linkAuth(() => key)({ headers: { authorization: sent && `Bearer ${sent}` } }, res, () => {}); return out; };
  const good = "k".repeat(LINK_KEY_MIN);
  assert.deepEqual([await call("", ""), await call("court", "court"), await call(good, "faux"), await call(good), await call(good, good)], [503, 503, 401, 401, "ok"]);
});

const { syncFollowups, withFollowup, statusOf } = await import(src + "recon/followup.js");
const { parseKev, parseEpss, threatsStale } = await import(src + "services/threats.js");
const { describeChanges } = await import(src + "services/scanner-service.js");

test("une faille déjà exploitée passe devant, un rapprochement par version reste prudent", () => {
  const kev = parseKev({ vulnerabilities: [{ cveID: "CVE-2021-44228", dateAdded: "2021-12-10", knownRansomwareCampaignUse: "Known" }] });
  const epss = parseEpss({ data: [{ cve: "CVE-2020-0001", epss: "0.42" }] }, ["CVE-2020-0001", "CVE-2020-0002"]);
  assert.equal(epss["CVE-2020-0002"], null);
  const r = report({
    vulns: ok([{ name: "Log4Shell", template: "CVE-2021-44228", severity: "medium", matched_at: "h" }]),
    exploits: ok([{ cve: "CVE-2021-44228" }, { cve: "CVE-2020-0001" }, { cve: "CVE-2020-0002" }]),
  });
  const { findings, risk } = assess(r, defaults, new Set(), { kev, epss });
  assert.deepEqual(findings.map((f) => f.severity), ["critical", "high", "high", "medium"]);
  assert.equal(findings[0].kev.ransomware, true);
  assert.equal(risk.score - assess(r, defaults).risk.score, defaults.score_kev, "une CVE vue deux fois ne compte qu'une fois");
  assert.throws(() => parseKev({}));
  assert.ok(threatsStale({ kevAt: Date.now() }) && !threatsStale({ kevAt: Date.now(), epssAt: Date.now() }));
});

test("un constat est corrigé ou revenu seulement si le scan l'a vraiment revérifié", () => {
  const row = (key, kind, x) => ({ id: key, key, kind, title: key, severity: "high", fixedAt: null, ...x });
  const port = row("port:23", "port"), before = { ports: { status: "ok", tested: "top 1000" } };
  const fixed = (rows, mods, b = before) => syncFollowups(rows, [], report(mods), b).fixed.map((r) => r.key);
  assert.deepEqual(fixed([port], { ports: { ...ok([]), tested: "top 1000" } }), ["port:23"]);
  assert.deepEqual(fixed([port], { ports: { ...ok([]), tested: "top 100" } }), [], "liste de ports plus courte");
  assert.deepEqual(fixed([port], { ports: { status: "error" } }), []);
  assert.deepEqual(fixed([port], { dns: ok({}) }), [], "module non lancé");
  assert.deepEqual(fixed([row("vuln:a@b", "vuln")], { vulns: { ...ok([]), sources_errors: ["nuclei: arrêté"] } }), []);
  assert.deepEqual(fixed([row("mail:spf", "mail"), row("mail:dmarc", "mail")], { dns: ok({ mail: { spf: null, dmarc: true } }) }), ["mail:dmarc"]);
  assert.deepEqual(fixed([row("shodan:CVE-1", "exploit")], { exploits: ok([]), reputation: ok({ internetdb: null }) }), []);

  const f = { key: "port:23", kind: "port", severity: "high", title: "Telnet", ignored: false };
  const now = report({ ports: ok([]) }), was = { ...port, fixedAt: new Date(0) };
  const { back } = syncFollowups([was], [f], now, before);
  assert.equal(back.length, 1);
  assert.equal(syncFollowups([{ ...port, fixedAt: new Date(Date.now() + 1000) }], [f], now, before).back.length, 0, "marqué pendant le scan");
  assert.match(describeChanges([], [f], back)[0].title, /^Constat revenu/);
  const again = describeChanges([{ key: "port:23", title: "Nouveau port ouvert : 23", severity: "medium" }], [f], back);
  assert.equal(again.length, 1);
  assert.match(again[0].title, /revenu après correction/);
  assert.equal(again[0].severity, "high");

  assert.equal(statusOf(was), "fixed");
  assert.equal(statusOf({ returnedAt: new Date() }), "back");
  assert.deepEqual(withFollowup([], [port, was]).map((x) => [x.gone, x.status]), [[true, "fixed"]]);
});
