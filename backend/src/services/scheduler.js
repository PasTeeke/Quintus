// Surveillance planifiée : chaque minute, lance les modules dont c'est le tour, actif par actif, puis envoie les alertes.
import cron from "node-cron";
import * as assets from "../store/assets.js";
import { audit } from "../store/audit.js";
import { getContext, getOptions, getThreats } from "../settings.js";
import { effective } from "../options.js";
import { refreshThreats, threatsStale } from "./threats.js";
import { assetState, rescore, startScan, purgeRuns, isBusy, markRuns, typosquatOwner, BusyError, StoppedError } from "./scanner-service.js";
import { notify, atLeast } from "./notifier.js";

let running = 0;
let task = null;
const HOUR = 3600000, DAY = 24 * HOUR;

// day : 0 = dimanche … 6 = samedi ; date : jour du mois.
export const isDue = (frequency, { day, date }, weekday) =>
  frequency === "weekly" ? day === Number(weekday) : frequency === "monthly" ? date === 1 : true;

// Heure murale du fuseau, en millisecondes. Seules des différences sont calculées dessus.
export function wallClock(timezone, date) {
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-GB", { timeZone: timezone, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric" }).formatToParts(date).map((x) => [x.type, Number(x.value)]));
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
}

// Dernier rendez-vous passé pour une fréquence (heure murale).
function lastSlot(now, o, frequency) {
  const [h, m] = o.monitor_time.split(":").map(Number);
  let slot = now - (now % DAY) + h * HOUR + m * 60000;
  if (slot > now) slot -= DAY;
  while (!isDue(frequency, { day: new Date(slot).getUTCDay(), date: new Date(slot).getUTCDate() }, o.monitor_weekday)) slot -= DAY;
  return slot;
}

// Modules à lancer maintenant pour un actif. cfg : voir effective() dans options.js.
export function dueModules(asset, cfg, date = new Date()) {
  const clock = (d) => wallClock(cfg.timezone, new Date(d));
  const now = clock(date), ran = asset.moduleRuns || {};
  const daily = lastSlot(now, cfg, "daily"), usual = lastSlot(now, cfg, asset.frequency || cfg.monitor_frequency);
  return cfg.modules.filter((m) => {
    if (m === "vulns" && !cfg.enable_vulns) return false;
    const hours = cfg[`every_${m}`], last = clock(ran[m] || asset.lastScanAt || asset.createdAt);
    if (!hours) return last < usual;
    if (hours % 24) return !ran[m] || now - last >= hours * HOUR;
    // Nombre de jours ronds : à l'heure de la surveillance. La demi-journée absorbe les scans partis en retard.
    return last < daily && (!ran[m] || daily - last >= hours * HOUR - DAY / 2);
  });
}

// Plage permise pour démarrer un scan automatique. 22:00 → 06:00 passe minuit.
export function inWindow(o, date = new Date()) {
  const at = new Date(wallClock(o.timezone, date)), hm = at.toISOString().slice(11, 16);
  const { window_from: from, window_to: to } = o;
  if (o.window_days.length && !o.window_days.includes(String(at.getUTCDay()))) return false;
  if (!from && !to) return true;
  const a = from || "00:00", b = to || "24:00";
  return a <= b ? hm >= a && hm < b : hm >= a || hm < b;
}

export async function runMonitoring(trigger = "scheduled") {
  const context = await getContext(), o = context.options;
  if (trigger === "scheduled" && !inWindow(o)) return;
  const all = await assets.listAssets();
  const due = all.filter((a) => a.monitored && !isBusy(a.target)).map((asset) => {
    const cfg = effective(context, asset);
    const modules = trigger === "scheduled" ? dueModules(asset, cfg) : cfg.modules;
    return { asset, modules: modules.filter((m) => m !== "typosquat" || !typosquatOwner(asset, all, context)) };
  }).filter((d) => d.modules.length);
  if (!due.length) return;
  running++;
  try {
    console.log(`[monitor] démarrage (${trigger}) : ${due.length} actif(s).`);
    const items = [];
    let failed = 0;
    await Promise.all(due.map(async ({ asset, modules }) => {
      try {
        const { done } = await startScan({ target: asset.target, modules, trigger: "scheduled", asset, user: { email: "scheduler" } });
        const { changes } = await done;
        items.push(...changes.filter(atLeast(o.alert_severity)).map((c) => ({ target: asset.target, ...c })));
      } catch (e) {
        if (e instanceof BusyError || e instanceof StoppedError) return;
        failed++;
        await markRuns(asset, modules).catch(() => {}); // refusé avant de partir (hors périmètre, par exemple)
        console.error(`[monitor] échec ${asset.target} : ${e.message}`);
        if (o.alert_errors) items.push({ target: asset.target, severity: "medium", title: `le scan a échoué (${String(e.message).slice(0, 150)})` });
      }
    }));
    console.log(`[monitor] terminé : ${due.length - failed} ok, ${failed} échec(s).`);
    if (items.length) for (const r of await notify(o, `${o.org_name} : ${items.length} alerte(s)`, items))
      await audit({ user: { email: "scheduler" }, action: r.error ? "alert.error" : "alert.sent", target: r.channel, meta: r });
    await purgeRuns();
  } finally {
    running--;
  }
}

// Renouvelle les listes une fois par jour, même sans scan : une faille connue peut devenir exploitée entre-temps.
export async function updateThreats() {
  if (!(await getOptions()).threats || !threatsStale(await getThreats())) return;
  const all = await assets.listAssets(), context = await getContext(), cves = [];
  for (const a of all) cves.push(...((await assetState(a, context))?.findings || []).map((f) => f.cve).filter(Boolean));
  if (!(await refreshThreats(cves))) return;
  const fresh = await getContext();
  for (const a of all) await rescore(a, fresh);
}
export function startThreats() {
  const run = () => updateThreats().catch((e) => console.error("[menaces]", e.message));
  cron.schedule("17 * * * *", run);
  return run();
}

export const isRunning = () => running > 0;

// Rappelé après chaque changement de réglage : l'ancien horaire est remplacé.
export async function startScheduler() {
  const o = await getOptions();
  await task?.destroy();
  task = null;
  if (!o.monitor_enabled) { console.log("[monitor] surveillance planifiée désactivée."); return; }
  task = cron.schedule("* * * * *", () => { runMonitoring().catch((e) => console.error("[monitor]", e)); });
  console.log(`[monitor] surveillance planifiée à ${o.monitor_time} (${o.timezone}), délais par module compris.`);
}
