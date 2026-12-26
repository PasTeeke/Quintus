// Liaison vers Louloute : après chaque scan, l'état connu de l'actif part en une fois.
import { linkFetch } from "../link.js";
import { getContext } from "../settings.js";
import { listAssets } from "../store/assets.js";
import { audit } from "../store/audit.js";
import { atLeast } from "./notifier.js";
import { assetState } from "./scanner-service.js";

const MODULE = { vuln: "vulns", port: "ports", mail: "dns" };
// « cpe:/a:apache:http_server:2.4 » → « apache:http_server », que Louloute cherche dans les CPE des CVE.
export const cpeProduct = (cpe) => /^cpe:(?:\/|2\.3:)[aho]:([^:]+:[^:]+)/.exec(cpe || "")?.[1] || null;

// state : voir assetState() ; null quand l'actif est supprimé, ce qui clôt ses alertes.
export function linkPayload(target, state, o) {
  const want = (k) => !!state && o.louloute_send.includes(k);
  const findings = (state?.findings || []).filter((f) => !f.ignored), mods = state?.report.modules || {};
  // Date du relevé : Louloute ne rouvre une alerte résolue que si un scan plus récent voit encore le problème.
  const at = (f) => (mods[f.key.startsWith("shodan:") ? "reputation" : MODULE[f.kind] || f.kind] || mods.exploits)?.at || state.report.started_at;
  return {
    target,
    // null : ce contenu n'est pas partagé, Louloute n'y touche pas.
    alerts: state && !want("alerts") ? null : findings.filter(atLeast(o.louloute_severity)).slice(0, 1000).map((f) => ({ key: f.key, severity: f.severity, title: f.title, detail: f.detail, advice: f.advice, at: at(f) })),
    lookalikes: want("lookalikes") ? findings.filter((f) => f.kind === "typosquat").slice(0, 1000).map((f) => ({ domain: f.key.slice(5), fresh: f.severity === "high", detail: f.detail })) : [],
    products: state && !want("products") ? null : [...new Set((mods.ports?.status === "ok" ? mods.ports.data : []).map((p) => cpeProduct(p.cpe)).filter(Boolean))].slice(0, 100),
  };
}

const target = (o) => ({ url: o.louloute_url, key: o.louloute_key });

export async function pushAsset(name, state, o) {
  if (!o.louloute_url || !o.louloute_key) return;
  try { await linkFetch(target(o), "/asset", linkPayload(name, state, o)); }
  catch (e) {
    console.error(`[louloute] ${name} : ${e.message}`);
    await audit({ user: { email: "scheduler" }, action: "louloute.error", target: name, meta: { error: e.message } }).catch(() => {});
  }
}

export async function syncAll() {
  const context = await getContext(), o = context.options;
  await linkFetch(target(o), "/");
  const total = { assets: 0, alerts: 0, iocs: 0 };
  for (const asset of await listAssets()) {
    const state = await assetState(asset, context);
    if (!state) continue;
    const r = await linkFetch(target(o), "/asset", linkPayload(asset.target, state, o));
    total.assets++; total.alerts += r.alerts; total.iocs += r.iocs;
  }
  return total;
}
