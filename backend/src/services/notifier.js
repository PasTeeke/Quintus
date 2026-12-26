// Envoi des alertes vers une messagerie (webhook) et par e-mail.
import nodemailer from "nodemailer";
import { publicFetch } from "../public-fetch.js";
import { SEVERITIES } from "../options.js";

const LABEL = { critical: "critique", high: "élevée", medium: "moyenne", low: "faible", info: "information" };
const MAX_LINES = 25;

export const atLeast = (min) => (item) => SEVERITIES.indexOf(item.severity) <= SEVERITIES.indexOf(min);

// items : [{ target, severity, title, detail }]
export function formatText(title, items) {
  const sorted = [...items].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const lines = sorted.slice(0, MAX_LINES).map((i) => `[${LABEL[i.severity] || i.severity}] ${i.target} : ${i.title}`);
  if (sorted.length > MAX_LINES) lines.push(`… et ${sorted.length - MAX_LINES} autre(s), voir Quintus.`);
  return [title, ...lines].join("\n");
}

export function webhookBody(format, title, items) {
  const text = formatText(title, items);
  if (format === "discord") return { content: text.slice(0, 1990), allowed_mentions: { parse: [] } };
  // Les titres viennent des cibles scannées : on neutralise <!channel>, <@id> et les liens déguisés.
  if (format === "slack") return { text: text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;") };
  if (format === "teams") return { type: "message", attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: { type: "AdaptiveCard", version: "1.4", body: text.split("\n").map((t) => ({ type: "TextBlock", text: t.replace(/([[\]*_])/g, "\\$1"), wrap: true })) } }] };
  return { title, items };
}

// Renvoie [{ channel, error? }] pour chaque canal configuré.
export async function notify(o, title, items) {
  const jobs = [];
  if (o.webhook_url) jobs.push(["webhook", async () => {
    const res = await publicFetch(o.webhook_url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(webhookBody(o.webhook_format, title, items)), signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error(`réponse ${res.status}`);
  }]);
  if (o.mail_to.length) jobs.push(["e-mail", async () => {
    if (!o.smtp_host || !o.mail_from) throw new Error("serveur SMTP ou expéditeur manquant");
    const t = nodemailer.createTransport({ host: o.smtp_host, port: o.smtp_port, secure: o.smtp_port === 465, auth: o.smtp_user ? { user: o.smtp_user, pass: o.smtp_password } : undefined, connectionTimeout: 15000 });
    await t.sendMail({ from: o.mail_from, to: o.mail_to, subject: title, text: formatText(title, items) });
  }]);
  return Promise.all(jobs.map(async ([channel, send]) => {
    try { await send(); return { channel }; }
    catch (e) { return { channel, error: String(e.message || e).slice(0, 200) }; }
  }));
}
