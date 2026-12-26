// Récupère une adresse saisie par un utilisateur sans donner accès au réseau interne du serveur.
import dns from "node:dns";
import { lookup } from "node:dns/promises";
import net from "node:net";
import { Agent, fetch } from "undici";

const blocked = new net.BlockList();
for (const [ip, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3]]) blocked.addSubnet(ip, bits, "ipv4");
for (const [ip, bits] of [["::", 127], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8], ["64:ff9b::", 96]]) blocked.addSubnet(ip, bits, "ipv6");

const privateAllowed = () => /^(1|true|yes|on)$/i.test(process.env.ALLOW_PRIVATE_URLS || "");
function assertPublic(addresses) {
  for (const { address, family } of addresses)
    if (blocked.check(address, family === 6 ? "ipv6" : "ipv4"))
      throw new Error("Adresse du réseau interne refusée (ALLOW_PRIVATE_URLS=true pour l'autoriser)");
}

// Contrôle l'adresse au moment de la connexion : un nom qui change de réponse entre deux résolutions ne passe pas.
export function guardedLookup(host, options, done) {
  dns.lookup(host, { ...options, all: true }, (err, addresses) => {
    if (err) return done(err);
    try { if (!privateAllowed()) assertPublic(addresses); } catch (e) { return done(e); }
    options.all ? done(null, addresses) : done(null, addresses[0].address, addresses[0].family);
  });
}
const agent = new Agent({ connect: { lookup: guardedLookup } });

export async function assertPublicUrl(url) {
  const u = new URL(url);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("Seules les adresses http(s) sont acceptées");
  if (!privateAllowed()) assertPublic(await lookup(u.hostname.replace(/^\[|\]$/g, ""), { all: true }));
}

export async function publicFetch(url, options = {}) {
  for (let hop = 0; hop < 5; hop++) {
    await assertPublicUrl(url);
    const res = await fetch(url, { ...options, redirect: "manual", dispatcher: agent });
    const location = [301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location");
    if (!location) return res;
    url = new URL(location, url).toString();
  }
  throw new Error("Trop de redirections");
}
