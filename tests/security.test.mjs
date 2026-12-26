import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import vm from "node:vm";

const secrets = new URL("../backend/src/check-secrets.js", import.meta.url).href;
const start = (fn, value) => spawnSync(process.execPath, ["--input-type=module", "-e",
  `import { ${fn} } from ${JSON.stringify(secrets)}; ${fn}(${JSON.stringify(value)})`], { env: { PATH: process.env.PATH, NODE_ENV: "production" } }).status;

test("un secret absent, court ou d'exemple bloque le démarrage", () => {
  for (const bad of ["", "court", "change-me-".repeat(5), "__" + "x".repeat(40)]) assert.equal(start("assertJwtSecret", bad), 1, bad);
  assert.equal(start("assertJwtSecret", "a1b2".repeat(16)), 0);
  for (const bad of ["", "admin123", "change-me-admin-password"]) assert.equal(start("assertAdminPassword", bad), 1, bad);
  assert.equal(start("assertAdminPassword", "7f3a9c0d1e2b"), 0);
});

test("le .env.example est refusé tel quel", () => {
  const text = readFileSync(new URL("../.env.example", import.meta.url), "utf8");
  const get = (k) => (text.match(new RegExp(`^${k}=(.*)$`, "m"))?.[1] || "").trim();
  assert.equal(start("assertJwtSecret", get("JWT_SECRET")), 1);
  assert.equal(start("assertAdminPassword", get("SEED_ADMIN_PASSWORD")), 1);
});

// Le module a besoin d'undici : ce test est passé si les dépendances ne sont pas installées.
const noDeps = !existsSync(new URL("../backend/node_modules/undici", import.meta.url));
test("les adresses internes et les autres protocoles sont refusés", { skip: noDeps }, async () => {
  const { assertPublicUrl, guardedLookup } = await import("../backend/src/public-fetch.js");
  // Même contrôle à la connexion, pour un nom qui change d'adresse après la première vérification.
  await assert.rejects(new Promise((ok, ko) => guardedLookup("localhost", {}, (e) => (e ? ko(e) : ok()))), /réseau interne/);
  for (const url of ["http://127.0.0.1/", "http://localhost/", "http://10.1.2.3/", "http://169.254.169.254/", "http://[::1]/",
    "http://[::ffff:127.0.0.1]/", "http://2130706433/", "file:///etc/passwd"]) await assert.rejects(assertPublicUrl(url), undefined, url);
  await assertPublicUrl("https://1.1.1.1/");
});

test("jsArg et safeUrl neutralisent une valeur hostile", () => {
  const context = vm.createContext({ window: {}, URL, location: { href: "https://app.test/", origin: "https://app.test" },
    document: { addEventListener() {}, documentElement: {}, querySelectorAll: () => [] }, MutationObserver: class { observe() {} } });
  vm.runInContext(readFileSync(new URL("../backend/public/suite/suite.js", import.meta.url), "utf8"), context);
  const hostile = `x');"><script>alert(1)</script>&#39;`;
  const attr = vm.runInContext(`jsArg(${JSON.stringify(hostile)})`, context);
  assert.doesNotMatch(attr, /["'<>]/);
  const decoded = attr.replace(/&#(\d+);/g, (_, code) => String.fromCharCode(code));
  assert.equal(vm.runInNewContext(decoded), hostile);
  assert.equal(vm.runInContext(`safeUrl("javascript:alert(1)")`, context), "#");
});
