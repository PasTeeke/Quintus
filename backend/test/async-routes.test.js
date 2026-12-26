import test from "node:test";
import assert from "node:assert/strict";
import express from "express";
import "../src/async-routes.js";

test("une erreur dans une route async donne une réponse, le serveur reste debout", async () => {
  const app = express();
  app.get("/ko", async () => { throw new Error("x"); });
  app.get("/ok", async (_req, res) => res.json(1));
  app.use((_err, _req, res, _next) => res.status(500).json({ error: "Erreur interne" }));
  const server = app.listen(0);
  const url = `http://localhost:${server.address().port}`;
  assert.equal((await fetch(url + "/ko")).status, 500);
  assert.equal((await fetch(url + "/ok")).status, 200);
  server.close();
});
