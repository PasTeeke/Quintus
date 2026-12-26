export const notFound = (_req, res) =>
  res.status(404).json({ error: "Ressource introuvable" });

// eslint-disable-next-line no-unused-vars
export function errorHandler(err, _req, res, _next) {
  console.error("[error]", err?.stack || err?.message || err);
  if (res.headersSent) return;
  res.status(err.status || 500).json({ error: err.publicMessage || "Erreur interne" });
}
