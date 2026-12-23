// ROXY Gifts 2026 — Turso edition. Frontend (GitHub Pages) calls the
// Cloudflare Worker API (worker.mjs in this repo); the Turso token lives
// ONLY in Cloudflare Worker secrets. Netlify API kept as fallback.
window.ROXY_CONFIG = {
  API_BASE: "https://roxy-gifts-api.abooufm098.workers.dev"
};
