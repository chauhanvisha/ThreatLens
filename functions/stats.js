// ─────────────────────────────────────────────
//  Serverless Function: Dashboard Statistics
//  GET /api/stats — aggregated scan metrics
//  In production: deploy as AWS Lambda / Netlify Function
// ─────────────────────────────────────────────

const { getStats } = require('../store');

function statsHandler(req, res) {
  const stats = getStats();
  res.json({ success: true, stats });
}

module.exports = statsHandler;
