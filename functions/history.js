// ─────────────────────────────────────────────
//  Serverless Function: Scan History
//  GET  /api/history         — all scans (paginated)
//  GET  /api/history/:id     — single scan
//  In production: deploy as AWS Lambda / Netlify Function
// ─────────────────────────────────────────────

const { getScans, getScanById } = require('../store');

function historyListHandler(req, res) {
  const limit  = Math.min(parseInt(req.query.limit)  || 50, 100);
  const filter = req.query.level || null;
  const scans  = getScans(limit, filter);
  res.json({ success: true, count: scans.length, scans });
}

function historyDetailHandler(req, res) {
  const scan = getScanById(req.params.id);
  if (!scan) return res.status(404).json({ success: false, error: 'Scan not found' });
  res.json({ success: true, scan });
}

module.exports = { historyListHandler, historyDetailHandler };
