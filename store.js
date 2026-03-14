// ─────────────────────────────────────────────
//  ThreatLens — In-Memory Data Store
//  Acts as the database layer (swap for MongoDB/PostgreSQL in production)
// ─────────────────────────────────────────────

const scans = [];
const MAX_SCANS = 200;

function addScan(scan) {
  const record = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    timestamp: new Date().toISOString(),
    ...scan,
  };
  scans.unshift(record);
  if (scans.length > MAX_SCANS) scans.pop();
  return record;
}

function getScans(limit = 50, filterLevel = null) {
  let result = filterLevel ? scans.filter(s => s.riskLevel === filterLevel) : scans;
  return result.slice(0, limit);
}

function getScanById(id) {
  return scans.find(s => s.id === id) || null;
}

function getStats() {
  const levels = { SAFE: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  const types  = {};
  let totalScore = 0;

  scans.forEach(s => {
    if (levels[s.riskLevel] !== undefined) levels[s.riskLevel]++;
    types[s.scanType] = (types[s.scanType] || 0) + 1;
    totalScore += (s.riskScore || 0);
  });

  const threats = (levels.HIGH || 0) + (levels.CRITICAL || 0);
  const avgScore = scans.length ? Math.round(totalScore / scans.length) : 0;

  // Scans in last 24 hours
  const oneDayAgo = Date.now() - 86400000;
  const recent24h = scans.filter(s => new Date(s.timestamp).getTime() > oneDayAgo).length;

  return {
    total: scans.length,
    threats,
    avgScore,
    recent24h,
    levels,
    types,
    lastScan: scans[0]?.timestamp || null,
  };
}

module.exports = { addScan, getScans, getScanById, getStats };
