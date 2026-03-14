// ═══════════════════════════════════════════════════════════
//  ThreatLens — API Gateway (Serverless Architecture)
//
//  Architecture:
//    API Gateway (this file)
//      └── functions/analyze.js    → AI analysis (OpenAI Codex key)
//      └── functions/quickscan.js  → Pattern-based scan
//      └── functions/history.js    → Scan history CRUD
//      └── functions/stats.js      → Dashboard statistics
//    store.js                      → In-memory database layer
//
//  Deploy to production: each function/ file → AWS Lambda / Netlify Function
// ═══════════════════════════════════════════════════════════

require('dotenv').config();
const express = require('express');
const cors    = require('cors');
const path    = require('path');

// Import serverless functions
const analyzeHandler                          = require('./functions/analyze');
const quickscanHandler                        = require('./functions/quickscan');
const { historyListHandler, historyDetailHandler } = require('./functions/history');
const statsHandler                            = require('./functions/stats');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ── API Routes (each maps to a serverless function) ──────────
app.post('/api/analyze',       analyzeHandler);
app.post('/api/quickscan',     quickscanHandler);
app.get('/api/history',        historyListHandler);
app.get('/api/history/:id',    historyDetailHandler);
app.get('/api/stats',          statsHandler);

// ── Health check ─────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'ThreatLens API Gateway',
    version: '1.0.0',
    functions: ['analyze', 'quickscan', 'history', 'stats'],
    aiModel: 'gpt-3.5-turbo (OpenAI Codex key)',
    timestamp: new Date().toISOString(),
  });
});

// ── SPA fallback ─────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log('\n');
  console.log('  ████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗');
  console.log('     ██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝');
  console.log('     ██║   ███████║██████╔╝█████╗  ███████║   ██║   ');
  console.log('     ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║   ');
  console.log('     ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║   ');
  console.log('     ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝   ');
  console.log('\n  🛡️  AI Security Intelligence Platform');
  console.log(`  🌐  http://localhost:${PORT}`);
  console.log('\n  Serverless Functions:');
  console.log(`  ✓  POST /api/analyze       → functions/analyze.js`);
  console.log(`  ✓  POST /api/quickscan     → functions/quickscan.js`);
  console.log(`  ✓  GET  /api/history       → functions/history.js`);
  console.log(`  ✓  GET  /api/stats         → functions/stats.js`);
  console.log(`  ✓  GET  /api/health        → health check`);
  console.log('\n  AI: gpt-3.5-turbo via OpenAI (Codex key)\n');
});
