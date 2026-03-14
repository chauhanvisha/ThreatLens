// ─────────────────────────────────────────────
//  Serverless Function: Quick Pattern-Based Scan
//  Checks against built-in threat database + regex patterns
//  No AI, no external API — works 100% offline
//  In production: deploy as AWS Lambda / Netlify Function
// ─────────────────────────────────────────────

const { addScan } = require('../store');
const { checkDatabase } = require('../data/threatdb');

const PATTERNS = [
  { re: /paypal|apple|google|microsoft|amazon|netflix|bank|chase|wellsfargo/i, weight: 35, label: 'Brand name used in suspicious URL' },
  { re: /login|signin|account|verify|confirm|update|secure|password/i,         weight: 22, label: 'Credential harvesting keywords found' },
  { re: /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,                                  weight: 42, label: 'Raw IP address used instead of domain name' },
  { re: /bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|short\.io|tiny\.cc|cutt\.ly/i,  weight: 28, label: 'URL shortener hides real destination' },
  { re: /free|winner|prize|urgent|click.{0,10}now|limited.{0,10}time|act.{0,10}fast/i, weight: 30, label: 'Urgency or "too good to be true" language' },
  { re: /\.tk|\.ml|\.ga|\.cf|\.gq|\.pw|\.top|\.click|\.loan|\.party/i,        weight: 38, label: 'High-risk domain extension (commonly used by scammers)' },
  { re: /https?:\/\/[^/]+\.[^/]+\.[^/]+\.[^/]+/,                               weight: 18, label: 'Too many subdomains — common phishing trick' },
  { re: /%[0-9a-f]{2}/i,                                                        weight: 20, label: 'Encoded characters hide the real URL' },
  { re: /javascript:|data:|vbscript:/i,                                          weight: 50, label: 'Code injection attempt in URL' },
  { re: /\.(exe|bat|cmd|scr|vbs|ps1|msi|reg|hta)\b/i,                           weight: 45, label: 'Dangerous file type — could install malware if downloaded' },
];

function quickscanHandler(req, res) {
  const { url } = req.body;
  if (!url) return res.status(400).json({ success: false, error: 'Missing url field' });

  // ── Step 1: Check against built-in threat intelligence database ──
  const dbResult = checkDatabase(url);

  let score = 0;
  const found = [];
  let dbHit = false;
  let attackType = 'Suspicious URL';
  let mitre = 'T1566 — Phishing';

  if (dbResult.found) {
    dbHit = true;
    found.push(`🔴 DATABASE MATCH: ${dbResult.reason}`);
    attackType = dbResult.category || 'Known Threat';
    // Database matches get a significant score boost
    score += dbResult.severity === 'CRITICAL' ? 70 : 50;
    mitre = attackType.includes('Brute') ? 'T1110 — Brute Force'
          : attackType.includes('Injection') ? 'T1190 — Exploit Public-Facing App'
          : 'T1566 — Phishing';
  }

  // ── Step 2: Run pattern matching on top ──
  PATTERNS.forEach(({ re, weight, label }) => {
    if (re.test(url)) { score += weight; found.push(label); }
  });

  score = Math.min(score, 100);
  const level = score >= 80 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 40 ? 'MEDIUM' : score >= 20 ? 'LOW' : 'SAFE';

  // ── Build plain-English explanation ──
  let explanation, verdict;
  if (dbHit && dbResult.severity === 'CRITICAL') {
    explanation = `This URL was found in our threat intelligence database. ${dbResult.reason}. ${found.length - 1} additional suspicious pattern(s) were also detected.`;
    verdict = 'CONFIRMED THREAT — Do not visit this URL. Block it immediately.';
  } else if (dbHit) {
    explanation = `Our threat database flagged this URL: ${dbResult.reason}. Exercise extreme caution.`;
    verdict = 'HIGH RISK — Treat this URL as dangerous until proven otherwise.';
  } else if (found.length >= 3) {
    explanation = `${found.length} suspicious patterns were detected. This URL shows multiple red flags consistent with a phishing or scam attempt.`;
    verdict = `${found.length} red flags detected — strongly recommend avoiding this URL.`;
  } else if (found.length > 0) {
    explanation = `${found.length} suspicious pattern(s) detected. This could be legitimate, but exercise caution and verify before clicking.`;
    verdict = `${found.length} warning sign(s) — proceed with caution and verify the source.`;
  } else {
    explanation = 'No suspicious patterns found in quick scan. This does not guarantee the URL is safe — run AI Deep Scan for a thorough analysis.';
    verdict = 'Pattern scan clear — AI scan recommended for full certainty.';
  }

  const defenses = dbHit
    ? ['Do NOT visit or share this URL', 'Report to your IT/security team immediately', 'Block this domain in your firewall or email filter', 'Warn colleagues who may have received the same link']
    : found.length > 0
    ? ['Verify the sender before clicking any links', 'Type the website address directly instead of clicking', 'Check the full URL carefully for misspellings', 'Run AI Deep Scan for detailed analysis']
    : ['Run AI Deep Scan for complete analysis', 'Hover over links to see the full URL before clicking', 'When in doubt, go directly to the website by typing it yourself'];

  const result = {
    riskScore:  score,
    riskLevel:  level,
    attackType,
    confidence: dbHit ? 95 : Math.min(55 + found.length * 7, 85),
    indicators: found.length > 0 ? found : ['No suspicious patterns matched'],
    explanation,
    defenses,
    verdict,
    mitre,
    dbMatch: dbHit,
  };

  const record = addScan({
    scanType:     'phishing',
    inputPreview: url.slice(0, 120),
    riskScore:    result.riskScore,
    riskLevel:    result.riskLevel,
    attackType:   result.attackType,
    confidence:   result.confidence,
    mitre:        result.mitre,
    verdict:      result.verdict,
    aiPowered:    false,
  });

  res.json({ success: true, result, scanId: record.id });
}

module.exports = quickscanHandler;
