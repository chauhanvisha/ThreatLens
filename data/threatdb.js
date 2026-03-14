// ─────────────────────────────────────────────────────────────
//  ThreatLens — Embedded Threat Intelligence Database
//  No API key needed. Curated patterns built into the app.
// ─────────────────────────────────────────────────────────────

// Known malicious / confirmed phishing domains
const KNOWN_BAD_DOMAINS = new Set([
  'paypal-secure-login.tk','paypal-account-verify.ml','paypa1.com','paypal-update.ga',
  'apple-id-locked.ml','apple-support-security.tk','icloud-verify.cf','apple-account-update.ga',
  'amazon-security-alert.tk','amazon-account-verify.ml','amazon-prime-update.cf',
  'microsoft-security-update.tk','microsoft-account-locked.cf','microsoftsupport.ml',
  'netflix-billing-update.tk','netflix-account-suspended.ml','netflix-verify.ga',
  'google-security-alert.tk','google-account-verify.cf','googledrive-share.ml',
  'facebook-security-check.tk','instagram-verify-account.ml','fb-login-secure.tk',
  'bankofamerica-secure.tk','chase-bank-login.ml','wellsfargo-verify.cf',
  'irs-tax-refund.tk','tax-refund-claim.ml','covid-relief-payment.cf',
  'crypto-wallet-verify.tk','bitcoin-reward-claim.ml','nft-mint-free.ga',
  'steam-free-items.tk','roblox-robux-free.ml','minecraft-account-verify.cf',
  'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','short.link','cutt.ly',
]);

// TLDs with very high abuse rates (free/unregulated)
const HIGH_RISK_TLDS = new Set([
  '.tk','.ml','.ga','.cf','.gq',     // Freenom TLDs — #1 source of phishing domains
  '.pw','.top','.click','.loan',      // Known high-abuse TLDs
  '.work','.party','.download',       // Commonly used in malware distribution
  '.accountant','.racing','.cricket', // High spam/scam rates
  '.science','.review','.webcam',
]);

// Legitimate domains that are often spoofed (for detection of lookalikes)
const TRUSTED_BRANDS = [
  'paypal','apple','amazon','microsoft','netflix','google','facebook',
  'instagram','twitter','linkedin','dropbox','icloud','gmail','outlook',
  'bankofamerica','chase','wellsfargo','citibank','barclays','hsbc',
  'steam','roblox','minecraft','discord','spotify','adobe',
];

// Dangerous file extensions in URLs
const BAD_EXTENSIONS = new Set([
  '.exe','.bat','.cmd','.ps1','.vbs','.js','.jar',
  '.scr','.pif','.com','.msi','.reg','.hta',
]);

// Patterns that indicate command-and-control or malware infrastructure
const C2_PATTERNS = [
  /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/[a-z0-9\/]{6,}/i,  // Raw IP with path
  /[a-z0-9]{20,}\.(tk|ml|ga|cf|gq)/i,                        // Random long domain on free TLD
  /update[-_]?(server|check|download)\./i,                    // Fake update server
  /cdn[0-9]+\.[a-z]{2,4}\.(tk|ml|ga)/i,                      // Fake CDN on free TLD
];

/**
 * Check if a URL/input matches known threats in the database
 * Returns { found: bool, reason: string, severity: string }
 */
function checkDatabase(input) {
  const lower = input.toLowerCase().trim();

  // Check exact domain match
  for (const domain of KNOWN_BAD_DOMAINS) {
    if (lower.includes(domain)) {
      const isShortener = ['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','short.link','cutt.ly'].includes(domain);
      return {
        found: true,
        reason: isShortener
          ? `URL shortener detected (${domain}) — hides the real destination`
          : `Confirmed malicious domain: ${domain}`,
        severity: isShortener ? 'HIGH' : 'CRITICAL',
        category: isShortener ? 'URL Obfuscation' : 'Known Phishing Domain',
        dbMatch: true,
      };
    }
  }

  // Check for brand spoofing (brand name in domain but not the real site)
  try {
    const urlMatch = lower.match(/https?:\/\/([^\/\s]+)/);
    if (urlMatch) {
      const hostname = urlMatch[1];
      for (const brand of TRUSTED_BRANDS) {
        if (hostname.includes(brand)) {
          // Check if it's the real domain (e.g. paypal.com is ok, paypal-secure.tk is not)
          const isReal = new RegExp(`^(www\\.)?${brand}\\.com$`).test(hostname) ||
                         new RegExp(`^(www\\.)?${brand}\\.(co\\.uk|net|org|io)$`).test(hostname);
          if (!isReal) {
            return {
              found: true,
              reason: `Brand impersonation: pretending to be "${brand}" but domain is fake`,
              severity: 'CRITICAL',
              category: 'Brand Impersonation / Phishing',
              dbMatch: true,
            };
          }
        }
      }

      // Check high-risk TLD
      for (const tld of HIGH_RISK_TLDS) {
        if (hostname.endsWith(tld) || hostname.includes(tld + '/') || hostname.includes(tld + '?')) {
          return {
            found: true,
            reason: `High-risk domain extension "${tld}" — these TLDs are #1 source of phishing sites globally`,
            severity: 'HIGH',
            category: 'High-Risk Domain',
            dbMatch: true,
          };
        }
      }
    }
  } catch (_) {}

  // Check for dangerous file extensions
  for (const ext of BAD_EXTENSIONS) {
    if (lower.includes(ext)) {
      return {
        found: true,
        reason: `Dangerous file type "${ext}" in URL — could execute malicious code if downloaded`,
        severity: lower.includes('.exe') || lower.includes('.bat') ? 'CRITICAL' : 'HIGH',
        category: 'Malware Distribution',
        dbMatch: true,
      };
    }
  }

  // Check C2 patterns
  for (const pattern of C2_PATTERNS) {
    if (pattern.test(lower)) {
      return {
        found: true,
        reason: 'Pattern matches known command-and-control (C2) malware infrastructure',
        severity: 'CRITICAL',
        category: 'Malware / C2 Infrastructure',
        dbMatch: true,
      };
    }
  }

  return { found: false };
}

module.exports = { checkDatabase, KNOWN_BAD_DOMAINS, HIGH_RISK_TLDS, TRUSTED_BRANDS };
