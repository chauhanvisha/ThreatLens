// ─────────────────────────────────────────────
//  Serverless Function: AI Threat Analysis
//  Uses OpenAI GPT-3.5-turbo (via Codex API key)
//  In production: deploy as AWS Lambda / Netlify Function
// ─────────────────────────────────────────────

const OpenAI = require('openai');
const { addScan } = require('../store');

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

const SYSTEM_PROMPTS = {
  phishing: `You are an expert cybersecurity analyst specializing in phishing detection, malicious URL analysis, and social engineering attacks. Analyze the given URL, email, or message for security threats.

Return ONLY a valid JSON object — no markdown, no explanation outside JSON:
{
  "riskScore": <integer 0-100>,
  "riskLevel": "<CRITICAL|HIGH|MEDIUM|LOW|SAFE>",
  "attackType": "<specific attack name e.g. Phishing, Typosquatting, Credential Harvesting, Spear Phishing>",
  "confidence": <integer 0-100>,
  "indicators": ["<indicator 1>", "<indicator 2>", "<indicator 3>"],
  "explanation": "<2-3 sentence technical explanation>",
  "defenses": ["<action 1>", "<action 2>", "<action 3>"],
  "verdict": "<one clear verdict sentence>",
  "mitre": "<relevant MITRE ATT&CK technique ID and name>"
}
Risk: 0-20=SAFE, 21-40=LOW, 41-60=MEDIUM, 61-80=HIGH, 81-100=CRITICAL`,

  threat: `You are a senior cybersecurity threat intelligence analyst expert in MITRE ATT&CK, incident response, and threat hunting. Analyze the described security scenario or suspicious activity.

Return ONLY a valid JSON object — no markdown, no explanation outside JSON:
{
  "riskScore": <integer 0-100>,
  "riskLevel": "<CRITICAL|HIGH|MEDIUM|LOW|SAFE>",
  "attackType": "<MITRE ATT&CK technique or attack name>",
  "confidence": <integer 0-100>,
  "indicators": ["<IOC or indicator 1>", "<indicator 2>", "<indicator 3>"],
  "explanation": "<2-3 sentence technical threat analysis>",
  "defenses": ["<defensive measure 1>", "<measure 2>", "<measure 3>"],
  "verdict": "<one sentence risk assessment>",
  "mitre": "<relevant MITRE ATT&CK technique ID and name>"
}
Risk: 0-20=SAFE, 21-40=LOW, 41-60=MEDIUM, 61-80=HIGH, 81-100=CRITICAL`,
};

async function analyzeHandler(req, res) {
  const { type, input } = req.body;
  if (!input || !type) return res.status(400).json({ success: false, error: 'Missing input or type' });
  if (!SYSTEM_PROMPTS[type]) return res.status(400).json({ success: false, error: 'Invalid type. Use: phishing | threat' });

  try {
    const completion = await openai.chat.completions.create({
      model: 'gpt-3.5-turbo',
      messages: [
        { role: 'system',  content: SYSTEM_PROMPTS[type] },
        { role: 'user',    content: `Analyze this: ${input}` },
      ],
      temperature: 0.2,
      max_tokens: 700,
    });

    const raw = completion.choices[0].message.content;
    const jsonMatch = raw.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return res.status(500).json({ success: false, error: 'AI response parsing failed' });

    const result = JSON.parse(jsonMatch[0]);

    // Persist to store
    const record = addScan({
      scanType: type,
      inputPreview: input.slice(0, 120),
      riskScore:  result.riskScore,
      riskLevel:  result.riskLevel,
      attackType: result.attackType,
      confidence: result.confidence,
      mitre:      result.mitre || '—',
      verdict:    result.verdict,
      aiPowered:  true,
    });

    res.json({ success: true, result, scanId: record.id });

  } catch (err) {
    console.error('[analyze] Error:', err.message);
    res.status(500).json({ success: false, error: err.message });
  }
}

module.exports = analyzeHandler;
