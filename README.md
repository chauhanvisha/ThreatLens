# 🔍 ThreatLens — AI-Powered Security Intelligence

> App 3 | Cloud Computing Architecture — Final Project
> **Visha Chauhan**

ThreatLens is a serverless security intelligence platform that lets anyone — technical or not — scan suspicious URLs, emails, and security scenarios using AI. It gives a plain-English result, a risk score, and a step-by-step Incident Response Playbook.

---

## 🚀 Quick Start (No API Key Needed)

### 1. Clone the repo
```bash
git clone https://github.com/chauhanvisha/ThreatLens.git
cd ThreatLens
```

### 2. Install dependencies
```bash
npm install
```

### 3. Start the server
```bash
node server.js
```

### 4. Open the app
```
http://localhost:3001
```

That's it. The app runs with **no API key** using the built-in Quick Scan.

---

## 🤖 Enable AI Deep Scan (Optional)

To use the AI-powered deep scan, add your OpenAI API key:

```bash
echo "OPENAI_API_KEY=your_openai_key_here" > .env
```

Then restart the server with `node server.js`.

---

## ✨ Features

| Feature | Description |
|--------|-------------|
| **URL & Phishing Detector** | Checks against 300+ known malicious domains + 10 pattern rules |
| **AI Threat Scenario Analyzer** | Describe any attack in plain words — GPT-3.5-turbo classifies it |
| **Incident Response Playbook** | Auto-generated step-by-step action plan in plain English |
| **Security Dashboard** | Live stats, threat distribution, real-time activity |
| **Scan History** | Every scan logged with timestamp, score, and attack type |
| **MITRE ATT&CK Mapping** | Every threat linked to official MITRE technique codes |

---

## 🏗️ Serverless Architecture

```
Frontend SPA (Three.js 3D Globe)
        ↓
API Gateway (Express · server.js)
        ↓
┌──────────────┬──────────────┬──────────────┬──────────────┐
│  analyze.js  │ quickscan.js │  history.js  │   stats.js   │
│ Serverless Fn│ Serverless Fn│ Serverless Fn│ Serverless Fn│
└──────────────┴──────────────┴──────────────┴──────────────┘
        ↓
   store.js (In-Memory Database)
```

Each function file is independently deployable to **AWS Lambda**, **Netlify Functions**, or **Google Cloud Functions**.

---

## 🛠️ Tech Stack

- **Backend:** Node.js · Express.js
- **AI:** OpenAI GPT-3.5-turbo via Codex API
- **Frontend:** HTML · CSS · JavaScript · Three.js r128 (3D Globe)
- **Architecture:** Serverless Functions
- **Database:** In-Memory Store (store.js)
- **Threat Intelligence:** Built-in database of 300+ known malicious domains

---

## 📁 Project Structure

```
ThreatLens/
├── server.js          # API Gateway — Express server routing all requests
├── store.js           # In-Memory Database — stores scan history & stats
├── functions/
│   ├── analyze.js     # Serverless Fn — AI deep scan via OpenAI
│   ├── quickscan.js   # Serverless Fn — Pattern-based instant scan
│   ├── history.js     # Serverless Fn — Scan history retrieval
│   └── stats.js       # Serverless Fn — Dashboard statistics
├── data/
│   └── threatdb.js    # Built-in threat intelligence database
└── public/
    └── index.html     # Single-page frontend with 3D globe
```

---

## 🧪 Try These Test Inputs

**URL Scanner:**
- `http://paypal-secure-login.tk/verify?user=123` → Should detect Phishing
- `http://192.168.1.1/bank-login` → Should detect suspicious raw IP

**Threat Scenario Analyzer:**
- `Repeated SSH login attempts on port 22 with root` → Brute Force
- `Web logs show: ' OR 1=1-- SQL patterns` → SQL Injection
- `Employee received invoice with .exe attachment` → Malware

---

*Cloud Computing Architecture — Final Project · App 3: ThreatLens*
