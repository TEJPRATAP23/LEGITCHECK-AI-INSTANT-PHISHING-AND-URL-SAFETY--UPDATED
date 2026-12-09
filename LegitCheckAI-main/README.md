# LegitCheck AI — Instant Phishing & URL Safety

A React + Vite web application with an optional Electron desktop wrapper. It analyzes URL structure locally and explains suspicious characteristics before a user opens a link.

## Features

- URL parsing and protocol validation (HTTP/HTTPS only)
- Brand impersonation and common typosquatting checks
- Suspicious subdomains, IP-host, punycode/IDN, unusual ports, and embedded credential checks
- Risky URL wording, suspicious TLDs, URL shorteners, and executable download path signals
- Risk score with an itemized explanation
- Responsive interface and Electron desktop build
- No URL is automatically opened or submitted to a third party

## Important limitation

The current detector is a **local heuristic engine**, not an antivirus scanner or live domain-reputation service. It does not query Google Safe Browsing, VirusTotal, URLhaus, DNS, WHOIS, or a machine-learning model. New phishing sites can evade heuristics, and legitimate websites can occasionally trigger warnings. A low score is not a safety guarantee. For production-grade reputation checks, add a server-side threat-intelligence integration and protect API credentials on the server; never embed private API keys in frontend code.

The estimated registered domain is handled with a small list of common multi-label suffixes. It is not a complete Public Suffix List implementation.

## Requirements

- Node.js 20.19+ or 22.12+
- npm

## Run as a website

```bash
npm install
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`).

## Build website

```bash
npm run build
npm run preview
```

## Run desktop app (Electron)

```bash
npm run electron:dev
```

## Build Windows portable desktop app

```bash
npm run electron:build
```

The packaged output is written to `dist-electron/`.

## Project structure

```text
LegitCheckAI-main/
├── electron/main.js          # Electron window and security settings
├── src/
│   ├── App.jsx                # React interface and report rendering
│   ├── index.css              # Responsive dark UI
│   ├── main.jsx               # React entry point
│   └── utils/detection.js     # Local URL risk-analysis engine
├── index.html
├── package.json
└── vite.config.js
```

## Safe-use advice

Do not visit a suspicious link to test it. Copy the address as text and analyze it here. Do not enter passwords, OTPs, card details, or UPI PINs on a page you do not independently trust. In India, report cyber financial fraud promptly via helpline **1930** or the official portal: https://cybercrime.gov.in/.
