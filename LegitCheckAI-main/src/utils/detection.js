/**
 * LegitCheck AI - client-side phishing heuristic engine.
 * This engine identifies suspicious URL characteristics; it is not a
 * replacement for a live threat-intelligence/reputation service.
 */

const BRANDS = {
  google: ['google.com'], youtube: ['youtube.com'], facebook: ['facebook.com'],
  instagram: ['instagram.com'], whatsapp: ['whatsapp.com'], amazon: ['amazon.com'],
  apple: ['apple.com'], microsoft: ['microsoft.com'], outlook: ['outlook.com'],
  office: ['office.com'], live: ['live.com'], paypal: ['paypal.com'],
  netflix: ['netflix.com'], linkedin: ['linkedin.com'], twitter: ['twitter.com', 'x.com'],
  x: ['x.com'], ebay: ['ebay.com'], dropbox: ['dropbox.com'], adobe: ['adobe.com'],
  icici: ['icicibank.com'], hdfc: ['hdfcbank.com'], sbi: ['sbi.co.in'],
  axis: ['axisbank.com'], paytm: ['paytm.com'], phonepe: ['phonepe.com'],
  upi: [], binance: ['binance.com'], steam: ['steampowered.com'], discord: ['discord.com']
};

const URL_KEYWORDS = [
  'login', 'log-in', 'signin', 'sign-in', 'verify', 'verification', 'secure',
  'account', 'update', 'banking', 'confirm', 'wallet', 'password', 'credential',
  'recover', 'unlock', 'billing', 'invoice', 'payment', 'gift', 'bonus', 'claim',
  'free', 'suspend', 'support', 'auth', 'webscr', ' session'
];

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'click', 'work', 'country', 'stream', 'gq', 'tk',
  'ml', 'cf', 'ga', 'rest', 'fit', 'support'
]);

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'rb.gy', 'ow.ly',
  'shorturl.at', 'buff.ly', 'rebrand.ly'
]);

function clamp(value, min = 0, max = 100) {
  return Math.max(min, Math.min(max, value));
}

function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      current[j] = Math.min(
        current[j - 1] + 1,
        previous[j] + 1,
        previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
      );
    }
    previous = current;
  }
  return previous[b.length];
}

function getBaseDomain(hostname) {
  const host = hostname.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  if (isIpAddress(host) || host === 'localhost') return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  // Handle common multi-label public suffixes without pretending this is a full PSL.
  const twoPartSuffixes = new Set(['co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'co.in', 'firm.in', 'net.in', 'org.in', 'com.br', 'co.nz', 'com.sg', 'co.jp']);
  const suffix = parts.slice(-2).join('.');
  return twoPartSuffixes.has(suffix) && parts.length >= 3
    ? parts.slice(-3).join('.')
    : parts.slice(-2).join('.');
}

function isIpAddress(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || /^\[[0-9a-f:]+\]$/i.test(host) || /^[0-9a-f:]+$/i.test(host) && host.includes(':');
}

function addFinding(findings, title, detail, points, severity = 'warning') {
  findings.push({ title, detail, points, severity });
}

/** Accepts a URL or bare hostname and returns a structured risk assessment. */
export function detectPhishing(input) {
  const raw = String(input ?? '').trim();
  if (!raw) {
    return { valid: false, score: 0, riskLevel: 'unknown', isRisky: false, domain: '', normalizedUrl: '', reasons: [], findings: [], error: 'Enter a website URL to analyze.' };
  }
  if (/\s/.test(raw)) {
    return { valid: false, score: 0, riskLevel: 'unknown', isRisky: false, domain: '', normalizedUrl: '', reasons: [], findings: [], error: 'The URL contains spaces. Check it and try again.' };
  }

  if (/^(?:javascript|data|file|vbscript):/i.test(raw)) {
    return { valid: false, score: 0, riskLevel: 'unknown', isRisky: true, domain: '', normalizedUrl: '', reasons: ['This protocol is unsafe and is not supported for website analysis.'], findings: [], error: 'Unsupported URL protocol. Enter an HTTP or HTTPS website address.' };
  }
  const candidate = /^[a-z][a-z\d+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, score: 0, riskLevel: 'unknown', isRisky: false, domain: '', normalizedUrl: '', reasons: [], findings: [], error: 'This does not appear to be a valid URL or domain.' };
  }

  const protocol = parsed.protocol.toLowerCase();
  if (!['http:', 'https:'].includes(protocol)) {
    return { valid: false, score: 0, riskLevel: 'unknown', isRisky: true, domain: parsed.hostname, normalizedUrl: '', reasons: ['Only HTTP and HTTPS website URLs can be analyzed.'], findings: [], error: `Unsupported protocol: ${protocol}` };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || !hostname.includes('.') && !isIpAddress(hostname) && hostname !== 'localhost') {
    return { valid: false, score: 0, riskLevel: 'unknown', isRisky: false, domain: hostname, normalizedUrl: parsed.href, reasons: [], findings: [], error: 'Enter a complete domain, such as example.com.' };
  }

  let score = 0;
  const findings = [];
  const baseDomain = getBaseDomain(hostname);
  const labels = hostname.split('.');
  const domainLabel = isIpAddress(hostname) ? hostname : baseDomain.split('.')[0];

  // Host identity and URL structure.
  if (parsed.username || parsed.password) {
    score += 35;
    addFinding(findings, 'Misleading URL credentials', 'The URL contains an @ sign or embedded username/password, which can disguise the real destination.', 35, 'high');
  }
  if (isIpAddress(hostname)) {
    score += 35;
    addFinding(findings, 'IP address used as host', 'The website uses a raw IP address instead of a normal registered domain.', 35, 'high');
  }
  if (hostname === 'localhost' || hostname.endsWith('.local')) {
    score += 15;
    addFinding(findings, 'Local or private hostname', 'This address appears to point to a local network or development host, not a typical public website.', 15, 'warning');
  }
  if (protocol === 'http:') {
    score += 12;
    addFinding(findings, 'Unencrypted HTTP connection', 'The URL does not use HTTPS. This alone does not prove phishing, but data sent to it may not be encrypted in transit.', 12, 'warning');
  }
  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    score += 12;
    addFinding(findings, 'Unusual port number', `The URL uses port ${parsed.port}, which is uncommon for ordinary public websites.`, 12, 'warning');
  }
  if (!isIpAddress(hostname)) {
    if (labels.length >= 5) {
      score += 18;
      addFinding(findings, 'Many subdomain levels', 'The hostname contains several subdomain levels, which can be used to make a deceptive address look familiar.', 18, 'warning');
    } else if (labels.length === 4) {
      score += 8;
      addFinding(findings, 'Multiple subdomain levels', 'The hostname has multiple subdomains. Verify that the registered domain belongs to the organization you expect.', 8, 'info');
    }
  }
  if (hostname.length > 40) {
    score += 12;
    addFinding(findings, 'Unusually long hostname', 'Long hostnames can hide the actual registered domain or imitate a trusted service.', 12, 'warning');
  }

  // Punycode / internationalized domain names.
  if (hostname.split('.').some(part => part.startsWith('xn--'))) {
    score += 22;
    addFinding(findings, 'Internationalized / punycode domain', 'The hostname contains an encoded international character label. This can be legitimate, but homograph attacks use similar-looking characters to impersonate brands.', 22, 'warning');
  }
  if (/[\u0080-\uFFFF]/.test(raw)) {
    score += 10;
    addFinding(findings, 'Non-ASCII characters in URL', 'The entered address includes non-ASCII characters. Check carefully for lookalike letters.', 10, 'info');
  }

  // Brand impersonation: trusted domain must be the actual base domain, not merely a suffix.
  const normalizedBase = baseDomain.replace(/^www\./, '');
  for (const [brand, officialDomains] of Object.entries(BRANDS)) {
    const mentioned = hostname.split(/[.-]/).some(part => part === brand);
    if (!mentioned || !officialDomains.length) continue;
    const legitimate = officialDomains.some(official => normalizedBase === official || hostname === official || hostname.endsWith(`.${official}`));
    if (!legitimate) {
      score += 55;
      addFinding(findings, `Possible ${brand} impersonation`, `The URL mentions “${brand}”, but its registered domain is “${normalizedBase}”, not an identified official ${brand} domain.`, 55, 'high');
      break;
    }
  }

  // Typosquatting against official brand domains (compare registrable labels).
  if (!isIpAddress(hostname)) {
    const candidates = Object.entries(BRANDS).flatMap(([brand, domains]) => domains.map(domain => ({ brand, domain, label: domain.split('.')[0] })));
    let closest = null;
    for (const candidateBrand of candidates) {
      if (normalizedBase === candidateBrand.domain) continue;
      const distance = levenshtein(domainLabel, candidateBrand.label);
      const allowed = candidateBrand.label.length <= 5 ? 1 : 2;
      if (distance > 0 && distance <= allowed && (!closest || distance < closest.distance)) {
        closest = { ...candidateBrand, distance };
      }
    }
    if (closest) {
      score += 48;
      addFinding(findings, 'Lookalike / typosquatted domain', `The domain label is similar to ${closest.brand} (${closest.domain}). Small spelling changes are commonly used in phishing links.`, 48, 'high');
    }
  }

  // Domain and path language indicators.
  const lowerUrl = `${hostname}${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedKeywords = URL_KEYWORDS.filter(word => lowerUrl.includes(word.trim()));
  if (matchedKeywords.length >= 3) {
    score += 22;
    addFinding(findings, 'Several phishing-related keywords', `Found: ${matchedKeywords.slice(0, 6).join(', ')}. These words are not proof of fraud, but can be used in credential-stealing links.`, 22, 'warning');
  } else if (matchedKeywords.length > 0) {
    score += 8;
    addFinding(findings, 'Sensitive-action wording', `Found: ${matchedKeywords.join(', ')}. Check whether the request is expected before entering personal information.`, 8, 'info');
  }

  const tld = labels[labels.length - 1] || '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    score += 15;
    addFinding(findings, 'Higher-abuse-risk top-level domain', `The .${tld} ending has appeared in abuse reports, but a TLD alone cannot establish whether a site is malicious.`, 15, 'warning');
  }
  if (SHORTENERS.has(baseDomain)) {
    score += 25;
    addFinding(findings, 'URL shortener detected', 'Shortened links hide the final destination. Expand the link using a trusted service before opening it.', 25, 'warning');
  }
  if ((hostname.match(/-/g) || []).length >= 3) {
    score += 10;
    addFinding(findings, 'Excessive hyphens in hostname', 'The hostname contains several hyphens, a pattern sometimes used in throwaway or deceptive domains.', 10, 'info');
  }
  if (/\.(?:exe|scr|bat|cmd|msi|apk|dmg)(?:$|[?#])/i.test(parsed.pathname + parsed.search)) {
    score += 25;
    addFinding(findings, 'Executable download link', 'The URL appears to point to an executable or application installer. Do not download unless you fully trust the source.', 25, 'high');
  }
  if (parsed.hostname.length > 0 && /%[0-9a-f]{2}/i.test(parsed.pathname)) {
    score += 5;
    addFinding(findings, 'Encoded path characters', 'The URL path contains percent-encoded characters. This is common on normal sites too, but can obscure link contents.', 5, 'info');
  }

  score = clamp(score);
  const riskLevel = score >= 60 ? 'high' : score >= 25 ? 'medium' : 'low';
  const reasons = findings.map(item => item.detail);
  if (!findings.length) reasons.push('No obvious suspicious URL patterns were detected by the local checks. This does not confirm that the website is safe.');

  return {
    valid: true,
    score,
    riskLevel,
    isRisky: riskLevel !== 'low',
    domain: hostname,
    baseDomain,
    normalizedUrl: parsed.href,
    protocol,
    reasons,
    findings,
    analyzedAt: new Date().toISOString(),
    disclaimer: 'This is a heuristic URL analysis, not a live malware scan or domain reputation lookup. A low score is not a guarantee of safety.'
  };
}

