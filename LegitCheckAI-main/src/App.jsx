import React, { useMemo, useState } from 'react';
import { detectPhishing } from './utils/detection';

const EXAMPLES = [
  { label: 'Known brand lookalike', url: 'paypa1.com' },
  { label: 'IP address URL', url: 'http://192.0.2.10/login' },
  { label: 'HTTPS example', url: 'https://example.com' },
];

function App() {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  const riskLabel = useMemo(() => {
    if (!result) return '';
    return result.riskLevel === 'high' ? 'HIGH RISK' : result.riskLevel === 'medium' ? 'CAUTION' : 'LOW INDICATORS';
  }, [result]);

  const handleCheck = (event) => {
    event?.preventDefault?.();
    const analysis = detectPhishing(url);
    if (!analysis.valid) {
      setResult(null);
      setError(analysis.error || 'Please enter a valid URL.');
      return;
    }
    setError('');
    setResult(analysis);
  };

  const handleExample = (value) => {
    setUrl(value);
    const analysis = detectPhishing(value);
    setError(analysis.valid ? '' : analysis.error);
    setResult(analysis.valid ? analysis : null);
  };

  return (
    <main className="app-shell">
      <div className="ambient ambient-one" />
      <div className="ambient ambient-two" />
      <div className="container">
        <header className="topbar">
          <a className="brand" href="#top" aria-label="LegitCheck AI home">
            <span className="brand-mark">LC</span>
            <span>LegitCheck <b>AI</b></span>
          </a>
          <span className="local-pill"><i /> LOCAL URL ANALYSIS</span>
        </header>

        <section className="hero" id="top">
          <div className="eyebrow"><span>◈</span> YOUR FIRST LINE OF DEFENCE</div>
          <h1>Don't trust the link.<br /><span>Verify it first.</span></h1>
          <p className="hero-copy">Inspect suspicious URLs for phishing signals, deceptive domains, and risky patterns before you click.</p>

          <form className="scan-panel" onSubmit={handleCheck}>
            <label htmlFor="url-input">WEBSITE URL</label>
            <div className="input-row">
              <span className="input-icon">⌁</span>
              <input
                id="url-input"
                type="text"
                inputMode="url"
                autoComplete="url"
                spellCheck="false"
                placeholder="https://example.com/login"
                value={url}
                onChange={(event) => { setUrl(event.target.value); setError(''); }}
                aria-describedby={error ? 'url-error' : 'input-hint'}
              />
              <button className="scan-button" type="submit">Analyze URL <span>→</span></button>
            </div>
            {error && <p className="error-message" id="url-error" role="alert">{error}</p>}
            {!error && <p className="input-hint" id="input-hint">Paste a complete URL or enter a domain name. Do not open suspicious links to test them.</p>}
          </form>
          <div className="examples">
            <span>TRY AN EXAMPLE</span>
            {EXAMPLES.map((example) => (
              <button key={example.label} type="button" onClick={() => handleExample(example.url)}>{example.label}</button>
            ))}
          </div>
        </section>

        {result ? (
          <section className="report" aria-live="polite">
            <div className="report-heading">
              <div><div className="section-kicker">SCAN COMPLETE</div><h2>Analysis report</h2></div>
              <span className={`risk-chip ${result.riskLevel}`}>{riskLabel}</span>
            </div>
            <div className="report-grid">
              <article className="panel score-panel">
                <div className={`score-ring ${result.riskLevel}`} style={{ '--score': `${result.score * 3.6}deg` }}>
                  <div className="score-inner"><strong>{result.score}</strong><span>RISK SCORE</span></div>
                </div>
                <h3>{result.riskLevel === 'high' ? 'Suspicious URL detected' : result.riskLevel === 'medium' ? 'Proceed with caution' : 'Few warning signs found'}</h3>
                <p>{result.riskLevel === 'low' ? 'The local checks found few common phishing indicators. This is not proof that the website is safe.' : 'One or more URL characteristics deserve your attention. Avoid entering passwords or payment details until independently verified.'}</p>
              </article>
              <article className="panel details-panel">
                <div className="panel-title"><h3>Destination details</h3><span>URL PARSED</span></div>
                <div className="detail-row"><span>Hostname</span><strong>{result.domain}</strong></div>
                <div className="detail-row"><span>Registered-domain estimate</span><strong>{result.baseDomain}</strong></div>
                <div className="detail-row"><span>Protocol</span><strong className={result.protocol === 'https:' ? 'good-text' : 'warn-text'}>{result.protocol.replace(':', '').toUpperCase()}</strong></div>
                <div className="detail-row"><span>Risk category</span><strong className={`risk-text ${result.riskLevel}`}>{riskLabel}</strong></div>
              </article>
            </div>

            <article className="panel findings-panel">
              <div className="panel-title"><div><div className="section-kicker">WHAT WE FOUND</div><h3>Detection signals <span className="count">{result.findings.length}</span></h3></div></div>
              {result.findings.length ? (
                <div className="finding-list">
                  {result.findings.map((finding, index) => (
                    <div className="finding" key={`${finding.title}-${index}`}>
                      <span className={`finding-icon ${finding.severity}`}>{finding.severity === 'high' ? '!' : finding.severity === 'warning' ? '△' : 'i'}</span>
                      <div className="finding-copy"><strong>{finding.title}</strong><p>{finding.detail}</p></div>
                      <span className="points">+{finding.points}</span>
                    </div>
                  ))}
                </div>
              ) : <p className="no-findings">No obvious suspicious patterns were found by these local checks.</p>}
              <div className="scanned-url"><span>ANALYZED ADDRESS</span><code>{result.normalizedUrl}</code></div>
            </article>
            <p className="disclaimer"><strong>Important:</strong> {result.disclaimer}</p>
          </section>
        ) : (
          <section className="how-section">
            <div className="section-kicker">A SAFER WAY TO BROWSE</div>
            <h2>What we inspect</h2>
            <div className="feature-grid">
              <article className="feature-card"><span className="feature-icon">⌕</span><h3>Domain identity</h3><p>Lookalike brand names, typosquatting, IP hosts, and suspicious subdomains.</p></article>
              <article className="feature-card"><span className="feature-icon">⛨</span><h3>URL structure</h3><p>Embedded credentials, unusual ports, insecure HTTP, and shortened links.</p></article>
              <article className="feature-card"><span className="feature-icon">⌁</span><h3>Phishing signals</h3><p>Risky wording, suspicious top-level domains, and executable download paths.</p></article>
            </div>
          </section>
        )}

        <section className="report-help">
          <div><div className="section-kicker">IN INDIA?</div><h3>Think you've been scammed?</h3><p>Report cyber financial fraud immediately. Call the national helpline or use the official government portal.</p></div>
          <div className="help-actions"><a className="helpline" href="tel:1930"><small>CYBER FRAUD HELPLINE</small><strong>1930</strong></a><a className="portal-link" href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">Report online ↗</a></div>
        </section>
        <footer><span>© {new Date().getFullYear()} LegitCheck AI</span><span>Heuristic analysis · No link is opened automatically</span></footer>
      </div>
    </main>
  );
}

export default App;
