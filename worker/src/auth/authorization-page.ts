import encodeQR from "qr";
import type { AgentScope } from "../types.js";

interface AppIdentity {
  clientName: string;
  redirectHost: string;
  isGrokBot?: boolean;
}

// Keep the registered name and show a product label only when the exact
// registered metadata and callback match. Never infer identity from a name.
export function appIdentity(clientId: string | undefined, clientName: string, redirectUri: string): AppIdentity {
  return {
    clientName,
    redirectHost: new URL(redirectUri).host,
    isGrokBot: clientId === "https://cursor.com/oauth/mcp-client.json" &&
      redirectUri === "https://www.cursor.com/bot/mcp/oauth/callback",
  };
}

function escapeHtml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

const styles = `
:root {
  color-scheme: light dark;
  --canvas: #f8f7f3; --paper: #fff; --ink: #191917; --muted: #5f5e59;
  --accent: #b33909; --soft: #fff0e7; --line: #dfdfd9;
}
@media (prefers-color-scheme: dark) {
  :root {
    --canvas: #10100f; --paper: #1e1e1b; --ink: #faf9f4; --muted: #bbbcb4;
    --accent: #ff9a62; --soft: #39271f; --line: #393935;
  }
}
* { box-sizing: border-box }
body {
  margin: 0; display: grid; place-items: center; min-height: 100vh; min-height: 100svh;
  padding: clamp(.75rem, 2vh, 2rem) clamp(1rem, 4vw, 3rem);
  background: var(--canvas); color: var(--ink);
  font: 1rem/1.48 system-ui, sans-serif; -webkit-font-smoothing: antialiased;
  overflow-wrap: anywhere;
}
main {
  position: relative; display: grid; grid-template-columns: 45% 1fr; width: min(100%, 57rem);
  border: 1px solid var(--line); border-radius: 2rem; overflow: hidden;
  background: var(--paper); box-shadow: 0 1.5rem 4rem #4b210c0d;
}
header {
  position: relative; isolation: isolate; color: #fff; padding: 2rem;
  display: flex; flex-direction: column; gap: 1.6rem; align-items: center;
  background: radial-gradient(ellipse at 108% 31%, #99300b 0%, transparent 65%),
    linear-gradient(154deg, #211f1b, #10100f 92%);
}
.contours { position: absolute; inset: 0; z-index: -1; height: 100%; width: 100% }
.brand {
  display: flex; align-items: center; gap: .55rem; align-self: flex-start;
  font-size: 1.3rem; font-weight: 700; letter-spacing: -.04em;
}
.brand svg { width: 1.8rem; height: 1.8rem; color: #ff5414 }
.qr {
  margin: auto 0; width: min(100%, 20rem); background: white; padding: .4rem;
  border-radius: 1.35rem; box-shadow: 0 .65rem 2rem #09091a38;
  forced-color-adjust: none;
}
.qr svg { display: block; width: 100%; height: auto; shape-rendering: crispEdges }
.comparison { text-align: center; color: #faf9f4; font-size: .91rem; font-weight: 500 }
.comparison code {
  display: block; color: #fff; margin: .15rem 0 .35rem;
  font: 620 clamp(1.35rem, 2.4vw, 1.65rem)/1.22 ui-monospace, "SFMono-Regular", monospace;
}
.comparison.digits code { font-size: 2.35rem; letter-spacing: .18em; padding-left: .18em }
time { font-variant-numeric: tabular-nums }
.expiry { font-size: .825rem; color: #e6dace }
.phone { margin: auto 0; width: min(75%, 12rem) }
article { min-width: 0; align-self: center; padding: clamp(1.6rem, 4vh, 2.8rem) clamp(1.6rem, 4vw, 2.8rem) }
h1, h2, p, ol, ul { margin: 0 }
h1 {
  font-size: clamp(1.9rem, 4vw, 2.4rem); letter-spacing: -.045em; line-height: 1.1;
  text-wrap: balance; margin-bottom: 1.3rem;
}
h2, .app { font-size: 1rem; line-height: 1.3; font-weight: 650; letter-spacing: -.01em }
.app { display: flex; flex-wrap: wrap; align-items: baseline; gap: .25rem .6rem; font-size: 1.15rem }
.registered, .host, .note, footer { color: var(--muted); font-size: .875rem; font-weight: 400 }
.host { margin-top: .2rem }
.host bdi { color: var(--ink); font-weight: 550 }
ol { list-style: none; padding-left: 2.4rem; counter-reset: step; margin: 1.5rem 0 }
ol li { position: relative }
ol li + li { margin-top: .95rem }
ol li::before {
  counter-increment: step; content: counter(step); position: absolute; left: -2.4rem; top: -.12rem;
  width: 1.8rem; height: 1.8rem; border-radius: 50%; background: var(--soft); color: var(--accent);
  display: grid; place-items: center; font-weight: 650; font-size: .92rem;
}
strong { font-weight: 650 }
.access { margin-top: 1.4rem; border-top: 1px solid var(--line); padding-top: 1.25rem }
ul { list-style: none; padding-left: 1.45rem; margin: .65rem 0 1rem; font-size: .925rem; color: var(--muted) }
ul li { position: relative; margin-top: .2rem }
ul li::before {
  content: ""; position: absolute; left: -1.3rem; top: .42rem; width: .58rem; height: .28rem;
  border-left: 2px solid var(--accent); border-bottom: 2px solid var(--accent); transform: rotate(-45deg);
}
footer {
  display: flex; flex-wrap: wrap; align-items: center; column-gap: 1rem;
  border-top: 1px solid var(--line); padding-top: .6rem; margin-top: 1.25rem;
}
footer span { flex-grow: 1; display: flex; align-items: center; gap: .5rem }
footer span::before { content: ""; background: var(--accent); width: .5rem; height: .5rem; border-radius: 50% }
a {
  color: var(--accent); font-weight: 600; text-underline-offset: .18em;
  display: inline-flex; align-items: center; min-height: 2.75rem;
}
a:focus-visible { outline: 3px solid var(--accent); outline-offset: 3px }
.result { width: min(100%, 32rem); display: block }
.result header { min-height: 8rem }
.result p { color: var(--muted) }
@media (max-width: 47rem) {
  body { padding: .75rem }
  main { display: block; max-width: 31rem; border-radius: 1.5rem }
  header { gap: 1rem; padding: 1.3rem }
  .qr { width: min(100%, 17rem) }
  .phone { width: 6rem }
  .comparison.digits code { font-size: 2rem }
  article { padding: 1.5rem 1.25rem }
  .result header { min-height: 6rem }
  footer a:last-child {
    position: absolute; top: .85rem; right: 1.35rem; color: white; outline-color: white;
  }
}
@media (max-width: 23rem) {
  body { padding: 0 }
  main { border: none; border-radius: 0 }
}
@media (forced-colors: active) {
  .contours { display: none }
  header { border: 1px solid CanvasText }
}
`;

// One line per contour. The geometry stays fixed when the browser checks for approval.
const contours = `<svg class="contours" viewBox="0 0 400 600" preserveAspectRatio="none" fill="none" aria-hidden="true">
  <defs><linearGradient id="wave" x1="0" x2="1" y1="1" y2="0">
    <stop stop-color="#d04318"/><stop offset=".5" stop-color="#ff8659"/><stop offset="1" stop-color="#ffbe45"/>
  </linearGradient></defs>
  <path stroke="url(#wave)" stroke-width=".9" opacity=".74" d="${Array.from({ length: 40 }, (_, i) =>
    `M-5 ${457 - 7 * i} C96 ${270 - 7 * i} 141 ${589 - 9 * i} 244 ${368 - 7 * i} S366 ${63 + 4 * i} 405 ${98 + 6 * i}`
  ).join("")}"/>
</svg>`;

const brand = `<div class="brand">
  <svg viewBox="0 0 32 32" aria-hidden="true" fill="currentColor">
    <path d="M5 30V14C5 7 9.5 2 16.5 2S28 7 28 13.5 23.2 25 16.5 25H14v-6.2h2.5a5.25 5.25 0 1 0-5-5.3V26Z"/>
  </svg>Postkey
</div>`;

const phone = `<svg class="phone" viewBox="0 0 160 185" fill="none" aria-hidden="true">
  <g stroke-linecap="round" stroke-linejoin="round">
    <rect x="32" y="7" rx="18" width="96" height="171" fill="#191917" stroke="#faf9f4" stroke-width="4"/>
    <path d="M69 19h22M65 166h30" stroke="#faf9f4" stroke-width="4"/>
    <circle cx="80" cy="92" r="29" fill="#b33909"/>
    <path d="M80 75v17l12 7" stroke="white" stroke-width="4"/>
  </g>
</svg>`;

// Use only numeric module coordinates in the SVG. Never interpolate the payload
// into markup, request an external asset or remove the four-module quiet zone.
function qrImage(payload: string): string {
  const matrix = encodeQR(payload, "raw", { border: 4, ecc: "medium" });
  let path = "";
  for (const [y, row] of matrix.entries()) {
    for (let x = 0; x < row.length;) {
      if (!row[x]) { x++; continue; }
      const start = x;
      while (row[x]) x++;
      path += `M${start} ${y}H${x}v1H${start}Z`;
    }
  }
  return `<div class="qr">
    <svg role="img" aria-label="Private QR code to scan in Postkey on your iPhone" viewBox="0 0 ${matrix.length} ${matrix.length}">
      <path fill="#000" d="${path}"/>
    </svg>
  </div>`;
}

const scopeLabels: Record<AgentScope, string> = {
  "portfolio:read": "View wallet balances",
  "inspect:read": "Check recipient addresses for risks",
  "quote:create": "Get transfer and swap quotes",
  "approval:request": "Ask you to approve transactions",
  "approval:read": "Check request status",
  "approval:cancel": "Cancel pending requests",
};

function documentHtml(title: string, visual: string, content: string, refresh?: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
${refresh ? `<meta http-equiv="refresh" content="3;url=${escapeHtml(refresh)}">` : ""}
<title>${escapeHtml(title)} · Postkey</title>
<style>${styles}</style>
</head>
<body>
<main${visual ? "" : ' class="result"'}>
  <header>${contours}${brand}${visual}</header>
  <article>
    <h1>${escapeHtml(title)}</h1>
    ${content}
  </article>
</main>
</body>
</html>`;
}

function requestPage(
  app: AppIdentity, consentId: string, code: string, scopes: AgentScope[], paused: boolean,
  expiresAt?: number, payload?: string, firstScan = false
): string {
  const pollPath = `/oauth/authorize/poll?consent_id=${encodeURIComponent(consentId)}`;
  const manualPath = escapeHtml(`${pollPath}&paused=1`);
  // An estimate would go stale when the user pauses page updates.
  const expiry = expiresAt ? new Date(expiresAt * 1000).toISOString() : undefined;
  const minutes = expiresAt ? Math.ceil((expiresAt * 1000 - Date.now()) / 60_000) : 0;
  const estimate = paused || minutes < 1 || minutes > 5 ? "" :
    minutes === 1 ? "Under a minute left · " : `About ${minutes} min left · `;
  const visual = `${payload ? qrImage(payload) : phone}
    <div class="comparison${/^\d{6}$/.test(code) ? " digits" : ""}">
      Match this code on your iPhone
      <code>${escapeHtml(code)}</code>
      ${expiry ? `<div class="expiry">${estimate}Expires at <time datetime="${expiry}">${expiry.slice(11, 19)} UTC</time></div>` : ""}
    </div>`;
  return documentHtml(payload ? "Connect your wallet" : "Review on your phone", visual, `
    <div class="app">${app.isGrokBot
      ? `<strong>Grok Bot</strong><span class="registered">Registered as <bdi>${escapeHtml(app.clientName)}</bdi></span>`
      : `<strong><bdi>${escapeHtml(app.clientName || "Unnamed app")}</bdi></strong>`}</div>
    <div class="host">Returns to <bdi dir="ltr">${escapeHtml(app.redirectHost)}</bdi></div>
    <ol role="list">
      ${payload
        ? `<li>In Postkey, tap <strong>Scan QR code</strong>. Using one iPhone? Take a screenshot, then choose it in Postkey.</li>`
        : firstScan
          ? `<li>The code was scanned. If you closed the review on your iPhone, restart the connection in your app for a new code.</li>`
          : `<li>Keep Postkey open. You can also check <strong>Postkey → Apps</strong>.</li>`}
      <li>Check that the codes match and review access. Approve with <strong>Face ID</strong> or Touch ID if prompted.</li>
      <li>${paused ? "Return to this tab and select Check now after approving." : "Return to this tab after approving. If you’re still waiting, select Check now."}</li>
    </ol>
    <section class="access">
      <h2>Requested access</h2>
      <ul>${scopes.map(scope => `<li title="${escapeHtml(scope)}">${escapeHtml(scopeLabels[scope] ?? scope)}</li>`).join("")}</ul>
      <p class="note">${payload ? "Keep this code private. " : ""}Continue only if you started this request and recognize the return address.</p>
    </section>
    <footer>
      <span>${paused ? "Updates paused" : "Waiting for your iPhone"}</span>
      <a href="${paused ? manualPath : escapeHtml(pollPath)}">Check now</a>
      <a aria-label="${paused ? "Resume" : "Pause"} automatic updates" href="${paused ? escapeHtml(pollPath) : manualPath}">${paused ? "Resume" : "Pause"}</a>
    </footer>`, paused ? undefined : pollPath);
}

export function linkPage(
  app: AppIdentity, consentId: string, code: string, scopes: AgentScope[],
  payload: string, expiresAt: number, paused = false
): string {
  return requestPage(app, consentId, code, scopes, paused, expiresAt, payload);
}

export function pendingPage(
  app: AppIdentity, consentId: string, code: string, scopes: AgentScope[], paused = false, firstScan = false,
  expiresAt?: number
): string {
  return requestPage(app, consentId, code, scopes, paused, expiresAt, undefined, firstScan);
}

export function resultPage(title: string, message: string): string {
  return documentHtml(title, "", `<p>${escapeHtml(message)}</p>`);
}
