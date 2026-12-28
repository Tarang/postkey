import { expect, it } from "vitest";
import decodeQR from "qr/decode.js";
import { appIdentity, linkPage, pendingPage, resultPage } from "../src/auth/authorization-page.js";

const grok = appIdentity(
  "https://cursor.com/oauth/mcp-client.json", "Cursor", "https://www.cursor.com/bot/mcp/oauth/callback"
);
const expiry = 1_800_000_000;
const payload = JSON.stringify({
  v: "postkey/v1",
  worker_url: "https://postkey.example",
  worker_id: "demo",
  consent_id: "sample",
  verification_code: "014091",
  note: "UTF-8 • café • 東京 • </svg><script>alert(1)</script>",
  fixture_data: "x".repeat(140),
});

// Reconstruct only the delivered SVG's filled areas. Decode the raster image
// independently of the generator so changes to geometry cannot silently break scanning.
function scan(html: string): string {
  const svg = html.match(/<div class="qr">\s*(<svg[^>]+>[\s\S]*?<\/svg>)/)![1]!;
  const size = Number(svg.match(/viewBox="0 0 (\d+) \1"/)![1]);
  const scale = 4;
  const width = size * scale;
  const data = new Uint8Array(width * width * 3).fill(255);
  for (const run of svg.matchAll(/M(\d+) (\d+)H(\d+)v1H\1Z/g)) {
    const [start, y, end] = [Number(run[1]), Number(run[2]), Number(run[3])];
    if (start < 4 || end > size - 4 || y < 4 || y >= size - 4) throw new Error("QR quiet zone cropped");
    for (let row = y * scale; row < (y + 1) * scale; row++) {
      data.fill(0, (row * width + start * scale) * 3, (row * width + end * scale) * 3);
    }
  }
  return decodeQR({ data, width, height: width });
}

it("scans the exact link payload, with a stable QR and number across browser refreshes", () => {
  const render = (paused = false) =>
    linkPage(grok, "sample", "014091", ["portfolio:read", "approval:request"], payload, expiry, paused);
  const initial = render();
  expect(render()).toEqual(initial);
  const manual = render(true);
  const pollPath = "/oauth/authorize/poll?consent_id=sample";
  expect(initial).toContain(`http-equiv="refresh" content="3;url=${pollPath}"`);
  expect(initial).toContain(`href="${pollPath}&amp;paused=1">Pause`);
  expect(manual).not.toContain('http-equiv="refresh"');
  expect(manual).toContain(`href="${pollPath}">Resume`);
  expect(manual).toContain(`href="${pollPath}&amp;paused=1">Check now`);
  for (const page of [initial, manual]) {
    expect(scan(page)).toBe(payload);
    expect(page).toContain("<code>014091</code>");
    expect(page).toContain("Scan QR code");
    expect(page).toContain("Face ID");
    expect(page).toContain(new Date(expiry * 1000).toISOString());
    expect(page).toContain("Grok Bot");
    expect(page).toContain("Registered as <bdi>Cursor</bdi>");
    expect(page).toContain('Returns to <bdi dir="ltr">www.cursor.com</bdi>');
    expect(page).toContain("View wallet balances");
    expect(page).toContain("Ask you to approve transactions");
    expect(page).not.toContain("Cancel pending requests");
    expect(page).not.toMatch(/<script|<img|fixture_data|UTF-8 •|pnpm|Terminal|href="https?:/i);
  }
});

it("escapes untrusted fields and never treats the registered name alone as a product identity", () => {
  const client = "https://cursor.com/oauth/mcp-client.json";
  const callback = "https://www.cursor.com/bot/mcp/oauth/callback";
  for (const app of [
    appIdentity(undefined, "Cursor", callback),
    appIdentity(client, "Cursor", callback + "/unexpected"),
    appIdentity(client, "Cursor", "https://example.com/bot/mcp/oauth/callback"),
  ]) {
    const page = linkPage(app, "x&paused=1", "123456", [], payload, expiry);
    expect(page).not.toContain("Grok Bot");
    expect(page).toContain("<bdi>Cursor</bdi>");
    expect(page).toContain("/oauth/authorize/poll?consent_id=x%26paused%3D1");
  }
  const unsafe = '<script>alert("test")</script>';
  const untrusted = { clientName: unsafe, redirectHost: unsafe };
  for (const page of [
    linkPage(untrusted, unsafe, unsafe, [], payload, expiry),
    pendingPage(untrusted, unsafe, unsafe, []),
    resultPage(unsafe, unsafe),
  ]) {
    expect(page).not.toContain("<script");
    expect(page).toContain("&lt;script&gt;");
    expect(page).toContain("default-src 'none'");
  }
});

it("keeps pending and result pages free of enrollment QR codes", () => {
  const review = pendingPage(grok, "sample", "44-RED-GREEN", ["portfolio:read"]);
  expect(review).toContain("Postkey → Apps");
  expect(review).toContain("44-RED-GREEN");
  expect(review).not.toContain('class="qr"');
  const result = resultPage("Request ended", "Please try again.");
  expect(result).not.toContain("consent_id");
  expect(result).not.toContain('http-equiv="refresh"');
  expect(result).not.toContain('class="qr"');
});
