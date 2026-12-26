import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { routeRequest, routeToken, withWallet } from "../src/auth/wallet-route.js";
import { PostkeyError, type Env } from "../src/types.js";

const root = env as Env;
const a = "abcdef0123456789".repeat(2);
const b = "9876543210fedcba".repeat(2);
const token = `pka_${a}.${"q".repeat(43)}`;
const ticket = `pkw_${b}.${"r".repeat(32)}`;
const agent = { authorization: `Bearer ${token}` };
const phone = { "x-postkey-device-id": "test", "x-postkey-wallet": b };

function route(path: string, headers: Record<string, string>, method = "GET") {
  return routeRequest(new Request("https://postkey.test" + path, { headers, method }), root).walletRoute;
}

describe("request-local wallet selection", () => {
  it("keeps the original Worker bindings separate from per-request routes", () => {
    const first = withWallet(root, a);
    const second = withWallet(first, b);
    expect(root.walletRoute).toBeUndefined();
    expect(first.walletRoute).toBe(a);
    expect(second.walletRoute).toBe(b);
    expect(second.WALLET_COORDINATOR).toBe(root.WALLET_COORDINATOR);
    expect(withWallet(first, "legacy").walletRoute).toBeUndefined();
    for (const invalid of ["", "Legacy", a.toUpperCase(), a.slice(1), a + "0", a + "."]) {
      expect(() => withWallet(root, invalid)).toThrow(PostkeyError);
    }
  });

  it("routes issued credential types and restores root for legacy credentials", () => {
    for (const prefix of ["pka", "pkr", "pkc", "pks", "pkw"]) {
      const payload = "x".repeat(prefix === "pkw" ? 32 : 43);
      const scoped = routeToken(root, `${prefix}_${a}.${payload}`);
      expect(scoped.walletRoute).toBe(a);
      expect(routeToken(scoped, `${prefix}_${payload}`).walletRoute).toBeUndefined();
    }
    expect(routeToken(root, `other_${a}.x`).walletRoute).toBeUndefined();
    expect(routeToken(root, token + ".x").walletRoute).toBeUndefined();
  });

  it("selects the full bearer credential on agent paths regardless of wallet headers or query hints", () => {
    for (const path of ["/mcp", "/v1/portfolio", "/v1/ws/ticket", "/v1/ws-ticket"]) {
      expect(route(path + "?ticket=" + ticket, { ...agent, "x-postkey-wallet": b }, "POST")).toBe(a);
      expect(route(path, { "x-postkey-wallet": a }, "POST")).toBeUndefined();
      expect(route(path, { authorization: "Basic " + token }, "POST")).toBeUndefined();
    }
  });

  it("uses only the WebSocket ticket on upgrade and rejects ambiguous credentials", () => {
    expect(route("/v1/ws?ticket=" + ticket, { "x-postkey-wallet": a })).toBe(b);
    expect(() => route("/v1/ws?ticket=" + ticket, agent)).toThrow(PostkeyError);
    expect(() => route("/v1/ws?ticket=x&ticket=" + ticket, {})).toThrow(PostkeyError);
  });

  it("routes device authentication, excluding the two pairing endpoints", () => {
    for (const path of ["/v1/device/inbox", "/v1/device/ws-ticket", "/v1/ws/ticket", "/v1/ws-ticket"]) {
      const method = path.endsWith("/inbox") ? "GET" : "POST";
      expect(route(path, phone, method)).toBe(b);
      expect(() => route(path, { ...agent, ...phone }, method)).toThrow(PostkeyError);
    }
    for (const path of ["/v1/device/pair/challenge", "/v1/device/pair/confirm"]) {
      expect(route(path, phone, "POST")).toBeUndefined();
    }
    expect(route("/v1/device/inbox", { "x-postkey-device-id": "test" })).toBeUndefined();
  });
});
