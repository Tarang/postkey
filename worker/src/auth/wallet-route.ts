import { PostkeyError, type Env } from "../types.js";

// These hints select a coordinator. Its existing authentication checks still
// verify the entire credential or signed device request, including on legacy.
export function withWallet(env: Env, route: string): Env {
  if (route === "legacy") return { ...env, walletRoute: undefined };
  if (typeof route !== "string" || !/^[a-f0-9]{32}$/.test(route)) {
    throw new PostkeyError(400, "INVALID_WALLET_ROUTE", "Invalid wallet identifier");
  }
  return { ...env, walletRoute: route };
}

export function routeToken(env: Env, token: string): Env {
  const route = /^pk[arcsw]_([a-f0-9]{32})\.[A-Za-z0-9_-]+$/.exec(token)?.[1];
  return withWallet(env, route ?? "legacy");
}

export function routeRequest(request: Request, env: Env): Env {
  const url = new URL(request.url);
  const path = url.pathname;
  const headers = request.headers;
  if (path === "/v1/device/pair/challenge" || path === "/v1/device/pair/confirm") {
    return withWallet(env, "legacy");
  }

  if (request.method === "GET" && path === "/v1/ws") {
    const tickets = url.searchParams.getAll("ticket");
    if (tickets.length > 1 || (tickets.length === 1 && headers.has("authorization"))) {
      throw new PostkeyError(400, "CONFLICTING_CREDENTIALS", "Use one WebSocket ticket");
    }
    return routeToken(env, tickets[0] ?? "");
  }

  // Match the choice of device vs. agent authentication in handleAgentRoutes.
  const ticketPost = request.method === "POST" && (path === "/v1/ws/ticket" || path === "/v1/ws-ticket");
  const hasDevice = headers.has("x-postkey-device-id");
  if (path.startsWith("/v1/device/") || (ticketPost && hasDevice)) {
    if (!hasDevice) return withWallet(env, "legacy");
    if (headers.has("authorization")) {
      throw new PostkeyError(400, "CONFLICTING_CREDENTIALS", "Use device or bearer authentication separately");
    }
    return withWallet(env, headers.get("x-postkey-wallet") ?? "legacy");
  }

  const bearer = /^Bearer\s+([A-Za-z0-9._~+/-]+=*)$/i.exec(headers.get("authorization") ?? "");
  return routeToken(env, bearer?.[1] ?? "");
}
