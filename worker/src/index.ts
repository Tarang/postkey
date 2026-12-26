import { buildWwwAuthenticateHeader } from "./auth/middleware.js";
import {
  handleAuthorizationServerMetadata,
  handleOAuthAuthorize,
  handleOAuthAuthorizePoll,
  handleOAuthRegister,
  handleOAuthRevoke,
  handleOAuthToken,
  handleProtectedResourceMetadata,
} from "./auth/oauth.js";
import { routeRequest } from "./auth/wallet-route.js";
import { getPqBackendInfo } from "./crypto/pq.js";
import { WalletCoordinatorDO } from "./do/coordinator.js";
import { handleMcpRequest } from "./mcp/server.js";
import { handleAgentRoutes } from "./routes/agent.js";
import { handleDeviceRoutes } from "./routes/device.js";
import { PostkeyError, PROTOCOL_VERSION, type Env } from "./types.js";

export { WalletCoordinatorDO };

const STATELESS_CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-expose-headers": "WWW-Authenticate, Mcp-Protocol-Version, Mcp-Session-Id",
};

function withSecurityHeaders(response: Response, includeCors = false): Response {
  // WebSocket 101 responses must be returned untouched
  if (response.status === 101) return response;
  const headers = new Headers(response.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "no-referrer");
  if (!headers.has("cache-control")) {
    headers.set("cache-control", "no-store");
  }
  if (includeCors) {
    for (const [k, v] of Object.entries(STATELESS_CORS_HEADERS)) {
      if (!headers.has(k)) headers.set(k, v);
    }
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();
    // Apply stateless CORS to discovery, MCP, OAuth token/register/revoke, and API routes (NOT cookie-bearing /oauth/authorize*)
    const isStatelessCorsPath = !path.startsWith("/oauth/authorize");

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
          "access-control-allow-headers":
            "Accept, Authorization, Content-Type, Idempotency-Key, Mcp-Protocol-Version, Mcp-Session-Id, X-Postkey-Wallet, X-Postkey-Device-Id, X-Postkey-Timestamp, X-Postkey-Nonce, X-Postkey-Signature",
          "access-control-expose-headers": "WWW-Authenticate, Mcp-Protocol-Version, Mcp-Session-Id",
          "access-control-max-age": "600",
        },
      });
    }

    try {
      // Health & metadata
      if (method === "GET" && path === "/health") {
        const pq = await getPqBackendInfo();
        return withSecurityHeaders(
          new Response(
            JSON.stringify({
              status: "ok",
              protocol: PROTOCOL_VERSION,
              worker_id: env.WORKER_ID,
              pq_backend: pq,
            }),
            {
              status: 200,
              headers: { "content-type": "application/json; charset=utf-8" },
            }
          ),
          true
        );
      }

      // OAuth 2.1 Discovery (RFC 9728 root + path-scoped `/mcp`, and RFC 8414)
      if (
        method === "GET" &&
        (path === "/.well-known/oauth-protected-resource" ||
          path === "/.well-known/oauth-protected-resource/mcp")
      ) {
        return withSecurityHeaders(handleProtectedResourceMetadata(request), true);
      }
      if (
        method === "GET" &&
        (path === "/.well-known/oauth-authorization-server" ||
          path === "/.well-known/openid-configuration")
      ) {
        return withSecurityHeaders(handleAuthorizationServerMetadata(request, env), true);
      }

      // OAuth 2.1 Endpoints
      if ((method === "GET" || method === "POST") && path === "/oauth/authorize") {
        return withSecurityHeaders(await handleOAuthAuthorize(request, env), false);
      }
      if (method === "GET" && path === "/oauth/authorize/poll") {
        return withSecurityHeaders(await handleOAuthAuthorizePoll(request, env), false);
      }
      if (method === "POST" && path === "/oauth/token") {
        return withSecurityHeaders(await handleOAuthToken(request, env), true);
      }
      if (method === "POST" && path === "/oauth/register") {
        return withSecurityHeaders(await handleOAuthRegister(request, env), true);
      }
      if (method === "POST" && path === "/oauth/revoke") {
        return withSecurityHeaders(await handleOAuthRevoke(request, env), true);
      }

      // Streamable HTTP MCP Endpoint (negotiates 2024-11-05..2026-07-28)
      if (path === "/mcp") {
        return withSecurityHeaders(await handleMcpRequest(request, routeRequest(request, env)), true);
      }

      // Paired Mobile Device Endpoints (`/v1/device/*`)
      if (path.startsWith("/v1/device/")) {
        return withSecurityHeaders(await handleDeviceRoutes(request, routeRequest(request, env)), true);
      }

      // Agent / CLI REST + WebSocket Hibernation (`/v1/*`)
      if (path.startsWith("/v1/")) {
        const resp = await handleAgentRoutes(request, routeRequest(request, env));
        return withSecurityHeaders(resp, true);
      }

      throw new PostkeyError(404, "NOT_FOUND", `No route matched ${method} ${path}`);
    } catch (err) {
      if (err instanceof PostkeyError) {
        const extraHeaders =
          err.status === 401
            ? { "www-authenticate": buildWwwAuthenticateHeader(request) }
            : undefined;
        return withSecurityHeaders(err.toResponse(extraHeaders), isStatelessCorsPath);
      }
      const message = err instanceof Error ? err.message : "Internal server error";
      return withSecurityHeaders(
        new PostkeyError(500, "INTERNAL_ERROR", message).toResponse(),
        isStatelessCorsPath
      );
    }
  },
} satisfies ExportedHandler<Env>;
