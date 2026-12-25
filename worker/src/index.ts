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
import { getPqBackendInfo } from "./crypto/pq.js";
import { WalletCoordinatorDO } from "./do/coordinator.js";
import { handleMcpRequest } from "./mcp/server.js";
import { handleAgentRoutes } from "./routes/agent.js";
import { handleDeviceRoutes } from "./routes/device.js";
import { PostkeyError, PROTOCOL_VERSION, type Env } from "./types.js";

export { WalletCoordinatorDO };

function withSecurityHeaders(response: Response): Response {
  // WebSocket 101 responses must be returned untouched
  if (response.status === 101) return response;
  const headers = new Headers(response.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "no-referrer");
  if (!headers.has("cache-control")) {
    headers.set("cache-control", "no-store");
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

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
          "access-control-allow-headers":
            "Authorization, Content-Type, Idempotency-Key, Mcp-Protocol-Version, X-Postkey-Device-Id, X-Postkey-Timestamp, X-Postkey-Nonce, X-Postkey-Signature",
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
          )
        );
      }

      // OAuth 2.1 Discovery (RFC 9728 & RFC 8414)
      if (method === "GET" && path === "/.well-known/oauth-protected-resource") {
        return withSecurityHeaders(handleProtectedResourceMetadata(request));
      }
      if (method === "GET" && path === "/.well-known/oauth-authorization-server") {
        return withSecurityHeaders(handleAuthorizationServerMetadata(request, env));
      }

      // OAuth 2.1 Endpoints
      if ((method === "GET" || method === "POST") && path === "/oauth/authorize") {
        return withSecurityHeaders(await handleOAuthAuthorize(request, env));
      }
      if (method === "GET" && path === "/oauth/authorize/poll") {
        return withSecurityHeaders(await handleOAuthAuthorizePoll(request, env));
      }
      if (method === "POST" && path === "/oauth/token") {
        return withSecurityHeaders(await handleOAuthToken(request, env));
      }
      if (method === "POST" && path === "/oauth/register") {
        return withSecurityHeaders(await handleOAuthRegister(request, env));
      }
      if (method === "POST" && path === "/oauth/revoke") {
        return withSecurityHeaders(await handleOAuthRevoke(request, env));
      }

      // Streamable HTTP MCP 2026-07-28 Endpoint
      if (path === "/mcp") {
        return withSecurityHeaders(await handleMcpRequest(request, env));
      }

      // Paired Mobile Device Endpoints (`/v1/device/*`)
      if (path.startsWith("/v1/device/")) {
        return withSecurityHeaders(await handleDeviceRoutes(request, env));
      }

      // Agent / CLI REST + WebSocket Hibernation (`/v1/*`)
      if (path.startsWith("/v1/")) {
        const resp = await handleAgentRoutes(request, env);
        return withSecurityHeaders(resp);
      }

      throw new PostkeyError(404, "NOT_FOUND", `No route matched ${method} ${path}`);
    } catch (err) {
      if (err instanceof PostkeyError) {
        const extraHeaders =
          err.status === 401
            ? { "www-authenticate": buildWwwAuthenticateHeader(request) }
            : undefined;
        return withSecurityHeaders(err.toResponse(extraHeaders));
      }
      const message = err instanceof Error ? err.message : "Internal server error";
      return withSecurityHeaders(
        new PostkeyError(500, "INTERNAL_ERROR", message).toResponse()
      );
    }
  },
} satisfies ExportedHandler<Env>;
