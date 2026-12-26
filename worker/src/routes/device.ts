import { authenticateDeviceRequest } from "../auth/middleware.js";
import { getCoordinatorStub } from "../do/coordinator.js";
import { PostkeyError, type Env } from "../types.js";

function parseJsonBody(bytes: Uint8Array): Record<string, unknown> {
  if (bytes.length === 0) return {};
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
  } catch {
    throw new PostkeyError(400, "INVALID_JSON", "Malformed JSON request body");
  }
}

export async function handleDeviceRoutes(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const stub = getCoordinatorStub(env);

  // Pairing endpoints authenticate via bootstrap MAC + Worker challenge + Device sig + Wallet PoP
  if (method === "POST" && path === "/v1/device/pair/challenge") {
    const raw = new Uint8Array(await request.arrayBuffer());
    return stub.fetch("http://do/internal/pair/challenge", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(parseJsonBody(raw)),
    });
  }

  if (method === "POST" && path === "/v1/device/pair/confirm") {
    const raw = new Uint8Array(await request.arrayBuffer());
    return stub.fetch("http://do/internal/pair/confirm", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(parseJsonBody(raw)),
    });
  }

  // All other `/v1/device/*` endpoints REQUIRE composite Ed25519 + ML-DSA-65 device signature auth!
  const rawBody =
    method === "GET" || method === "DELETE"
      ? new Uint8Array(0)
      : new Uint8Array(await request.arrayBuffer());
  const device = await authenticateDeviceRequest(request, env, rawBody);
  const body = method === "GET" || method === "DELETE" ? {} : parseJsonBody(rawBody);

  // GET /v1/device/inbox
  if (method === "GET" && path === "/v1/device/inbox") {
    return stub.fetch(
      `http://do/internal/device/inbox?device_id=${encodeURIComponent(device.device_id)}`
    );
  }

  // GET /v1/device/approvals/:id
  const getApprovalMatch = path.match(/^\/v1\/device\/approvals\/([^/]+)$/);
  if (method === "GET" && getApprovalMatch) {
    return stub.fetch(
      `http://do/internal/device/approval?approval_id=${encodeURIComponent(getApprovalMatch[1]!)}&device_id=${encodeURIComponent(device.device_id)}`
    );
  }

  // POST /v1/device/approvals/:id/requote
  const requoteMatch = path.match(/^\/v1\/device\/approvals\/([^/]+)\/requote$/);
  if (method === "POST" && requoteMatch) {
    return stub.fetch("http://do/internal/device/requote", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ...body,
        approval_id: requoteMatch[1]!,
        device_id: device.device_id,
      }),
    });
  }

  // POST /v1/device/approvals/:id/decision
  const decisionMatch = path.match(/^\/v1\/device\/approvals\/([^/]+)\/decision$/);
  if (method === "POST" && decisionMatch) {
    return stub.fetch("http://do/internal/device/decision", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ...body,
        approval_id: decisionMatch[1]!,
        device_id: device.device_id,
      }),
    });
  }

  // POST /v1/device/approvals/:id/reconcile
  const reconcileMatch = path.match(/^\/v1\/device\/approvals\/([^/]+)\/reconcile$/);
  if (method === "POST" && reconcileMatch) {
    return stub.fetch("http://do/internal/device/reconcile", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ...body,
        approval_id: reconcileMatch[1]!,
        device_id: device.device_id,
      }),
    });
  }

  // POST /v1/device/freeze
  if (method === "POST" && path === "/v1/device/freeze") {
    return stub.fetch("http://do/internal/device/freeze", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...body, device_id: device.device_id }),
    });
  }

  // POST /v1/device/agents/:clientId/mute
  const muteMatch = path.match(/^\/v1\/device\/agents\/([^/]+)\/mute$/);
  if (method === "POST" && muteMatch) {
    let clientId: string;
    try {
      clientId = decodeURIComponent(muteMatch[1]!);
    } catch {
      throw new PostkeyError(400, "INVALID_REQUEST", "Malformed URL percent-encoding in client_id");
    }
    return stub.fetch("http://do/internal/device/mute", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ...body,
        client_id: clientId,
        device_id: device.device_id,
      }),
    });
  }

  // GET /v1/device/oauth/consents
  if (method === "GET" && path === "/v1/device/oauth/consents") {
    return stub.fetch("http://do/internal/oauth/consents");
  }

  // POST /v1/device/oauth/consents/:consentId/decision
  const consentDecideMatch = path.match(/^\/v1\/device\/oauth\/consents\/([^/]+)\/decision$/);
  if (method === "POST" && consentDecideMatch) {
    return stub.fetch("http://do/internal/oauth/consents/decide", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        consent_id: consentDecideMatch[1]!,
        decision: body["decision"],
        device_id: device.device_id,
      }),
    });
  }

  // POST /v1/device/tokens
  if (method === "POST" && path === "/v1/device/tokens") {
    return stub.fetch("http://do/internal/tokens", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...body, device_id: device.device_id }),
    });
  }

  // GET /v1/device/tokens
  if (method === "GET" && path === "/v1/device/tokens") {
    return stub.fetch("http://do/internal/tokens");
  }

  // DELETE /v1/device/tokens/:tokenId
  const revokeTokenMatch = path.match(/^\/v1\/device\/tokens\/([^/]+)$/);
  if (method === "DELETE" && revokeTokenMatch) {
    return stub.fetch("http://do/internal/tokens", {
      method: "DELETE",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        token_id: revokeTokenMatch[1]!,
        actor: `device:${device.device_id}`,
      }),
    });
  }

  // POST /v1/device/push-token
  if (method === "POST" && path === "/v1/device/push-token") {
    return stub.fetch("http://do/internal/device/push-token", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...body, device_id: device.device_id }),
    });
  }

  // POST /v1/device/rotate-kem
  if (method === "POST" && path === "/v1/device/rotate-kem") {
    return stub.fetch("http://do/internal/device/rotate-kem", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...body, device_id: device.device_id }),
    });
  }

  // POST /v1/device/revoke
  if (method === "POST" && path === "/v1/device/revoke") {
    return stub.fetch("http://do/internal/device/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        actor_device_id: device.device_id,
        target_device_id: body["device_id"] ?? device.device_id,
        reason: body["reason"],
      }),
    });
  }

  // POST /v1/device/address-book (sync owner address book / external vault badge to coordinator)
  if (method === "POST" && path === "/v1/device/address-book") {
    return stub.fetch("http://do/internal/address-book", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  }

  // GET /v1/device/events
  if (method === "GET" && path === "/v1/device/events") {
    const sinceSeq = url.searchParams.get("since_seq") ?? "0";
    const limit = url.searchParams.get("limit") ?? "100";
    return stub.fetch(
      `http://do/internal/device/events?since_seq=${encodeURIComponent(sinceSeq)}&limit=${encodeURIComponent(limit)}`
    );
  }

  // POST /v1/device/ws-ticket (convenience alias alongside POST /v1/ws/ticket)
  if (method === "POST" && path === "/v1/device/ws-ticket") {
    const resp = await stub.fetch("http://do/internal/ws/ticket", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        principal_type: "device",
        subject_id: device.device_id,
        client_id: device.device_id,
        scopes: [],
      }),
    });
    if (!resp.ok) return resp;
    const issued = (await resp.json()) as { ticket: string; expires_at: number; expires_in: number };
    const wsOrigin = url.origin.replace(/^http/, "ws");
    return new Response(
      JSON.stringify({
        ...issued,
        ws_url: `${wsOrigin}/v1/ws?ticket=${encodeURIComponent(issued.ticket)}`,
      }),
      {
        status: 201,
        headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
      }
    );
  }

  throw new PostkeyError(404, "NOT_FOUND", `Unknown device route: ${method} ${path}`);
}
