/**
 * MeduWire Pro ($7.99/mo SaaS) Billing Worker (Cloudflare Workers + KV)
 *
 * Endpoints:
 *   GET  /health                          -> { ok: true, service: "meduwire-billing" }
 *   POST /v1/checkout                     -> { routing_id } => { checkout_url, session_id }
 *   GET  /v1/entitlement?routing_id=...   -> { routing_id, active, plan, expires_at }
 *   POST /v1/portal                       -> { routing_id } => { portal_url }
 *   POST /v1/stripe/webhook               -> verifies Stripe-Signature (HMAC-SHA256) & updates KV
 */

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Stripe-Signature",
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

function isValidRoutingId(id) {
  return typeof id === "string" && /^[a-f0-9]{64}$/i.test(id.trim());
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyStripeWebhook(rawBody, sigHeader, secret) {
  if (!sigHeader || !secret) return false;
  const parts = sigHeader.split(",").map((p) => p.trim());
  const timestamp = parts.find((p) => p.startsWith("t="))?.slice(2);
  const v1Sigs = parts.filter((p) => p.startsWith("v1=")).map((p) => p.slice(3));
  if (!timestamp || v1Sigs.length === 0) return false;

  const tsNum = Number(timestamp);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > 300) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signedPayload = `${timestamp}.${rawBody}`;
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(signedPayload));
  const expectedHex = Array.from(new Uint8Array(sigBuf), (b) => b.toString(16).padStart(2, "0")).join("");

  return v1Sigs.some((sig) => timingSafeEqualHex(sig.toLowerCase(), expectedHex));
}

async function stripeFormPost(secretKey, path, fields) {
  const body = new URLSearchParams();
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined && v !== null) body.append(k, String(v));
  }
  const resp = await fetch(`https://api.stripe.com/v1${path}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${secretKey}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: body.toString(),
  });
  const data = await resp.json();
  if (!resp.ok) {
    const msg = data?.error?.message || `Stripe HTTP ${resp.status}`;
    throw new Error(msg);
  }
  return data;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return json({
        ok: true,
        service: "meduwire-billing",
        configured: Boolean(env.STRIPE_SECRET_KEY && env.STRIPE_PRICE_ID && env.STRIPE_WEBHOOK_SECRET),
      });
    }

    // 1. Create Stripe Checkout Session for MeduWire Pro ($7.99/mo)
    if (request.method === "POST" && url.pathname === "/v1/checkout") {
      if (!env.STRIPE_SECRET_KEY || !env.STRIPE_PRICE_ID) {
        return json({ error: "Stripe billing secrets not configured" }, 503);
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid JSON body" }, 400);
      }
      const routingId = (body?.routing_id || "").trim().toLowerCase();
      if (!isValidRoutingId(routingId)) {
        return json({ error: "routing_id must be 64 hex chars" }, 400);
      }

      const successUrl =
        typeof body?.success_url === "string" && body.success_url.startsWith("https://")
          ? body.success_url
          : "https://meduwire.com/pro-success";
      const cancelUrl =
        typeof body?.cancel_url === "string" && body.cancel_url.startsWith("https://")
          ? body.cancel_url
          : "https://meduwire.com/";

      try {
        const session = await stripeFormPost(env.STRIPE_SECRET_KEY, "/checkout/sessions", {
          mode: "subscription",
          "line_items[0][price]": env.STRIPE_PRICE_ID,
          "line_items[0][quantity]": "1",
          client_reference_id: routingId,
          "metadata[routing_id]": routingId,
          "subscription_data[metadata][routing_id]": routingId,
          success_url: successUrl,
          cancel_url: cancelUrl,
        });
        return json({
          checkout_url: session.url,
          session_id: session.id,
        });
      } catch (err) {
        return json({ error: err.message || "Checkout creation failed" }, 502);
      }
    }

    // 2. Query Pro entitlement status for a routing_id
    if (request.method === "GET" && url.pathname === "/v1/entitlement") {
      const routingId = (url.searchParams.get("routing_id") || "").trim().toLowerCase();
      if (!isValidRoutingId(routingId)) {
        return json({ error: "routing_id must be 64 hex chars" }, 400);
      }
      const raw = await env.MEDUWIRE_ENTITLEMENTS.get(`entitlement:${routingId}`);
      if (!raw) {
        return json({ routing_id: routingId, active: false, plan: "free", expires_at: null });
      }
      try {
        const record = JSON.parse(raw);
        const nowSec = Math.floor(Date.now() / 1000);
        const notExpired = !record.expires_at || Number(record.expires_at) > nowSec;
        return json({
          routing_id: routingId,
          active: Boolean(record.active && notExpired),
          plan: record.active && notExpired ? record.plan || "pro" : "free",
          expires_at: record.expires_at || null,
        });
      } catch {
        return json({ routing_id: routingId, active: false, plan: "free", expires_at: null });
      }
    }

    // 3. Create Stripe Customer Billing Portal session
    if (request.method === "POST" && url.pathname === "/v1/portal") {
      if (!env.STRIPE_SECRET_KEY) {
        return json({ error: "Stripe secret key not configured" }, 503);
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid JSON body" }, 400);
      }
      const routingId = (body?.routing_id || "").trim().toLowerCase();
      if (!isValidRoutingId(routingId)) {
        return json({ error: "routing_id must be 64 hex chars" }, 400);
      }
      const raw = await env.MEDUWIRE_ENTITLEMENTS.get(`entitlement:${routingId}`);
      const record = raw ? JSON.parse(raw) : null;
      if (!record?.customer_id) {
        return json({ error: "No active Stripe customer found for this identity" }, 404);
      }
      try {
        const portal = await stripeFormPost(env.STRIPE_SECRET_KEY, "/billing_portal/sessions", {
          customer: record.customer_id,
          return_url: "https://meduwire.com/",
        });
        return json({ portal_url: portal.url });
      } catch (err) {
        return json({ error: err.message || "Portal creation failed" }, 502);
      }
    }

    // 4. Stripe Webhook handler
    if (request.method === "POST" && url.pathname === "/v1/stripe/webhook") {
      const rawBody = await request.text();
      const sigHeader = request.headers.get("Stripe-Signature");
      const valid = await verifyStripeWebhook(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
      if (!valid) {
        return json({ error: "Invalid Stripe signature" }, 400);
      }

      let event;
      try {
        event = JSON.parse(rawBody);
      } catch {
        return json({ error: "Invalid JSON event" }, 400);
      }

      const obj = event?.data?.object || {};
      const type = event?.type || "";

      if (type === "checkout.session.completed") {
        const routingId = (obj.client_reference_id || obj.metadata?.routing_id || "").trim().toLowerCase();
        if (isValidRoutingId(routingId)) {
          const record = {
            active: obj.payment_status === "paid" || obj.status === "complete",
            plan: "pro",
            customer_id: obj.customer || null,
            subscription_id: obj.subscription || null,
            expires_at: Math.floor(Date.now() / 1000) + 35 * 86400,
            updated_at: Math.floor(Date.now() / 1000),
          };
          await env.MEDUWIRE_ENTITLEMENTS.put(`entitlement:${routingId}`, JSON.stringify(record));
        }
      } else if (
        type === "customer.subscription.updated" ||
        type === "customer.subscription.deleted"
      ) {
        const routingId = (obj.metadata?.routing_id || "").trim().toLowerCase();
        if (isValidRoutingId(routingId)) {
          const active =
            type !== "customer.subscription.deleted" &&
            (obj.status === "active" || obj.status === "trialing");
          const record = {
            active,
            plan: active ? "pro" : "free",
            customer_id: obj.customer || null,
            subscription_id: obj.id || null,
            expires_at: obj.current_period_end || null,
            updated_at: Math.floor(Date.now() / 1000),
          };
          await env.MEDUWIRE_ENTITLEMENTS.put(`entitlement:${routingId}`, JSON.stringify(record));
        }
      }

      return json({ received: true });
    }

    return json({ error: "Not found" }, 404);
  },
};
