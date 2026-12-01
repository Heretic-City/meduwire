/**
 * MeduWire Zero-Knowledge R2 Media Gateway (Cloudflare Worker)
 *
 * Endpoints:
 *   POST   /v1/upload          -> stores opaque XChaCha20-Poly1305 ciphertext, returns { id, get_url }
 *   GET    /v1/blob/<uuid>     -> streams opaque ciphertext ($0 R2 egress)
 *   DELETE /v1/blob/<uuid>     -> admin/abuse takedown (requires Bearer ADMIN_TOKEN)
 */

const MAX_BYTES = 25 * 1024 * 1024; // 25 MiB cap per blob

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-MeduWire-Upload-Token",
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);

    // 1. Upload opaque encrypted blob
    if (request.method === "POST" && url.pathname === "/v1/upload") {
      if (env.UPLOAD_TOKEN) {
        const tok = request.headers.get("X-MeduWire-Upload-Token") || "";
        if (tok !== env.UPLOAD_TOKEN) {
          return json({ error: "Unauthorized upload token" }, 401);
        }
      }

      const lenHeader = Number(request.headers.get("Content-Length") || "0");
      if (lenHeader > MAX_BYTES) {
        return json({ error: "File exceeds 25 MiB limit" }, 413);
      }

      const body = await request.arrayBuffer();
      if (body.byteLength === 0 || body.byteLength > MAX_BYTES) {
        return json({ error: "Invalid payload size (must be 1B..25MiB)" }, 400);
      }

      const id = crypto.randomUUID();
      const key = `blob/${id}`;
      await env.MEDUWIRE_MEDIA.put(key, body, {
        httpMetadata: { contentType: "application/octet-stream" },
      });

      return json({
        id,
        get_url: `${url.origin}/v1/blob/${id}`,
      });
    }

    // 2. Download opaque encrypted blob
    if (request.method === "GET" && url.pathname.startsWith("/v1/blob/")) {
      const id = url.pathname.slice("/v1/blob/".length).trim();
      if (!/^[a-f0-9-]{36}$/i.test(id)) {
        return json({ error: "Invalid blob id" }, 400);
      }
      const obj = await env.MEDUWIRE_MEDIA.get(`blob/${id}`);
      if (!obj) {
        return json({ error: "Not found or expired" }, 404);
      }
      return new Response(obj.body, {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          "Cache-Control": "public, max-age=604800, immutable",
          ...corsHeaders(),
        },
      });
    }

    // 3. Admin / DMCA takedown
    if (request.method === "DELETE" && url.pathname.startsWith("/v1/blob/")) {
      if (!env.ADMIN_TOKEN) {
        return json({ error: "ADMIN_TOKEN not configured" }, 503);
      }
      const auth = request.headers.get("Authorization") || "";
      if (auth !== `Bearer ${env.ADMIN_TOKEN}`) {
        return json({ error: "Forbidden" }, 403);
      }
      const id = url.pathname.slice("/v1/blob/".length).trim();
      if (!/^[a-f0-9-]{36}$/i.test(id)) {
        return json({ error: "Invalid blob id" }, 400);
      }
      await env.MEDUWIRE_MEDIA.delete(`blob/${id}`);
      return json({ deleted: id });
    }

    return json({ service: "meduwire-media", status: "ok" }, 200);
  },
};
