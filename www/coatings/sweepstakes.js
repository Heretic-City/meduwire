/**
 * Game of Shai — Embeddable Sweepstakes Coating (`meduwire-coating-sweepstakes`)
 *
 * Works:
 *   1. Standalone in `dist/index.html` (with optional window.parent / ThornKey provider)
 *   2. Embedded inside ThornKey Web UI (`@heretic-city/thornkey-ui`)
 *   3. Embedded inside MeduWire (`www/embed.js` / `meduwire-coating-sweepstakes`)
 */

export const SWEEPSTAKES_COATING_ID = "meduwire-coating-sweepstakes";
export const SXRP_TOKEN_ADDRESS =
  "0x05483f80138a35ee902febe115e831ab3fe3126ce54c272c809cabd2984d530c";
export const HXT_TOKEN_ADDRESS =
  "0x05fc519eb3EA97146c47550707c2D8473E7373b80AFE41f89596870f2118181c";
export const TICKET_PRICE_SXRP_WEI = 500_000_000_000_000_000n; // 0.50 sXRP (18 decimals)
export const DEFAULT_STARKNET_RPC = "https://rpc.starknet.lava.build";

/**
 * Builds the Starknet `approve` + `buy_lots` multicall for `0.50 sXRP * count`.
 */
export function buildBuyLotsCalls({
  sweepstakesAddress,
  count,
  ticketPriceWei = TICKET_PRICE_SXRP_WEI,
  sxrpAddress = SXRP_TOKEN_ADDRESS,
}) {
  const n = BigInt(count);
  if (n <= 0n) throw new Error("Lot count must be > 0");
  const totalWei = BigInt(ticketPriceWei) * n;
  const mask128 = (1n << 128n) - 1n;
  const low = `0x${(totalWei & mask128).toString(16)}`;
  const high = `0x${(totalWei >> 128n).toString(16)}`;

  return [
    {
      contractAddress: sxrpAddress,
      entrypoint: "approve",
      calldata: [sweepstakesAddress, low, high],
    },
    {
      contractAddress: sweepstakesAddress,
      entrypoint: "buy_lots",
      calldata: [`0x${n.toString(16)}`],
    },
  ];
}

export function createSweepstakesAdapter({
  provider,
  sweepstakesAddress,
  gameAddress,
  rpcUrl = DEFAULT_STARKNET_RPC,
}) {
  async function rpcCall(contractAddress, entrypoint, calldata = []) {
    const resp = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "starknet_call",
        params: [{ contract_address: contractAddress, entry_point_selector: entrypoint, calldata }, "latest"],
      }),
    });
    const json = await resp.json();
    if (json.error) throw new Error(json.error.message || "Starknet RPC error");
    return json.result || [];
  }

  return {
    coating: SWEEPSTAKES_COATING_ID,
    ticketPriceSxrp: "0.50",
    async buyLots(count) {
      if (!provider?.executeCalls) throw new Error("ThornKey provider required to buy lots");
      const calls = buildBuyLotsCalls({ sweepstakesAddress, count });
      return provider.executeCalls(calls);
    },
    async recordPullStep(lotId, stepMask) {
      if (!provider?.executeCalls) throw new Error("ThornKey provider required");
      return provider.executeCalls([
        {
          contractAddress: gameAddress,
          entrypoint: "record_pull_step",
          calldata: [`0x${BigInt(lotId).toString(16)}`, `0x${Number(stepMask).toString(16)}`],
        },
      ]);
    },
    async requestOpenLot(lotId) {
      if (!provider?.executeCalls) throw new Error("ThornKey provider required");
      return provider.executeCalls([
        {
          contractAddress: sweepstakesAddress,
          entrypoint: "request_open_lot",
          calldata: [`0x${BigInt(lotId).toString(16)}`],
        },
      ]);
    },
    async claimLotReward(lotId) {
      if (!provider?.executeCalls) throw new Error("ThornKey provider required");
      return provider.executeCalls([
        {
          contractAddress: gameAddress,
          entrypoint: "claim_lot_reward",
          calldata: [`0x${BigInt(lotId).toString(16)}`],
        },
      ]);
    },
    rpcCall,
  };
}

/**
 * Mounts Game of Shai inside a target DOM container (ThornKey Web UI or MeduWire embed)
 * and bridges purchase/pull/claim events to a `ThornKey` `MeduWireProvider`.
 */
export function mountGameOfShai(
  container,
  { provider, baseUrl = "./gos", sweepstakesAddress = "", gameAddress = "", rpcUrl = DEFAULT_STARKNET_RPC } = {},
) {
  const adapter =
    provider && sweepstakesAddress && gameAddress
      ? createSweepstakesAdapter({ provider, sweepstakesAddress, gameAddress, rpcUrl })
      : null;

  const iframe = document.createElement("iframe");
  iframe.src = `${baseUrl.replace(/\/$/, "")}/index.html`;
  iframe.style.width = "100%";
  iframe.style.height = "520px";
  iframe.style.border = "1px solid #30363d";
  iframe.style.borderRadius = "10px";
  iframe.style.background = "#0d1117";
  iframe.allow = "autoplay";
  container.appendChild(iframe);

  const onMessage = async (event) => {
    if (event.source !== iframe.contentWindow) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object" || !adapter) return;
    try {
      if (msg.type === "gos:buyLots") {
        const res = await adapter.buyLots(msg.count || 1);
        iframe.contentWindow?.postMessage({ type: "gos:txResult", id: msg.id, result: res }, "*");
      } else if (msg.type === "gos:pullStep") {
        const res = await adapter.recordPullStep(msg.lotId, msg.stepMask);
        iframe.contentWindow?.postMessage({ type: "gos:txResult", id: msg.id, result: res }, "*");
      } else if (msg.type === "gos:claimLot") {
        const res = await adapter.claimLotReward(msg.lotId);
        iframe.contentWindow?.postMessage({ type: "gos:txResult", id: msg.id, result: res }, "*");
      }
    } catch (err) {
      iframe.contentWindow?.postMessage(
        { type: "gos:txError", id: msg.id, error: err instanceof Error ? err.message : String(err) },
        "*",
      );
    }
  };

  window.addEventListener("message", onMessage);
  return {
    iframe,
    adapter,
    destroy() {
      window.removeEventListener("message", onMessage);
      iframe.remove();
    },
  };
}
