import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline/promises";

const repoDir = resolve(process.env.THORNKEY_REPO || "C:\\Users\\w11gpt\\source\\repos\\Thornkey");
const port = Number(process.env.THORNKEY_PORT || "4312");
const token = process.env.THORNKEY_TOKEN || "";
const guiManaged = process.env.THORNKEY_GUI_MANAGED === "1";
const vaultFile = process.env.THORNKEY_VAULT_FILE || join(homedir(), ".meduwire", "thornkey-vault.json");

const coreUrl = pathToFileURL(join(repoDir, "packages/thornkey/core/src/index.ts")).href;
const loopbackUrl = pathToFileURL(join(repoDir, "packages/thornkey/loopback/src/index.ts")).href;

const { ThornKeyVault, ThornKeySigner, createPureTsBackend } = await import(coreUrl);
const { startLoopbackServer, createCliApprovalPrompt } = await import(loopbackUrl);

function createFileStorage(filePath: string) {
  const readMap = (): Record<string, string> => {
    if (!existsSync(filePath)) return {};
    try {
      return JSON.parse(readFileSync(filePath, "utf8")) as Record<string, string>;
    } catch {
      return {};
    }
  };
  const writeMap = (data: Record<string, string>) => {
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, JSON.stringify(data, null, 2), "utf8");
  };
  return {
    async get(key: string): Promise<string | null> {
      const m = readMap();
      return key in m ? m[key] : null;
    },
    async set(key: string, value: string): Promise<void> {
      const m = readMap();
      m[key] = value;
      writeMap(m);
    },
    async remove(key: string): Promise<void> {
      const m = readMap();
      delete m[key];
      writeMap(m);
    },
  };
}

const storage = createFileStorage(vaultFile);
const vault = new ThornKeyVault({ storage, backend: createPureTsBackend() });
const signer = new ThornKeySigner(vault);

if (!guiManaged) {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    console.log("============================================================");
    console.log("  ThornKey Wallet — Heretic City (meduwire-coating-thornkey)");
    console.log(`  Vault: ${vaultFile}`);
    console.log("============================================================");

    if (await vault.hasVault()) {
      while (!vault.isUnlocked()) {
        const pass = await rl.question("Enter ThornKey vault passphrase: ");
        try {
          const meta = await vault.unlock(pass);
          console.log(`Unlocked Starknet account: ${meta.address}`);
        } catch (err) {
          console.error(`Unlock failed: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    } else {
      console.log("No ThornKey vault found yet.");
      const choice = (await rl.question("Choose [1] Create new wallet  [2] Import private key: ")).trim();
      const pass = await rl.question("Set vault passphrase (min 8 chars): ");
      if (choice === "2") {
        const pk = await rl.question("Enter Starknet private key (0x...): ");
        const meta = await vault.importPrivateKey({ privateKey: pk.trim(), passphrase: pass, label: "MeduWire" });
        console.log(`Imported Starknet account: ${meta.address}`);
      } else {
        const meta = await vault.generateAccount({ passphrase: pass, label: "MeduWire" });
        console.log(`Created new Starknet account: ${meta.address}`);
      }
    }
  } finally {
    rl.close();
  }

  const handle = await startLoopbackServer({
    signer,
    port,
    ...(token ? { token } : {}),
    onApproval: createCliApprovalPrompt(),
  });
  console.log("");
  console.log(`Loopback URL:   ${handle.url}`);
  console.log(`Bearer Token:   ${handle.token}`);
  console.log("Keep this window open to approve MeduWire SNIP-12 & Starknet requests.");
} else {
  // Silent GUI-managed mode: MeduWire GUI renders the wallet drawer & approval UI directly.
  const expectedAuth = `Bearer ${token}`;

  const readJson = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
  };

  const sendJson = (res: ServerResponse, status: number, body: unknown) => {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      "content-length": Buffer.byteLength(payload, "utf8"),
    });
    res.end(payload);
  };

  const server = createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/health") {
      sendJson(res, 200, { coating: "meduwire-coating-thornkey", ok: true });
      return;
    }
    if (req.method !== "POST" || req.url !== "/rpc") {
      sendJson(res, 404, { error: "Not found" });
      return;
    }
    if (!token || req.headers["authorization"] !== expectedAuth) {
      sendJson(res, 401, { error: "Unauthorized" });
      return;
    }

    let body: Record<string, unknown>;
    try {
      body = await readJson(req);
    } catch {
      sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }

    const id = body.id ?? null;
    const method = typeof body.method === "string" ? body.method : "";
    const params = (typeof body.params === "object" && body.params !== null ? body.params : {}) as Record<string, unknown>;

    try {
      let result: unknown;
      switch (method) {
        case "thornkey_status": {
          const hasVault = await vault.hasVault();
          const unlocked = vault.isUnlocked();
          const address = unlocked ? await signer.getAddress() : null;
          const deployed = unlocked ? await signer.isDeployed().catch(() => false) : false;
          result = { hasVault, unlocked, deployed, address, vaultFile };
          break;
        }
        case "thornkey_isDeployed": {
          result = await signer.isDeployed();
          break;
        }
        case "thornkey_deployAccount": {
          const waitForAcceptance = Boolean(params.waitForAcceptance ?? true);
          result = await signer.deployAccount({ waitForAcceptance });
          break;
        }
        case "thornkey_createVault": {
          const passphrase = String(params.passphrase ?? "");
          const label = typeof params.label === "string" ? params.label : "MeduWire";
          const meta = await vault.generateAccount({ passphrase, label });
          result = { address: meta.address };
          break;
        }
        case "thornkey_importPrivateKey": {
          const privateKey = String(params.privateKey ?? "").trim();
          const passphrase = String(params.passphrase ?? "");
          const label = typeof params.label === "string" ? params.label : "MeduWire";
          const meta = await vault.importPrivateKey({ privateKey, passphrase, label });
          result = { address: meta.address };
          break;
        }
        case "thornkey_unlock": {
          const passphrase = String(params.passphrase ?? "");
          const meta = await vault.unlock(passphrase);
          result = { address: meta.address };
          break;
        }
        case "thornkey_lock": {
          vault.lock();
          result = { locked: true };
          break;
        }
        case "thornkey_exportBackup": {
          const backupPassphrase = String(params.backupPassphrase ?? "");
          result = await vault.exportPortableBackup(backupPassphrase);
          break;
        }
        case "thornkey_getAddress": {
          result = await signer.getAddress();
          break;
        }
        case "thornkey_getBalances": {
          result = await signer.getBalances();
          break;
        }
        case "thornkey_signSnip12": {
          if (params.typedData === undefined) {
            throw new Error("Missing params.typedData");
          }
          result = await signer.signSnip12(
            params.typedData,
            typeof params.chainId === "string" ? { chainId: params.chainId } : undefined,
          );
          break;
        }
        case "thornkey_executeCalls": {
          if (!Array.isArray(params.calls) || params.calls.length === 0) {
            throw new Error("Missing params.calls");
          }
          result = await signer.executeCalls(
            params.calls as never,
            params.options as never,
          );
          break;
        }
        default:
          sendJson(res, 200, { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
          return;
      }
      sendJson(res, 200, { jsonrpc: "2.0", id, result });
    } catch (err) {
      sendJson(res, 200, {
        jsonrpc: "2.0",
        id,
        error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
      });
    }
  });

  await new Promise<void>((resolveReady, rejectReady) => {
    server.once("error", rejectReady);
    server.listen(port, "127.0.0.1", () => resolveReady());
  });
}
