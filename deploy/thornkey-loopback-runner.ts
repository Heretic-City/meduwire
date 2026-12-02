import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline/promises";

const repoDir = resolve(process.env.THORNKEY_REPO || "C:\\Users\\w11gpt\\source\\repos\\Thornkey");
const port = Number(process.env.THORNKEY_PORT || "4312");
const token = process.env.THORNKEY_TOKEN || "";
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

const signer = new ThornKeySigner(vault);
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
