import * as ed from "@noble/ed25519";
import { sha512, sha256 } from "@noble/hashes/sha2.js";
import fs from "node:fs";
import path from "node:path";

// Configure SHA-512 required for synchronous @noble/ed25519 v3 operations
ed.hashes.sha512 = sha512;

const ROLES = ["publisher", "approverA", "approverB", "registry"] as const;
const LEDGER_ID = "lpu-demo-1";

interface PublicKeyEntry {
  keyId: string;
  role: string;
  publicKey: string;
}

interface TrustedKeysManifest {
  ledgerId: string;
  keys: PublicKeyEntry[];
}

function main(): void {
  const cwd = process.cwd();
  const gitignorePath = path.resolve(cwd, ".gitignore");
  const keysDir = path.resolve(cwd, "keys");
  const trustedKeysPath = path.resolve(cwd, "trusted-keys.json");
  const isForce = process.argv.includes("--force");

  // 1. Safety check: ensure .gitignore exists and ignores keys/
  if (!fs.existsSync(gitignorePath)) {
    console.error("Error: .gitignore file not found in project root.");
    process.exit(1);
  }

  const gitignoreContent = fs.readFileSync(gitignorePath, "utf-8");
  const gitignoreLines = gitignoreContent.split(/\r?\n/).map((l) => l.trim());
  const ignoresKeys = gitignoreLines.some(
    (line) =>
      !line.startsWith("#") &&
      (line === "keys" || line === "keys/" || line === "/keys" || line === "/keys/")
  );

  if (!ignoresKeys) {
    console.error("Security Error: .gitignore does not contain keys/! Refusing to generate keys.");
    process.exit(1);
  }

  // 2. Overwrite check: refuse if existing keys found unless --force is passed
  const existingFiles: string[] = [];
  for (const role of ROLES) {
    const keyFile = path.join(keysDir, `${role}.private.hex`);
    if (fs.existsSync(keyFile)) {
      existingFiles.push(keyFile);
    }
  }
  if (fs.existsSync(trustedKeysPath)) {
    existingFiles.push(trustedKeysPath);
  }

  if (existingFiles.length > 0 && !isForce) {
    console.error("Refusing to overwrite existing keys without --force. Found existing files:");
    for (const f of existingFiles) {
      console.error(`  - ${path.relative(cwd, f)}`);
    }
    console.error("Pass --force to overwrite existing keys.");
    process.exit(1);
  }

  // 3. Ensure keys/ directory exists
  if (!fs.existsSync(keysDir)) {
    fs.mkdirSync(keysDir, { recursive: true });
  }

  const publicKeys: PublicKeyEntry[] = [];

  // 4. Generate key pairs
  for (const role of ROLES) {
    // Uses @noble/ed25519 v3 keygen() API
    const { secretKey, publicKey } = ed.keygen();

    const privateHex = ed.etc.bytesToHex(secretKey);
    const publicHex = ed.etc.bytesToHex(publicKey);

    // keyId is first 16 hex chars of the SHA-256 hash of the public key
    const pubSha256 = sha256(publicKey);
    const keyId = ed.etc.bytesToHex(pubSha256).slice(0, 16);

    // Write private key file into keys/ (never print or log the private key)
    const privateKeyFile = path.join(keysDir, `${role}.private.hex`);
    fs.writeFileSync(privateKeyFile, `${privateHex}\n`, { encoding: "utf-8", mode: 0o600 });

    publicKeys.push({
      keyId,
      role,
      publicKey: publicHex,
    });

    console.log(`Generated keypair for role: ${role} (keyId: ${keyId}) -> keys/${role}.private.hex`);
  }

  // 5. Write trusted-keys.json
  const manifest: TrustedKeysManifest = {
    ledgerId: LEDGER_ID,
    keys: publicKeys,
  };

  fs.writeFileSync(trustedKeysPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf-8");
  console.log(`Saved public keys to ${path.relative(cwd, trustedKeysPath)}`);
}

main();
