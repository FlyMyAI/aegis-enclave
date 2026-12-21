/**
 * Browser WebCrypto Zero-Trust Client for FlyMy.AI Level 1 Confidential Audit (v3.0).
 *
 * Wire-compatible with `enclave/crypto_envelope.py` (`flymy.tee-envelope.v1`):
 * - X25519 ECDH + HKDF-SHA256 + AES-256-GCM (encrypts input to pk_tee, decrypts report with sk_client)
 * - Authenticated gzip decompression via standard Web Streams `DecompressionStream("gzip")`
 *   with a 64 MiB decompressed cap (handles compressed v2.0.2+ and v3.0 reports seamlessly)
 * - Ed25519 detached verification over RFC 8785 (JCS) canonical JSON for Transparency Receipts
 *
 * Customer git tokens and decrypted vulnerability reports NEVER touch FlyMy.AI servers in plaintext.
 */

export const ENVELOPE_SCHEMA = "flymy.tee-envelope.v1" as const;
export const AAD_CLIENT_INPUT = "flymy:confidential-audit:v1:input";
export const AAD_CLIENT_REPORT = "flymy:confidential-audit:v1:report";
const HKDF_INFO_PREFIX = "flymy-tee-envelope-v1:";
const MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024;

export interface TeeEnvelope {
  schema: typeof ENVELOPE_SCHEMA;
  alg: "X25519-HKDF-SHA256-AES256GCM";
  aad_domain: string;
  epk: string;
  nonce: string;
  ciphertext: string;
  content_encoding?: "identity" | "gzip";
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64uEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(text: string): Uint8Array {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error("Non-finite number not allowed in RFC 8785 canonical JSON.");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  // RFC 8785 orders object keys by UTF-16 code unit order (JS default `.sort()`)
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return (
    "{" +
    keys
      .map((k) => JSON.stringify(k) + ":" + canonicalJson((value as Record<string, unknown>)[k]))
      .join(",") +
    "}"
  );
}

export async function computeBindingNonceHex(x25519PubB64u: string, ed25519PubB64u: string): Promise<string> {
  const prefix = enc.encode("flymy-audit-tee-v1:");
  const k1 = b64uDecode(x25519PubB64u);
  const k2 = b64uDecode(ed25519PubB64u);
  const buf = new Uint8Array(prefix.length + k1.length + k2.length);
  buf.set(prefix, 0);
  buf.set(k1, prefix.length);
  buf.set(k2, prefix.length + k1.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  return Array.from(digest)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function gunzipBounded(bytes: Uint8Array, maxBytes = MAX_DECOMPRESSED_BYTES): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream('gzip') is unavailable in this runtime.");
  }
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          throw new Error(`Decompressed report exceeded ${maxBytes} bytes safety cap.`);
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return merged;
}

async function deriveAeadKey(
  sharedBits: ArrayBuffer,
  ephemeralPubRaw: Uint8Array,
  recipientPubRaw: Uint8Array,
  aadDomain: string,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const saltInput = new Uint8Array(ephemeralPubRaw.length + recipientPubRaw.length);
  saltInput.set(ephemeralPubRaw, 0);
  saltInput.set(recipientPubRaw, ephemeralPubRaw.length);
  const salt = await crypto.subtle.digest("SHA-256", saltInput);

  const ikm = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: enc.encode(HKDF_INFO_PREFIX + aadDomain),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    usage,
  );
}

export async function generateBrowserClientKeypair(): Promise<{ privateKey: CryptoKey; publicKeyB64u: string }> {
  const kp = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { privateKey: kp.privateKey, publicKeyB64u: b64uEncode(rawPub) };
}

export async function encryptInputForEnclave(
  payload: Record<string, unknown>,
  teeX25519PubB64u: string,
): Promise<TeeEnvelope> {
  const recipientRaw = b64uDecode(teeX25519PubB64u);
  const recipientPub = await crypto.subtle.importKey("raw", recipientRaw, { name: "X25519" }, false, []);
  const eph = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
  const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));

  const shared = await crypto.subtle.deriveBits({ name: "X25519", public: recipientPub }, eph.privateKey, 256);
  const aesKey = await deriveAeadKey(shared, ephPubRaw, recipientRaw, AAD_CLIENT_INPUT, ["encrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const pt = enc.encode(canonicalJson(payload));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: enc.encode(AAD_CLIENT_INPUT) },
      aesKey,
      pt,
    ),
  );

  return {
    schema: ENVELOPE_SCHEMA,
    alg: "X25519-HKDF-SHA256-AES256GCM",
    aad_domain: AAD_CLIENT_INPUT,
    epk: b64uEncode(ephPubRaw),
    nonce: b64uEncode(nonce),
    ciphertext: b64uEncode(ct),
  };
}

export async function decryptReportInBrowser<T = Record<string, unknown>>(
  envelope: TeeEnvelope,
  clientPrivateKey: CryptoKey,
  clientPublicKeyB64u: string,
): Promise<T> {
  if (envelope.schema !== ENVELOPE_SCHEMA || envelope.aad_domain !== AAD_CLIENT_REPORT) {
    throw new Error("Invalid report envelope schema or AAD domain.");
  }
  const epkRaw = b64uDecode(envelope.epk);
  const nonce = b64uDecode(envelope.nonce);
  const ct = b64uDecode(envelope.ciphertext);
  const epk = await crypto.subtle.importKey("raw", epkRaw, { name: "X25519" }, false, []);

  const shared = await crypto.subtle.deriveBits({ name: "X25519", public: epk }, clientPrivateKey, 256);
  const aesKey = await deriveAeadKey(shared, epkRaw, b64uDecode(clientPublicKeyB64u), AAD_CLIENT_REPORT, ["decrypt"]);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: enc.encode(AAD_CLIENT_REPORT) },
    aesKey,
    ct,
  );
  let ptBytes = new Uint8Array(ptBuf);
  const isGzip =
    envelope.content_encoding === "gzip" ||
    (ptBytes.length >= 2 && ptBytes[0] === 0x1f && ptBytes[1] === 0x8b);
  if (isGzip) {
    ptBytes = await gunzipBounded(ptBytes);
  }
  return JSON.parse(dec.decode(ptBytes)) as T;
}

export async function verifyReceiptEd25519(
  signedReceipt: Record<string, unknown>,
  expectedEd25519PubB64u: string,
): Promise<boolean> {
  const sigBlock = signedReceipt.signature as
    | { alg?: string; signer_pub_b64u?: string; sig_b64u?: string }
    | undefined;
  if (
    !sigBlock ||
    sigBlock.alg !== "Ed25519" ||
    sigBlock.signer_pub_b64u !== expectedEd25519PubB64u ||
    !sigBlock.sig_b64u
  ) {
    return false;
  }
  const pub = await crypto.subtle.importKey(
    "raw",
    b64uDecode(expectedEd25519PubB64u),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const payloadCopy: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(signedReceipt)) {
    if (k !== "signature") payloadCopy[k] = v;
  }
  return crypto.subtle.verify(
    "Ed25519",
    pub,
    b64uDecode(sigBlock.sig_b64u),
    enc.encode(canonicalJson(payloadCopy)),
  );
}
