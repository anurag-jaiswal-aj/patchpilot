import { verifyAsync } from "@noble/ed25519";

const OPTIONAL_REPRO_KEYS: ReadonlySet<string> = new Set([
  "deps_installed",
  "deps_skipped",
  "deps_binary_only",
  "language",
  "fs_isolated",
  "isolation_mode",
  "regression_command",
  "regression_passed",
  "verified_test_count",
]);

const EXCLUDED_TOP_KEYS: ReadonlySet<string> = new Set(["bundle_sha256", "signature"]);

export type JsonAstNode =
  | { kind: "null"; start: number; end: number }
  | { kind: "boolean"; value: boolean; start: number; end: number }
  | { kind: "number"; raw: string; start: number; end: number }
  | { kind: "string"; value: string; start: number; end: number }
  | { kind: "array"; items: JsonAstNode[]; start: number; end: number }
  | {
      kind: "object";
      entries: Array<{ key: string; value: JsonAstNode }>;
      start: number;
      end: number;
    };

class JsonParser {
  private readonly text: string;
  private pos = 0;

  constructor(text: string) {
    this.text = text;
  }

  parse(): JsonAstNode {
    this.skipWhitespace();
    const node = this.parseValue();
    this.skipWhitespace();
    if (this.pos !== this.text.length) {
      throw new Error(`Unexpected trailing character at offset ${this.pos}`);
    }
    return node;
  }

  private skipWhitespace(): void {
    while (this.pos < this.text.length) {
      const ch = this.text.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos++;
      } else {
        break;
      }
    }
  }

  private parseValue(): JsonAstNode {
    if (this.pos >= this.text.length) {
      throw new Error("Unexpected end of JSON input");
    }
    const ch = this.text[this.pos];
    if (ch === "{") return this.parseObject();
    if (ch === "[") return this.parseArray();
    if (ch === '"') return this.parseStringNode();
    if (ch === "t") return this.parseLiteral("true", true);
    if (ch === "f") return this.parseLiteral("false", false);
    if (ch === "n") return this.parseNull();
    if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
      return this.parseNumber();
    }
    throw new Error(`Unexpected token '${ch ?? ""}' at offset ${this.pos}`);
  }

  private parseNull(): JsonAstNode {
    const start = this.pos;
    if (this.text.slice(this.pos, this.pos + 4) !== "null") {
      throw new Error(`Invalid literal at offset ${start}`);
    }
    this.pos += 4;
    return { kind: "null", start, end: this.pos };
  }

  private parseLiteral(literal: string, value: boolean): JsonAstNode {
    const start = this.pos;
    if (this.text.slice(this.pos, this.pos + literal.length) !== literal) {
      throw new Error(`Invalid literal at offset ${start}`);
    }
    this.pos += literal.length;
    return { kind: "boolean", value, start, end: this.pos };
  }

  private parseNumber(): JsonAstNode {
    const start = this.pos;
    const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(
      this.text.slice(start)
    );
    if (!match) {
      throw new Error(`Invalid number at offset ${start}`);
    }
    const raw = match[0];
    this.pos += raw.length;
    return { kind: "number", raw, start, end: this.pos };
  }

  private parseStringRaw(): { value: string; start: number; end: number } {
    const start = this.pos;
    if (this.text[this.pos] !== '"') {
      throw new Error(`Expected '"' at offset ${start}`);
    }
    this.pos++;
    let out = "";
    while (this.pos < this.text.length) {
      const ch = this.text[this.pos];
      if (ch === '"') {
        this.pos++;
        return { value: out, start, end: this.pos };
      }
      if (ch === "\\") {
        this.pos++;
        const esc = this.text[this.pos];
        if (esc === undefined) {
          throw new Error("Unterminated escape sequence");
        }
        this.pos++;
        switch (esc) {
          case '"':
          case "\\":
          case "/":
            out += esc;
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = this.text.slice(this.pos, this.pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new Error(`Invalid \\u escape at offset ${this.pos}`);
            }
            out += String.fromCharCode(Number.parseInt(hex, 16));
            this.pos += 4;
            break;
          }
          default:
            throw new Error(`Invalid JSON escape '\\${esc}' at offset ${this.pos - 1}`);
        }
        continue;
      }
      const code = this.text.charCodeAt(this.pos);
      if (code < 0x20) {
        throw new Error(`Unescaped control character in string at offset ${this.pos}`);
      }
      out += ch ?? "";
      this.pos++;
    }
    throw new Error(`Unterminated string starting at offset ${start}`);
  }

  private parseStringNode(): JsonAstNode {
    const parsed = this.parseStringRaw();
    return { kind: "string", value: parsed.value, start: parsed.start, end: parsed.end };
  }

  private parseArray(): JsonAstNode {
    const start = this.pos;
    this.pos++; // skip '['
    this.skipWhitespace();
    const items: JsonAstNode[] = [];
    if (this.text[this.pos] === "]") {
      this.pos++;
      return { kind: "array", items, start, end: this.pos };
    }
    while (true) {
      this.skipWhitespace();
      items.push(this.parseValue());
      this.skipWhitespace();
      const next = this.text[this.pos];
      if (next === "]") {
        this.pos++;
        return { kind: "array", items, start, end: this.pos };
      }
      if (next !== ",") {
        throw new Error(`Expected ',' or ']' in array at offset ${this.pos}`);
      }
      this.pos++;
    }
  }

  private parseObject(): JsonAstNode {
    const start = this.pos;
    this.pos++; // skip '{'
    this.skipWhitespace();
    const entries: Array<{ key: string; value: JsonAstNode }> = [];
    if (this.text[this.pos] === "}") {
      this.pos++;
      return { kind: "object", entries, start, end: this.pos };
    }
    while (true) {
      this.skipWhitespace();
      const key = this.parseStringRaw().value;
      this.skipWhitespace();
      if (this.text[this.pos] !== ":") {
        throw new Error(`Expected ':' after key "${key}" at offset ${this.pos}`);
      }
      this.pos++;
      this.skipWhitespace();
      const value = this.parseValue();
      entries.push({ key, value });
      this.skipWhitespace();
      const next = this.text[this.pos];
      if (next === "}") {
        this.pos++;
        return { kind: "object", entries, start, end: this.pos };
      }
      if (next !== ",") {
        throw new Error(`Expected ',' or '}' in object at offset ${this.pos}`);
      }
      this.pos++;
    }
  }
}

export function parseJsonAst(text: string): JsonAstNode {
  return new JsonParser(text).parse();
}

function getObjectEntry(node: JsonAstNode, key: string): JsonAstNode | undefined {
  if (node.kind !== "object") return undefined;
  for (let i = node.entries.length - 1; i >= 0; i--) {
    const entry = node.entries[i];
    if (entry && entry.key === key) {
      return entry.value;
    }
  }
  return undefined;
}

function compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const cpA = a.codePointAt(i) ?? 0;
    const cpB = b.codePointAt(j) ?? 0;
    if (cpA !== cpB) {
      return cpA < cpB ? -1 : 1;
    }
    i += cpA > 0xffff ? 2 : 1;
    j += cpB > 0xffff ? 2 : 1;
  }
  if (i === a.length && j === b.length) return 0;
  return i === a.length ? -1 : 1;
}

function escapePythonAsciiString(str: string): string {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x08) {
      out += "\\b";
    } else if (code === 0x0c) {
      out += "\\f";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code < 0x20 || code >= 0x7f) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += str[i] ?? "";
    }
  }
  out += '"';
  return out;
}

function formatAstPretty(node: JsonAstNode, indent = 2, depth = 0): string {
  switch (node.kind) {
    case "null":
      return "null";
    case "boolean":
      return node.value ? "true" : "false";
    case "number":
      return node.raw;
    case "string":
      return JSON.stringify(node.value);
    case "array": {
      if (node.items.length === 0) return "[]";
      const pad = " ".repeat((depth + 1) * indent);
      const closePad = " ".repeat(depth * indent);
      const parts = node.items.map((item) => `${pad}${formatAstPretty(item, indent, depth + 1)}`);
      return `[\n${parts.join(",\n")}\n${closePad}]`;
    }
    case "object": {
      if (node.entries.length === 0) return "{}";
      const pad = " ".repeat((depth + 1) * indent);
      const closePad = " ".repeat(depth * indent);
      const dedup = new Map<string, JsonAstNode>();
      for (const entry of node.entries) {
        dedup.set(entry.key, entry.value);
      }
      const parts = Array.from(dedup.entries()).map(
        ([key, value]) =>
          `${pad}${JSON.stringify(key)}: ${formatAstPretty(value, indent, depth + 1)}`
      );
      return `{\n${parts.join(",\n")}\n${closePad}}`;
    }
  }
}

export function extractRunProofBundleJson(runDetailResponseText: string): string | null {
  try {
    const root = parseJsonAst(runDetailResponseText);
    const runNode = getObjectEntry(root, "run");
    if (!runNode) return null;
    const bundleNode = getObjectEntry(runNode, "proof_bundle_json");
    if (!bundleNode || bundleNode.kind !== "object") return null;
    return formatAstPretty(bundleNode, 2);
  } catch {
    return null;
  }
}

function serializeCanonicalPythonJson(node: JsonAstNode): string {
  switch (node.kind) {
    case "null":
      return "null";
    case "boolean":
      return node.value ? "true" : "false";
    case "number":
      return node.raw;
    case "string":
      return escapePythonAsciiString(node.value);
    case "array":
      return `[${node.items.map((item) => serializeCanonicalPythonJson(item)).join(",")}]`;
    case "object": {
      const dedup = new Map<string, JsonAstNode>();
      for (const entry of node.entries) {
        dedup.set(entry.key, entry.value);
      }
      const keys = Array.from(dedup.keys()).sort(compareCodePoints);
      const parts: string[] = [];
      for (const key of keys) {
        const value = dedup.get(key);
        if (!value) continue;
        parts.push(
          `${escapePythonAsciiString(key)}:${serializeCanonicalPythonJson(value)}`
        );
      }
      return `{${parts.join(",")}}`;
    }
  }
}

function stripBundleHashAndNullOptionals(root: JsonAstNode): JsonAstNode {
  if (root.kind !== "object") {
    throw new Error("ProofBundle root must be a JSON object");
  }
  const filteredEntries: Array<{ key: string; value: JsonAstNode }> = [];
  for (const entry of root.entries) {
    if (EXCLUDED_TOP_KEYS.has(entry.key)) {
      continue;
    }
    if (entry.key === "reproduction" && entry.value.kind === "object") {
      const cleanedReproEntries = entry.value.entries.filter(
        (reproEntry) =>
          !(OPTIONAL_REPRO_KEYS.has(reproEntry.key) && reproEntry.value.kind === "null")
      );
      filteredEntries.push({
        key: "reproduction",
        value: {
          kind: "object",
          entries: cleanedReproEntries,
          start: entry.value.start,
          end: entry.value.end,
        },
      });
      continue;
    }
    filteredEntries.push(entry);
  }
  return {
    kind: "object",
    entries: filteredEntries,
    start: root.start,
    end: root.end,
  };
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  const out = new Uint8Array(digest);
  let hex = "";
  for (const byte of out) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function decodeBase64Bytes(input: string): Uint8Array {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new Error("Empty base64 string");
  }
  let normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new Error("Invalid base64 length");
  }
  if (mod === 2) normalized += "==";
  if (mod === 3) normalized += "=";
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    throw new Error("Invalid base64 characters");
  }
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function publicKeyId(rawPubKeyBytes: Uint8Array): Promise<string> {
  const hex = await sha256Hex(rawPubKeyBytes);
  return hex.slice(0, 12);
}

export interface ParsedSignatureMeta {
  algorithm: string | null;
  keyId: string | null;
  publicKey: string | null;
  signature: string | null;
  signedAt: string | null;
}

export interface VerificationCheckItem {
  label: string;
  ok: boolean;
  detail: string;
}

export type VerifyVerdict =
  | "VALID"
  | "INVALID"
  | "UNSIGNED"
  | "UNTRUSTED_KEY"
  | "PARSE_ERROR";

export interface VerifyReport {
  verdict: VerifyVerdict;
  valid: boolean;
  usedEmbeddedKey: boolean;
  hashMatches: boolean;
  signatureValid: boolean | null;
  declaredSha256: string | null;
  computedSha256: string | null;
  canonicalJson: string | null;
  canonicalByteLength: number | null;
  computedKeyId: string | null;
  signatureMeta: ParsedSignatureMeta | null;
  pinnedPublicKey: string | null;
  summary: string;
  checks: VerificationCheckItem[];
}

export interface VerifyOptions {
  pinnedPublicKeyB64: string;
  allowEmbeddedKey: boolean;
}

function readStringField(obj: JsonAstNode | undefined, key: string): string | null {
  if (!obj) return null;
  const val = getObjectEntry(obj, key);
  return val && val.kind === "string" ? val.value : null;
}

export async function verifyProofBundleClient(
  rawJson: string,
  options: VerifyOptions
): Promise<VerifyReport> {
  const trimmed = rawJson.trim();
  if (trimmed.length === 0) {
    return {
      verdict: "PARSE_ERROR",
      valid: false,
      usedEmbeddedKey: false,
      hashMatches: false,
      signatureValid: null,
      declaredSha256: null,
      computedSha256: null,
      canonicalJson: null,
      canonicalByteLength: null,
      computedKeyId: null,
      signatureMeta: null,
      pinnedPublicKey: options.pinnedPublicKeyB64.trim() || null,
      summary: "Paste or select a ProofBundle JSON payload to begin verification.",
      checks: [],
    };
  }

  let root: JsonAstNode;
  try {
    root = parseJsonAst(trimmed);
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : "Invalid JSON";
    return {
      verdict: "PARSE_ERROR",
      valid: false,
      usedEmbeddedKey: false,
      hashMatches: false,
      signatureValid: null,
      declaredSha256: null,
      computedSha256: null,
      canonicalJson: null,
      canonicalByteLength: null,
      computedKeyId: null,
      signatureMeta: null,
      pinnedPublicKey: options.pinnedPublicKeyB64.trim() || null,
      summary: `JSON parse failed: ${message}`,
      checks: [{ label: "JSON syntax", ok: false, detail: message }],
    };
  }

  if (root.kind !== "object") {
    return {
      verdict: "PARSE_ERROR",
      valid: false,
      usedEmbeddedKey: false,
      hashMatches: false,
      signatureValid: null,
      declaredSha256: null,
      computedSha256: null,
      canonicalJson: null,
      canonicalByteLength: null,
      computedKeyId: null,
      signatureMeta: null,
      pinnedPublicKey: options.pinnedPublicKeyB64.trim() || null,
      summary: "ProofBundle root must be a JSON object.",
      checks: [{ label: "JSON schema", ok: false, detail: "Root node is not an object" }],
    };
  }

  const declaredSha256 = readStringField(root, "bundle_sha256");
  const stripped = stripBundleHashAndNullOptionals(root);
  const canonicalJson = serializeCanonicalPythonJson(stripped);
  const canonicalBytes = new TextEncoder().encode(canonicalJson);
  const computedSha256 = await sha256Hex(canonicalBytes);
  const hashMatches = declaredSha256 !== null && declaredSha256 === computedSha256;

  const sigNode = getObjectEntry(root, "signature");
  const signatureMeta: ParsedSignatureMeta | null =
    sigNode && sigNode.kind === "object"
      ? {
          algorithm: readStringField(sigNode, "algorithm"),
          keyId: readStringField(sigNode, "key_id"),
          publicKey: readStringField(sigNode, "public_key"),
          signature: readStringField(sigNode, "signature"),
          signedAt: readStringField(sigNode, "signed_at"),
        }
      : null;

  const checks: VerificationCheckItem[] = [
    {
      label: "Canonical SHA-256 digest",
      ok: hashMatches,
      detail: hashMatches
        ? `Matches ${computedSha256}`
        : declaredSha256 === null
          ? "Missing bundle_sha256 field"
          : `Mismatch: computed ${computedSha256.slice(0, 16)}... vs declared ${declaredSha256.slice(0, 16)}...`,
    },
  ];

  if (!signatureMeta) {
    checks.push({
      label: "Ed25519 signature block",
      ok: false,
      detail: "No signature block present (unsigned legacy or local dry run)",
    });
    return {
      verdict: "UNSIGNED",
      valid: false,
      usedEmbeddedKey: false,
      hashMatches,
      signatureValid: null,
      declaredSha256,
      computedSha256,
      canonicalJson,
      canonicalByteLength: canonicalBytes.byteLength,
      computedKeyId: null,
      signatureMeta: null,
      pinnedPublicKey: options.pinnedPublicKeyB64.trim() || null,
      summary: hashMatches
        ? "Canonical SHA-256 matches content, but bundle carries no Ed25519 signature."
        : "Bundle is unsigned AND canonical SHA-256 does not match bundle_sha256.",
      checks,
    };
  }

  const algOk = signatureMeta.algorithm === "ed25519";
  checks.push({
    label: "Signature algorithm",
    ok: algOk,
    detail: signatureMeta.algorithm ?? "missing",
  });

  const pinned = options.pinnedPublicKeyB64.trim();
  let verifyKeyB64 = pinned;
  let usedEmbeddedKey = false;

  if (pinned.length === 0) {
    if (!options.allowEmbeddedKey) {
      checks.push({
        label: "Trusted public key pinning",
        ok: false,
        detail:
          "Refusing embedded-only key by default. Provide a pinned Base64 Ed25519 key or enable the untrusted self-check toggle.",
      });
      return {
        verdict: hashMatches ? "UNTRUSTED_KEY" : "INVALID",
        valid: false,
        usedEmbeddedKey: false,
        hashMatches,
        signatureValid: null,
        declaredSha256,
        computedSha256,
        canonicalJson,
        canonicalByteLength: canonicalBytes.byteLength,
        computedKeyId: null,
        signatureMeta,
        pinnedPublicKey: null,
        summary:
          "Blocked: bundle embeds a public key, but zero-trust mode requires a pinned key from GET /api/public-key or CI secrets.",
        checks,
      };
    }
    verifyKeyB64 = signatureMeta.publicKey?.trim() ?? "";
    usedEmbeddedKey = true;
    checks.push({
      label: "Trusted public key pinning",
      ok: true,
      detail: "UNTRUSTED DEBUG MODE: verifying using bundle's own embedded public_key",
    });
  } else {
    const embeddedMatchesPinned =
      signatureMeta.publicKey !== null &&
      signatureMeta.publicKey.trim() === pinned;
    checks.push({
      label: "Trusted public key pinning",
      ok: signatureMeta.publicKey === null || embeddedMatchesPinned,
      detail:
        signatureMeta.publicKey === null
          ? "Using pinned public key (bundle omits embedded key)"
          : embeddedMatchesPinned
            ? "Embedded public_key matches pinned key"
            : "Embedded public_key differs from pinned key — verifying strictly against pinned key",
    });
  }

  let rawKeyBytes: Uint8Array;
  try {
    rawKeyBytes = decodeBase64Bytes(verifyKeyB64);
    if (rawKeyBytes.byteLength !== 32) {
      throw new Error(`Expected 32 raw Ed25519 bytes, got ${rawKeyBytes.byteLength}`);
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : "Invalid public key";
    checks.push({ label: "Ed25519 public key decode", ok: false, detail: msg });
    return {
      verdict: "INVALID",
      valid: false,
      usedEmbeddedKey,
      hashMatches,
      signatureValid: false,
      declaredSha256,
      computedSha256,
      canonicalJson,
      canonicalByteLength: canonicalBytes.byteLength,
      computedKeyId: null,
      signatureMeta,
      pinnedPublicKey: pinned || null,
      summary: `Invalid Ed25519 public key: ${msg}`,
      checks,
    };
  }

  const computedKeyId = await publicKeyId(rawKeyBytes);
  if (signatureMeta.keyId && signatureMeta.keyId !== computedKeyId) {
    checks.push({
      label: "Key ID fingerprint",
      ok: false,
      detail: `Declared key_id ${signatureMeta.keyId} != SHA-256[:12] ${computedKeyId}`,
    });
  } else {
    checks.push({
      label: "Key ID fingerprint",
      ok: true,
      detail: `SHA-256[:12] = ${computedKeyId}`,
    });
  }

  let sigBytes: Uint8Array;
  try {
    sigBytes = decodeBase64Bytes(signatureMeta.signature ?? "");
    if (sigBytes.byteLength !== 64) {
      throw new Error(`Expected 64 raw signature bytes, got ${sigBytes.byteLength}`);
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : "Invalid signature";
    checks.push({ label: "Ed25519 signature verification", ok: false, detail: msg });
    return {
      verdict: "INVALID",
      valid: false,
      usedEmbeddedKey,
      hashMatches,
      signatureValid: false,
      declaredSha256,
      computedSha256,
      canonicalJson,
      canonicalByteLength: canonicalBytes.byteLength,
      computedKeyId,
      signatureMeta,
      pinnedPublicKey: pinned || null,
      summary: `Malformed Ed25519 signature: ${msg}`,
      checks,
    };
  }

  let sigMatchesComputed = false;
  let sigMatchesDeclared = false;
  if (algOk) {
    sigMatchesComputed = await verifyAsync(
      sigBytes,
      new TextEncoder().encode(computedSha256),
      rawKeyBytes
    );
    if (!sigMatchesComputed && declaredSha256 && declaredSha256 !== computedSha256) {
      sigMatchesDeclared = await verifyAsync(
        sigBytes,
        new TextEncoder().encode(declaredSha256),
        rawKeyBytes
      );
    }
  }

  const signatureValid = algOk && sigMatchesComputed;
  checks.push({
    label: "Ed25519 cryptographic signature",
    ok: signatureValid,
    detail: signatureValid
      ? `Verified over computed SHA-256 UTF-8 digest bytes (key ${computedKeyId})`
      : sigMatchesDeclared
        ? "Signature only matches stale bundle_sha256 — payload content was modified after signing!"
        : "Signature verification FAILED against computed canonical SHA-256",
  });

  const valid =
    hashMatches &&
    signatureValid &&
    (!signatureMeta.keyId || signatureMeta.keyId === computedKeyId);

  let summary = "";
  if (valid && usedEmbeddedKey) {
    summary =
      `Content intact and self-consistent under embedded key ${computedKeyId} (UNTRUSTED — pin server key to verify provenance).`;
  } else if (valid) {
    summary = `VALID CRYPTOGRAPHIC PROOF — canonical SHA-256 and Ed25519 signature verified against pinned key ${computedKeyId}.`;
  } else if (!hashMatches && sigMatchesDeclared) {
    summary =
      "INVALID SIGNATURE — payload was tampered after signing (computed canonical SHA-256 diverges from signed bundle_sha256).";
  } else if (!hashMatches) {
    summary =
      "INVALID — canonical SHA-256 mismatch and Ed25519 verification failed.";
  } else {
    summary =
      "INVALID SIGNATURE — Ed25519 signature does not verify under the active public key.";
  }

  return {
    verdict: valid ? "VALID" : "INVALID",
    valid,
    usedEmbeddedKey,
    hashMatches,
    signatureValid,
    declaredSha256,
    computedSha256,
    canonicalJson,
    canonicalByteLength: canonicalBytes.byteLength,
    computedKeyId,
    signatureMeta,
    pinnedPublicKey: pinned || null,
    summary,
    checks,
  };
}

export function tamperOneByte(rawJson: string): {
  tamperedJson: string;
  description: string;
} {
  const root = parseJsonAst(rawJson);
  const verNode = getObjectEntry(root, "verification");
  if (verNode && verNode.kind === "object") {
    const diffShaNode = getObjectEntry(verNode, "diff_sha256");
    if (diffShaNode && diffShaNode.kind === "string" && diffShaNode.value.length > 0) {
      const original = diffShaNode.value;
      const last = original.slice(-1);
      const flipped = last === "a" ? "b" : "a";
      const mutated = original.slice(0, -1) + flipped;
      const tamperedJson =
        rawJson.slice(0, diffShaNode.start) +
        JSON.stringify(mutated) +
        rawJson.slice(diffShaNode.end);
      return {
        tamperedJson,
        description: `Flipped 1 hex byte in verification.diff_sha256 (...${original.slice(-6)} -> ...${mutated.slice(-6)})`,
      };
    }
    const exitCodeNode = getObjectEntry(verNode, "exit_code");
    if (exitCodeNode && exitCodeNode.kind === "number") {
      const mutated = exitCodeNode.raw === "0" ? "1" : "0";
      const tamperedJson =
        rawJson.slice(0, exitCodeNode.start) +
        mutated +
        rawJson.slice(exitCodeNode.end);
      return {
        tamperedJson,
        description: `Mutated verification.exit_code (${exitCodeNode.raw} -> ${mutated})`,
      };
    }
  }
  const budgetNode = getObjectEntry(root, "budget");
  if (budgetNode && budgetNode.kind === "object") {
    const attemptsNode = getObjectEntry(budgetNode, "patch_attempts");
    if (attemptsNode && attemptsNode.kind === "number") {
      const nextVal = String(Number.parseInt(attemptsNode.raw, 10) + 1);
      const tamperedJson =
        rawJson.slice(0, attemptsNode.start) +
        nextVal +
        rawJson.slice(attemptsNode.end);
      return {
        tamperedJson,
        description: `Mutated budget.patch_attempts (${attemptsNode.raw} -> ${nextVal})`,
      };
    }
  }
  throw new Error("Could not locate a target field to tamper in this JSON");
}

export interface SignedBundlePreset {
  id: string;
  label: string;
  subtitle: string;
  pinnedPublicKey: string;
  rawJson: string;
}

export const OFFLINE_SIGNED_PRESET: SignedBundlePreset = {
  id: "ff539495880d4194839274cd7c277e98",
  label: "ff539495 · anurag-jaiswal-aj/patchpilot-action-demo (Signed)",
  subtitle: "Live PR #1 proof bundle signed by Ed25519 key d84381779560",
  pinnedPublicKey: "A9GEcKOIOGCK5iS/APEVFuavpUb4xTXcgxakW95wuIY=",
  rawJson: `{
  "audit": {
    "skipped": false,
    "approved": true,
    "findings": [
      "Change is limited to condition adjustment, aligning implementation with test expectation for discount at exact threshold",
      "No apparent security issues or secret handling",
      "Potential edge case: discountRate values outside [0,1] could produce negative totals, but this behavior existed prior and is unchanged"
    ],
    "severity": "LOW",
    "skip_reason": null,
    "auditor_model": "openai/gpt-oss-120b",
    "auditor_provider": "groq"
  },
  "budget": {
    "max_steps": 13,
    "steps_used": 7,
    "patch_attempts": 1,
    "elapsed_seconds": 104.329,
    "estimated_cost_usd": 0.000898,
    "total_input_tokens": 4710,
    "total_output_tokens": 743
  },
  "policy": {
    "source": ".patchpilot.yml",
    "risk_level": "LOW",
    "risk_reasons": [],
    "policy_sha256": "c8ceb6681e4645cfeb47cffd14084cbb621f86f789ce2b69158d6e1fec1bdab6"
  },
  "signature": {
    "key_id": "d84381779560",
    "algorithm": "ed25519",
    "signature": "2RFDx+sCu5VZbBFQ9ha5l54XAXyKEAa2hhFFV3LLvTkuKq432nTQpFeX/B/kXepZCUNCgHc5t7ZDwRt/TpZwDQ==",
    "signed_at": "2027-01-01T17:31:15.496614Z",
    "public_key": "A9GEcKOIOGCK5iS/APEVFuavpUb4xTXcgxakW95wuIY="
  },
  "reproduction": {
    "command": [
      "npx",
      "--no-install",
      "vitest",
      "run",
      "ts-demo/tests/discount.test.ts"
    ],
    "language": "node",
    "exit_code": 1,
    "deps_skipped": null,
    "deps_installed": null,
    "isolation_mode": "linux_netns",
    "deps_binary_only": null,
    "network_disabled": true,
    "sandbox_provider": "ci_runner",
    "matched_exception": true,
    "flaky_checks_passed": 2
  },
  "verification": {
    "command": [
      "npx",
      "--no-install",
      "vitest",
      "run",
      "ts-demo/tests/discount.test.ts"
    ],
    "exit_code": 0,
    "diff_sha256": "13d6e80abb859ea0b016ffc2c11d5ac22d91dd73e6b915fb522ab676ec734ef5",
    "lines_added": 1,
    "files_touched": [
      "ts-demo/src/discount.ts"
    ],
    "lines_deleted": 1
  },
  "bundle_sha256": "88d3c8c909d3db6a47ea3122dbfcc5f11cbd88977799e280493d36498f2c3f61",
  "bundle_version": "1.0"
}`,
};
