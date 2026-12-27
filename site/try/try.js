/* Fossils · Try it — fixed v0.6.1 browser verifier (zero third-party dependencies). */

export const SAMPLE = Object.freeze({
  version: "v0.6.1",
  commit: "960c131f92a05468de949dc8bc14ab8d29a30e92",
  path: "README.md",
  readmeLength: 8660,
  readmeSha256: "e94babbd17009c7aee31f659379ebe3a02971013a9e1a687184a62bfe4a1d5e2",
  poemStart: 414,
  poemEnd: 447,
  periodOffset: 446,
  originalPoem: "Poetry is as useful as a machine.",
  treeSize: 70,
  leafIndex: 6,
  namespace: "fossils-v2",
  inclusionFormat: "fossils-inclusion-v2",
  expectedFingerprint: "SHA256:h/U2n91AoXT3fCRRTJm/X+9mC7NyOjgUjepR6BMifx8",
  expectedRootHex: "3b1ea9410f24d649b4a7741b8ff5ceca052aa705969a194fa8121292c118bfbf",
  expectedProofId: "0cf24738cdacbf5500f18fbf0d14087834c527d6e365a2ae6c906c3fbcf2be3f",
});

const ED25519_BLOB_PREFIX = new Uint8Array([
  0x00, 0x00, 0x00, 0x0b,
  0x73, 0x73, 0x68, 0x2d, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39,
  0x00, 0x00, 0x00, 0x20,
]);

const OTS_V1_SHA256_PREFIX = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00,
  0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94, 0x01,
  0x08,
]);

const SSHSIG_MAGIC = new Uint8Array([0x53, 0x53, 0x48, 0x53, 0x49, 0x47]);
const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8", { fatal: true });
const ASCII_DEC = new TextDecoder("ascii", { fatal: true });

export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || !/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error("Expected 64-character lowercase hex digest");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function decodeBase64Strict(text) {
  if (typeof text !== "string" || text.length === 0 || text.length % 4 !== 0) {
    throw new Error("Malformed base64 length");
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
    throw new Error("Malformed base64 characters");
  }
  const bin = atob(text);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  if (encodeBase64(bytes) !== text) {
    throw new Error("Non-canonical base64 encoding");
  }
  return bytes;
}

export function encodeBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export async function sha256(bytes, subtle = globalThis.crypto?.subtle) {
  if (!subtle) throw new Error("Web Crypto SubtleCrypto is unavailable");
  const digest = await subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export async function sha512(bytes, subtle = globalThis.crypto?.subtle) {
  if (!subtle) throw new Error("Web Crypto SubtleCrypto is unavailable");
  const digest = await subtle.digest("SHA-512", bytes);
  return new Uint8Array(digest);
}

export function parseDigestFile(digestBytes) {
  let text;
  try {
    text = ASCII_DEC.decode(digestBytes);
  } catch {
    throw new Error("digest.merkle-v1 contains non-ASCII bytes");
  }
  if (!/^merkle-v1:[A-Za-z0-9+/]{43}=\n$/.test(text)) {
    throw new Error("Invalid digest.merkle-v1 format (expected merkle-v1:<base64>\\n)");
  }
  const b64 = text.slice("merkle-v1:".length, -1);
  const rootBytes = decodeBase64Strict(b64);
  if (rootBytes.length !== 32) {
    throw new Error("Decoded Merkle root is not 32 bytes");
  }
  return {
    digestLine: text.slice(0, -1),
    rootBytes,
    rootHex: bytesToHex(rootBytes),
  };
}

export async function parsePublicKey(authorPubBytes, subtle = globalThis.crypto?.subtle) {
  let text;
  try {
    text = ASCII_DEC.decode(authorPubBytes);
  } catch {
    throw new Error("author.pub contains non-ASCII bytes");
  }
  const match = /^ssh-ed25519 ([A-Za-z0-9+/]+=*)\n$/.exec(text);
  if (!match) {
    throw new Error("author.pub must be a strictly normalized ssh-ed25519 line");
  }
  const keyBlob = decodeBase64Strict(match[1]);
  if (keyBlob.length !== ED25519_BLOB_PREFIX.length + 32) {
    throw new Error("Invalid ssh-ed25519 public key blob length");
  }
  if (!bytesEqual(keyBlob.subarray(0, ED25519_BLOB_PREFIX.length), ED25519_BLOB_PREFIX)) {
    throw new Error("Invalid ssh-ed25519 public key wire header");
  }
  const rawPubKey = keyBlob.subarray(ED25519_BLOB_PREFIX.length);
  const fpDigest = await sha256(keyBlob, subtle);
  const fingerprint = `SHA256:${encodeBase64(fpDigest).replace(/=+$/, "")}`;
  return {
    text: text.slice(0, -1),
    keyBlob,
    rawPubKey,
    fingerprint,
  };
}

function readU32(bytes, state) {
  if (state.offset + 4 > bytes.length) {
    throw new Error("Truncated SSH wire uint32");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset + state.offset, 4);
  state.offset += 4;
  return view.getUint32(0, false);
}

function readSshString(bytes, state) {
  const len = readU32(bytes, state);
  if (state.offset + len > bytes.length) {
    throw new Error("Truncated SSH wire string");
  }
  const slice = bytes.subarray(state.offset, state.offset + len);
  state.offset += len;
  return slice;
}

function writeSshString(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

export function parseSshSig(workSigBytes) {
  let text;
  try {
    text = ASCII_DEC.decode(workSigBytes);
  } catch {
    throw new Error("work.sig contains non-ASCII bytes");
  }
  const normalized = text.replace(/\r\n/g, "\n").trim();
  const lines = normalized.split("\n");
  if (
    lines.length < 3 ||
    lines[0] !== "-----BEGIN SSH SIGNATURE-----" ||
    lines[lines.length - 1] !== "-----END SSH SIGNATURE-----"
  ) {
    throw new Error("Invalid SSH signature armor");
  }
  const body = lines.slice(1, -1).join("");
  const blob = decodeBase64Strict(body);
  if (blob.length < 10 || !bytesEqual(blob.subarray(0, 6), SSHSIG_MAGIC)) {
    throw new Error("Invalid SSHSIG magic header");
  }
  const state = { offset: 6 };
  const version = readU32(blob, state);
  if (version !== 1) {
    throw new Error(`Unsupported SSHSIG version ${version}`);
  }
  const publicKeyBlob = readSshString(blob, state);
  const namespace = UTF8_DEC.decode(readSshString(blob, state));
  const reserved = readSshString(blob, state);
  const hashAlgorithm = ASCII_DEC.decode(readSshString(blob, state));
  const signatureBlob = readSshString(blob, state);
  if (state.offset !== blob.length) {
    throw new Error("Unexpected trailing bytes in SSHSIG blob");
  }
  if (reserved.length !== 0) {
    throw new Error("Unexpected non-empty SSHSIG reserved field");
  }
  if (hashAlgorithm !== "sha512" && hashAlgorithm !== "sha256") {
    throw new Error(`Unsupported SSHSIG hash algorithm: ${hashAlgorithm}`);
  }

  const sigState = { offset: 0 };
  const sigType = ASCII_DEC.decode(readSshString(signatureBlob, sigState));
  const rawSignature = readSshString(signatureBlob, sigState);
  if (sigState.offset !== signatureBlob.length) {
    throw new Error("Unexpected trailing bytes in inner SSH signature");
  }
  if (sigType !== "ssh-ed25519" || rawSignature.length !== 64) {
    throw new Error("Expected 64-byte ssh-ed25519 signature");
  }

  return {
    version,
    publicKeyBlob,
    namespace,
    hashAlgorithm,
    rawSignature,
  };
}

export async function verifySshSignature(
  digestBytes,
  parsedPubKey,
  workSigBytes,
  expectedNamespace = SAMPLE.namespace,
  subtle = globalThis.crypto?.subtle,
) {
  let parsedSig;
  try {
    parsedSig = parseSshSig(workSigBytes);
  } catch (err) {
    return { status: "invalid", reason: err.message };
  }

  if (parsedSig.namespace !== expectedNamespace) {
    return {
      status: "invalid",
      reason: `Unexpected SSHSIG namespace "${parsedSig.namespace}"`,
    };
  }
  if (!bytesEqual(parsedSig.publicKeyBlob, parsedPubKey.keyBlob)) {
    return {
      status: "invalid",
      reason: "Embedded SSHSIG public key does not match author.pub",
    };
  }
  if (!subtle) {
    return { status: "unsupported", reason: "Web Crypto SubtleCrypto is unavailable", parsedSig };
  }

  const msgHash =
    parsedSig.hashAlgorithm === "sha512"
      ? await sha512(digestBytes, subtle)
      : await sha256(digestBytes, subtle);

  const signedPayload = concatBytes(
    SSHSIG_MAGIC,
    writeSshString(UTF8_ENC.encode(parsedSig.namespace)),
    writeSshString(new Uint8Array(0)),
    writeSshString(UTF8_ENC.encode(parsedSig.hashAlgorithm)),
    writeSshString(msgHash),
  );

  let cryptoKey;
  try {
    cryptoKey = await subtle.importKey(
      "raw",
      parsedPubKey.rawPubKey,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch (err) {
    if (err && (err.name === "NotSupportedError" || err.name === "TypeError")) {
      return {
        status: "unsupported",
        reason: "This browser does not support Web Crypto Ed25519 verification",
        parsedSig,
      };
    }
    return { status: "invalid", reason: `Unable to import Ed25519 key: ${err.message}` };
  }

  try {
    const ok = await subtle.verify(
      { name: "Ed25519" },
      cryptoKey,
      parsedSig.rawSignature,
      signedPayload,
    );
    return ok
      ? { status: "verified", parsedSig }
      : { status: "invalid", reason: "Ed25519 signature verification failed", parsedSig };
  } catch (err) {
    if (err && err.name === "NotSupportedError") {
      return {
        status: "unsupported",
        reason: "This browser does not support Web Crypto Ed25519 verification",
        parsedSig,
      };
    }
    return { status: "invalid", reason: `Ed25519 verification error: ${err.message}` };
  }
}

export async function computeProofId(
  digestBytes,
  authorPubBytes,
  workSigBytes,
  signedOtsBytes,
  subtle = globalThis.crypto?.subtle,
) {
  const frame = (b) => concatBytes(UTF8_ENC.encode(String(b.length)), new Uint8Array([0x00]), b);
  const payload = concatBytes(
    UTF8_ENC.encode("fossils-proof-v2\n"),
    frame(digestBytes),
    frame(authorPubBytes),
    frame(workSigBytes),
    frame(signedOtsBytes),
  );
  return bytesToHex(await sha256(payload, subtle));
}

export function validateOtsHeader(otsBytes) {
  if (otsBytes.length < OTS_V1_SHA256_PREFIX.length) {
    return false;
  }
  return bytesEqual(otsBytes.subarray(0, OTS_V1_SHA256_PREFIX.length), OTS_V1_SHA256_PREFIX);
}

function largestPow2LessThan(n) {
  let p = 1;
  while (p * 2 < n) p *= 2;
  return p;
}

export function inclusionMetaBottomUp(index, treeSize) {
  if (!Number.isInteger(treeSize) || treeSize <= 0 || !Number.isInteger(index) || index < 0 || index >= treeSize) {
    throw new Error(`Invalid leaf index ${index} for tree_size ${treeSize}`);
  }
  const topDown = [];
  let lo = 0;
  let hi = treeSize;
  while (hi - lo > 1) {
    const k = largestPow2LessThan(hi - lo);
    if (index < lo + k) {
      topDown.push({
        side: "R",
        siblingCount: hi - (lo + k),
        combinedCount: hi - lo,
      });
      hi = lo + k;
    } else {
      topDown.push({
        side: "L",
        siblingCount: k,
        combinedCount: hi - lo,
      });
      lo = lo + k;
    }
  }
  return topDown.reverse();
}

export function parseInclusionJson(inclusionBytes, expectedDigestLine) {
  let data;
  try {
    data = JSON.parse(UTF8_DEC.decode(inclusionBytes));
  } catch {
    throw new Error("inclusion.json is not valid UTF-8 JSON");
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("inclusion.json root must be an object");
  }
  if (data.format !== SAMPLE.inclusionFormat) {
    throw new Error(`Unexpected inclusion format: ${data.format}`);
  }
  if (data.digest !== expectedDigestLine) {
    throw new Error("inclusion.json digest does not match digest.merkle-v1");
  }
  if (data.tree_size !== SAMPLE.treeSize) {
    throw new Error(`Unexpected tree_size: ${data.tree_size}`);
  }
  if (!Array.isArray(data.files) || data.files.length !== 1) {
    throw new Error("inclusion.json must contain exactly one disclosed file");
  }
  const entry = data.files[0];
  if (!entry || entry.path !== SAMPLE.path || entry.index !== SAMPLE.leafIndex) {
    throw new Error("inclusion.json entry does not match README.md at index 6");
  }
  const stepMeta = inclusionMetaBottomUp(entry.index, data.tree_size);
  if (!Array.isArray(entry.audit_path) || entry.audit_path.length !== stepMeta.length) {
    throw new Error(`Expected ${stepMeta.length} audit_path sibling hashes`);
  }
  const siblings = entry.audit_path.map((hex, i) => ({
    hex,
    bytes: hexToBytes(hex),
    side: stepMeta[i].side,
    siblingCount: stepMeta[i].siblingCount,
    combinedCount: stepMeta[i].combinedCount,
  }));
  return {
    treeSize: data.tree_size,
    path: entry.path,
    index: entry.index,
    siblings,
  };
}

export function countSubsequence(haystack, needle) {
  if (needle.length === 0 || needle.length > haystack.length) return 0;
  let count = 0;
  for (let i = 0; i <= haystack.length - needle.length; i += 1) {
    let match = true;
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) {
        match = false;
        break;
      }
    }
    if (match) count += 1;
  }
  return count;
}

export function buildCandidateBytes(originalReadmeBytes, editorText) {
  const editedBytes = UTF8_ENC.encode(editorText);
  return concatBytes(
    originalReadmeBytes.subarray(0, SAMPLE.poemStart),
    editedBytes,
    originalReadmeBytes.subarray(SAMPLE.poemEnd),
  );
}

export async function computeMerklePath(
  candidateBytes,
  filePath,
  siblings,
  subtle = globalThis.crypto?.subtle,
) {
  const fileHash = await sha256(candidateBytes, subtle);
  const pathBytes = UTF8_ENC.encode(filePath);
  let node = await sha256(concatBytes(new Uint8Array([0x00]), fileHash, pathBytes), subtle);
  const leafHash = node;
  const steps = [];

  for (let i = 0; i < siblings.length; i += 1) {
    const sibling = siblings[i];
    const side = sibling.side;
    const combined =
      side === "L"
        ? concatBytes(new Uint8Array([0x01]), sibling.bytes, node)
        : concatBytes(new Uint8Array([0x01]), node, sibling.bytes);
    node = await sha256(combined, subtle);
    steps.push({
      level: i + 1,
      side,
      siblingHex: sibling.hex,
      siblingCount: sibling.siblingCount ?? 0,
      combinedCount: sibling.combinedCount ?? 0,
      nodeBytes: node,
      nodeHex: bytesToHex(node),
    });
  }

  return {
    byteLength: candidateBytes.length,
    fileHashBytes: fileHash,
    fileHashHex: bytesToHex(fileHash),
    leafHashBytes: leafHash,
    leafHashHex: bytesToHex(leafHash),
    steps,
    rootBytes: node,
    rootHex: bytesToHex(node),
  };
}

export function togglePoemPunctuation(value) {
  const match = /^([\s\S]*?)(\s*)$/.exec(value);
  const core = match ? match[1] : value;
  const ws = match ? match[2] : "";
  if (core.endsWith(".")) {
    return `${core.slice(0, -1)}!${ws}`;
  }
  if (core.endsWith("!")) {
    return `${core.slice(0, -1)}.${ws}`;
  }
  return `${core}!${ws}`;
}

export function toggleButtonLabel(value) {
  const match = /^([\s\S]*?)(\s*)$/.exec(value);
  const core = match ? match[1] : value;
  return core.endsWith(".") || core.endsWith("!") ? "Switch . ↔ !" : "Add !";
}

export function describeSinglePeriodSwap(originalBytes, candidateBytes) {
  if (candidateBytes.length !== originalBytes.length) return null;
  let diffIndex = -1;
  for (let i = 0; i < originalBytes.length; i += 1) {
    if (originalBytes[i] !== candidateBytes[i]) {
      if (diffIndex !== -1) return null;
      diffIndex = i;
    }
  }
  if (diffIndex === SAMPLE.periodOffset && originalBytes[diffIndex] === 0x2e && candidateBytes[diffIndex] === 0x21) {
    return "1 byte changed · 0x2e → 0x21";
  }
  return null;
}

export async function verifyEvidenceBundle(files, subtle = globalThis.crypto?.subtle) {
  const result = {
    digest: null,
    pubKey: null,
    sigState: "error",
    sigLabel: "Sample error",
    sigReason: "",
    proofId: null,
    proofIdMatches: false,
    otsHeaderValid: false,
    inclusion: null,
    originalPath: null,
    readmeValid: false,
    sampleError: null,
    canEdit: false,
  };

  try {
    result.digest = parseDigestFile(files.digest);
  } catch (err) {
    result.sampleError = `Invalid digest.merkle-v1: ${err.message}`;
    return result;
  }

  try {
    result.pubKey = await parsePublicKey(files.authorPub, subtle);
  } catch (err) {
    result.sigState = "error";
    result.sigLabel = "Invalid";
    result.sigReason = err.message;
    result.sampleError = `Invalid author.pub: ${err.message}`;
    return result;
  }

  const fingerprintMatches = result.pubKey.fingerprint === SAMPLE.expectedFingerprint;
  const sigCheck = await verifySshSignature(
    files.digest,
    result.pubKey,
    files.workSig,
    SAMPLE.namespace,
    subtle,
  );

  if (!fingerprintMatches) {
    result.sigState = "error";
    result.sigLabel = "Unexpected key";
    result.sigReason = `Public key fingerprint ${result.pubKey.fingerprint} does not match expected v0.6.1 signer.`;
  } else if (sigCheck.status === "verified") {
    result.sigState = "ok";
    result.sigLabel = "Verified";
  } else if (sigCheck.status === "unsupported") {
    result.sigState = "muted";
    result.sigLabel = "Unsupported";
    result.sigReason = sigCheck.reason;
  } else {
    result.sigState = "error";
    result.sigLabel = "Invalid";
    result.sigReason = sigCheck.reason;
  }

  try {
    result.otsHeaderValid = validateOtsHeader(files.signedOts);
    result.proofId = await computeProofId(
      files.digest,
      files.authorPub,
      files.workSig,
      files.signedOts,
      subtle,
    );
    result.proofIdMatches = result.otsHeaderValid && result.proofId === SAMPLE.expectedProofId;
  } catch (err) {
    result.proofIdMatches = false;
    result.sampleError = `Failed to verify Proof ID: ${err.message}`;
  }

  try {
    result.inclusion = parseInclusionJson(files.inclusion, result.digest.digestLine);
  } catch (err) {
    result.sampleError = result.sampleError || `Invalid inclusion.json: ${err.message}`;
  }

  if (result.digest.rootHex !== SAMPLE.expectedRootHex) {
    result.sampleError = result.sampleError || "Signed digest root does not match expected v0.6.1 root.";
  }

  if (!result.proofIdMatches && !result.sampleError) {
    result.sampleError = !result.otsHeaderValid
      ? "signed.ots does not have a valid OpenTimestamps v1 header."
      : "Proof ID does not match the v0.6.1 evidence bundle.";
  }

  if (result.inclusion && !result.sampleError) {
    const poemBytes = UTF8_ENC.encode(SAMPLE.originalPoem);
    const readmeSha = bytesToHex(await sha256(files.readme, subtle));
    const exactSpan =
      files.readme.length === SAMPLE.readmeLength &&
      bytesEqual(files.readme.subarray(SAMPLE.poemStart, SAMPLE.poemEnd), poemBytes);
    const uniquePoem = countSubsequence(files.readme, poemBytes) === 1;

    if (readmeSha !== SAMPLE.readmeSha256 || !exactSpan || !uniquePoem) {
      result.sampleError = "Original README.md failed byte or poem-span integrity check.";
    } else {
      const origPath = await computeMerklePath(
        files.readme,
        result.inclusion.path,
        result.inclusion.siblings,
        subtle,
      );
      result.originalPath = origPath;
      if (!bytesEqual(origPath.rootBytes, result.digest.rootBytes)) {
        result.sampleError = "Original README.md does not match the signed Merkle root.";
      } else {
        result.readmeValid = true;
      }
    }
  }

  if (result.sigState === "error") {
    result.canEdit = false;
  } else if (result.sampleError) {
    result.canEdit = false;
  } else {
    result.canEdit = true;
  }

  return result;
}

/* -------------------- Browser UI controller -------------------- */

function setStatusPill(el, state, text) {
  el.dataset.state = state;
  el.textContent = text;
}

function autoSizeTextarea(textarea) {
  textarea.style.height = "auto";
  textarea.style.height = `${textarea.scrollHeight}px`;
}

function formatBytes(n) {
  return `${n.toLocaleString("en-US")} bytes`;
}

function shortHash(hex) {
  return `${hex.slice(0, 8)}…`;
}

async function fetchBytes(url) {
  const res = await fetch(url, { cache: "no-cache" });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} loading ${url}`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

function setupCopyButtons() {
  const copyTimers = new WeakMap();

  document.addEventListener("click", async (event) => {
    const btn = event.target instanceof HTMLElement
      ? event.target.closest(".copy-btn, .node-chip[data-copy-value]")
      : null;
    if (!(btn instanceof HTMLButtonElement)) return;

    let text = btn.dataset.copyValue ?? "";
    if (!text && btn.dataset.copyTarget) {
      const target = document.getElementById(btn.dataset.copyTarget);
      text = target ? target.textContent ?? "" : "";
    }
    if (!text || text === "—") return;

    const hashSpan = btn.classList.contains("node-chip") ? btn.querySelector(".node-hash") : null;
    const labelTarget = hashSpan || btn;
    if (labelTarget.dataset.origLabel === undefined) {
      labelTarget.dataset.origLabel = labelTarget.textContent ?? "";
    }
    const existingTimer = copyTimers.get(labelTarget);
    if (existingTimer !== undefined) {
      window.clearTimeout(existingTimer);
    }
    try {
      await navigator.clipboard.writeText(text);
      labelTarget.textContent = "Copied";
    } catch {
      labelTarget.textContent = "Failed";
    }
    const pendingTimer = copyTimers.get(labelTarget);
    if (pendingTimer !== undefined) {
      window.clearTimeout(pendingTimer);
    }
    const timer = window.setTimeout(() => {
      copyTimers.delete(labelTarget);
      if (labelTarget.textContent === "Copied" || labelTarget.textContent === "Failed") {
        labelTarget.textContent = labelTarget.dataset.origLabel ?? "";
      }
    }, 900);
    copyTimers.set(labelTarget, timer);
  });
}

function createHashNodeButton({ className, state, tagText, metaText, fullHex, ariaLabel }) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = `node-chip ${className}`;
  if (state) btn.dataset.state = state;
  btn.dataset.copyValue = fullHex;
  btn.title = `${fullHex} (click to copy)`;
  btn.setAttribute("aria-label", ariaLabel);

  const left = document.createElement("span");
  left.className = "node-tag";
  left.textContent = tagText;
  btn.appendChild(left);

  if (metaText) {
    const meta = document.createElement("span");
    meta.className = "node-meta";
    meta.textContent = metaText;
    btn.appendChild(meta);
  }

  const hash = document.createElement("code");
  hash.className = "node-hash";
  hash.textContent = shortHash(fullHex);
  btn.appendChild(hash);

  return btn;
}

function renderMerkleDiagram(container, currentPath, originalPath, signedRootBytes) {
  container.textContent = "";
  const matches = bytesEqual(currentPath.rootBytes, signedRootBytes);
  const activeState = matches ? "ok" : "mismatch";
  container.dataset.state = activeState;

  // Row 0: README.md leaf at the top of the spine
  const leafRow = document.createElement("div");
  leafRow.className = "spine-row";

  const leafLeft = document.createElement("div");
  leafLeft.className = "spine-slot-left";
  const leafCenter = document.createElement("div");
  leafCenter.className = "spine-slot-center";
  const leafRight = document.createElement("div");
  leafRight.className = "spine-slot-right";

  const leafChanged = originalPath ? currentPath.leafHashHex !== originalPath.leafHashHex : !matches;
  leafCenter.appendChild(
    createHashNodeButton({
      className: "active-node",
      state: leafChanged ? "mismatch" : "ok",
      tagText: "README.md",
      metaText: "leaf",
      fullHex: currentPath.leafHashHex,
      ariaLabel: `Copy README.md leaf hash ${currentPath.leafHashHex}`,
    }),
  );

  leafRow.append(leafLeft, leafCenter, leafRight);
  container.appendChild(leafRow);

  // Rows 1..7: Bottom-up Merkle levels drawn top-down from README.md to Root
  const total = currentPath.steps.length;
  for (let i = 0; i < total; i += 1) {
    const step = currentPath.steps[i];
    const origStep = originalPath ? originalPath.steps[i] : null;
    const changed = origStep ? step.nodeHex !== origStep.nodeHex : !matches;
    const isRoot = i === total - 1;

    const row = document.createElement("div");
    row.className = "spine-row";

    const slotLeft = document.createElement("div");
    slotLeft.className = "spine-slot-left";
    const slotCenter = document.createElement("div");
    slotCenter.className = "spine-slot-center";
    const slotRight = document.createElement("div");
    slotRight.className = "spine-slot-right";

    const hiddenLabel = step.siblingCount === 1 ? "1 hidden" : `${step.siblingCount} hidden`;
    const sibBtn = createHashNodeButton({
      className: "sibling-node",
      tagText: `${step.side} · ${hiddenLabel}`,
      fullHex: step.siblingHex,
      ariaLabel: `Copy fixed level ${step.level} ${step.side === "L" ? "left" : "right"} sibling hash covering ${hiddenLabel} files`,
    });

    const arm = document.createElement("span");
    arm.className = "branch-arm";
    arm.setAttribute("aria-hidden", "true");

    if (step.side === "L") {
      slotLeft.append(sibBtn, arm);
    } else {
      slotRight.append(arm, sibBtn);
    }

    slotCenter.appendChild(
      createHashNodeButton({
        className: "active-node",
        state: changed ? "mismatch" : "ok",
        tagText: isRoot ? "Root (L7)" : `L${step.level}`,
        metaText: `${step.combinedCount} files`,
        fullHex: step.nodeHex,
        ariaLabel: `Copy ${isRoot ? "computed Merkle root" : `level ${step.level} hash`} ${step.nodeHex}`,
      }),
    );

    row.append(slotLeft, slotCenter, slotRight);
    container.appendChild(row);
  }
}

function renderMerklePathTable(tbody, currentPath, originalPath, signedRootBytes) {
  tbody.textContent = "";
  const totalSteps = currentPath.steps.length;

  for (let i = 0; i < totalSteps; i += 1) {
    const step = currentPath.steps[i];
    const origStep = originalPath ? originalPath.steps[i] : null;
    const changed = origStep ? step.nodeHex !== origStep.nodeHex : false;
    const isRoot = i === totalSteps - 1;
    const rootMatches = isRoot && bytesEqual(step.nodeBytes, signedRootBytes);

    const tr = document.createElement("tr");

    const tdStep = document.createElement("td");
    tdStep.dataset.label = "Step";
    const badge = document.createElement("span");
    badge.className = "step-badge";
    badge.textContent = isRoot ? `L${step.level} · root` : `L${step.level}`;
    tdStep.appendChild(badge);

    const tdSib = document.createElement("td");
    tdSib.dataset.label = "Fixed sibling";
    const sibWrap = document.createElement("div");
    sibWrap.className = "hash-cell";
    const sideTag = document.createElement("span");
    sideTag.className = "side-tag";
    sideTag.textContent = `${step.side}·${step.siblingCount}`;
    sideTag.title = `${step.side === "L" ? "Left" : "Right"} sibling covering ${step.siblingCount} private file(s)`;
    const sibCode = document.createElement("code");
    sibCode.className = "hash sibling-hash";
    sibCode.textContent = step.siblingHex;
    const sibCopy = document.createElement("button");
    sibCopy.type = "button";
    sibCopy.className = "copy-btn";
    sibCopy.textContent = "Copy";
    sibCopy.dataset.copyValue = step.siblingHex;
    sibCopy.setAttribute("aria-label", `Copy level ${step.level} sibling hash`);
    sibWrap.append(sideTag, sibCode, sibCopy);
    tdSib.appendChild(sibWrap);

    const tdNode = document.createElement("td");
    tdNode.dataset.label = "Recomputed node";
    const nodeWrap = document.createElement("div");
    nodeWrap.className = "hash-cell";
    const nodeCode = document.createElement("code");
    nodeCode.className = "hash node-hash-full";
    nodeCode.dataset.changed = changed ? "true" : "false";
    nodeCode.textContent = step.nodeHex;
    const nodeCopy = document.createElement("button");
    nodeCopy.type = "button";
    nodeCopy.className = "copy-btn";
    nodeCopy.textContent = "Copy";
    nodeCopy.dataset.copyValue = step.nodeHex;
    nodeCopy.setAttribute("aria-label", `Copy level ${step.level} recomputed hash`);
    nodeWrap.append(nodeCode, nodeCopy);
    tdNode.appendChild(nodeWrap);

    const tdStatus = document.createElement("td");
    tdStatus.dataset.label = "Status";
    const statusSpan = document.createElement("span");
    statusSpan.className = "path-status";
    if (isRoot) {
      statusSpan.dataset.state = rootMatches ? "ok" : "mismatch";
      statusSpan.textContent = rootMatches ? "✓ Matches" : "✕ Mismatch";
    } else if (changed) {
      statusSpan.dataset.state = "mismatch";
      statusSpan.textContent = "Changed";
    } else {
      statusSpan.dataset.state = "ok";
      statusSpan.textContent = "Original";
    }
    tdStatus.appendChild(statusSpan);

    tr.append(tdStep, tdSib, tdNode, tdStatus);
    tbody.appendChild(tr);
  }
}

async function initPage() {
  const editor = document.getElementById("poem-editor");
  const attribution = document.getElementById("poem-attribution");
  const toggleBtn = document.getElementById("toggle-punct");
  const restoreBtn = document.getElementById("restore-btn");
  const byteMeta = document.getElementById("byte-meta");
  const byteDiff = document.getElementById("byte-diff");
  const sigStatus = document.getElementById("sig-status");
  const btcStatus = document.getElementById("btc-status");
  const incStatus = document.getElementById("inc-status");
  const statusSummary = document.getElementById("status-summary");
  const merkleDiagram = document.getElementById("merkle-diagram");
  const rootJunction = document.getElementById("root-junction");
  const junctionLabel = document.getElementById("junction-label");
  const proofAnchor = document.getElementById("proof-anchor");
  const anchorSigLine = document.getElementById("anchor-sig-line");
  const signedRootEl = document.getElementById("signed-root");
  const computedRootEl = document.getElementById("computed-root");
  const merkleSizeEl = document.getElementById("merkle-size");
  const origFileShaEl = document.getElementById("orig-file-sha");
  const currFileShaEl = document.getElementById("curr-file-sha");
  const currLeafHashEl = document.getElementById("curr-leaf-hash");
  const merklePathBody = document.getElementById("merkle-path-body");
  const sigPubkeyEl = document.getElementById("sig-pubkey");
  const sigActualFpEl = document.getElementById("sig-actual-fp");
  const sigDigestTextEl = document.getElementById("sig-digest-text");
  const otsProofIdEl = document.getElementById("ots-proof-id");

  if (!editor) return;
  setupCopyButtons();
  editor.value = SAMPLE.originalPoem;
  autoSizeTextarea(editor);

  let files;
  try {
    const [readme, digest, authorPub, workSig, inclusion, signedOts] = await Promise.all([
      fetchBytes("./evidence/work/README.md"),
      fetchBytes("./evidence/proof/digest.merkle-v1"),
      fetchBytes("./evidence/proof/author.pub"),
      fetchBytes("./evidence/proof/work.sig"),
      fetchBytes("./evidence/proof/inclusion.json"),
      fetchBytes("./evidence/proof/signed.ots"),
    ]);
    files = { readme, digest, authorPub, workSig, inclusion, signedOts };
  } catch (err) {
    setStatusPill(sigStatus, "error", "✕ Unavailable");
    if (btcStatus) setStatusPill(btcStatus, "error", "✕ Unavailable");
    setStatusPill(incStatus, "error", "✕ Sample error");
    rootJunction.dataset.state = "error";
    junctionLabel.textContent = "✕ Evidence unavailable";
    statusSummary.dataset.state = "error";
    statusSummary.textContent = `Could not load v0.6.1 evidence files (${err.message}). Download and independent verification links remain below.`;
    return;
  }

  const check = await verifyEvidenceBundle(files);

  if (check.digest) {
    signedRootEl.textContent = check.digest.rootHex;
    sigDigestTextEl.textContent = check.digest.digestLine;
  }
  if (check.pubKey) {
    sigPubkeyEl.textContent = check.pubKey.text;
    sigActualFpEl.textContent = check.pubKey.fingerprint;
  }
  if (check.proofId) {
    otsProofIdEl.textContent = check.proofId;
  }

  const sigIcon = check.sigState === "ok" ? "✓" : check.sigState === "muted" ? "−" : "✕";
  setStatusPill(sigStatus, check.sigState, `${sigIcon} ${check.sigLabel}`);

  if (anchorSigLine) {
    anchorSigLine.className = "mono";
    if (check.sigState === "ok" && check.pubKey) {
      anchorSigLine.classList.add("anchor-sig-ok");
      anchorSigLine.textContent = `✓ Verified · ${check.pubKey.fingerprint}`;
    } else if (check.sigState === "muted") {
      anchorSigLine.classList.add("muted");
      anchorSigLine.textContent = `− Ed25519 unsupported in this browser (${check.pubKey?.fingerprint ?? "unknown"})`;
    } else {
      anchorSigLine.classList.add("anchor-sig-err");
      anchorSigLine.textContent = `✕ ${check.sigLabel}`;
    }
  }

  if (btcStatus) {
    if (check.proofIdMatches) {
      setStatusPill(btcStatus, "muted", "Block 981672 · verify separately");
    } else if (check.sigState === "error") {
      setStatusPill(btcStatus, "muted", "− Not verified");
    } else {
      setStatusPill(btcStatus, "error", "✕ Proof ID mismatch");
    }
  }

  if (check.sigState === "error" && check.sigReason) {
    setStatusPill(incStatus, "muted", "− Not verified");
    merkleDiagram.dataset.state = "muted";
    rootJunction.dataset.state = "muted";
    if (proofAnchor) proofAnchor.dataset.state = "error";
    junctionLabel.textContent = "− Link to Proof 0cf24738… not verified";
    computedRootEl.dataset.state = "muted";
    computedRootEl.textContent = "—";
    statusSummary.dataset.state = "error";
    statusSummary.textContent = `${check.sigLabel}: ${check.sigReason} Inclusion check paused.`;
    return;
  }

  if (check.sampleError || !check.canEdit || !check.originalPath) {
    setStatusPill(incStatus, "error", "✕ Sample error");
    merkleDiagram.dataset.state = "error";
    rootJunction.dataset.state = "error";
    if (proofAnchor) proofAnchor.dataset.state = "error";
    junctionLabel.textContent = "✕ Proof bundle self-check failed";
    computedRootEl.dataset.state = "error";
    computedRootEl.textContent = check.originalPath ? check.originalPath.rootHex : "—";
    statusSummary.dataset.state = "error";
    statusSummary.textContent = `${check.sampleError || "Original sample self-check failed."} Editing is paused; download and independent verification links remain below.`;
    return;
  }

  origFileShaEl.textContent = check.originalPath.fileHashHex;

  let isComposing = false;
  let computeSeq = 0;

  function syncEditorChrome(value) {
    autoSizeTextarea(editor);
    const isOriginal = value === SAMPLE.originalPoem;
    const isExclamation = value === `${SAMPLE.originalPoem.slice(0, -1)}!`;
    if (isOriginal) {
      attribution.textContent = "— Frank O’Hara, 1950";
    } else if (isExclamation) {
      attribution.textContent = "— What O’Hara actually wrote, not what v0.6.1 signed";
    } else {
      attribution.textContent = "— Not Frank O’Hara, and not v0.6.1";
    }
    attribution.dataset.edited = isOriginal ? "false" : "true";
    toggleBtn.textContent = toggleButtonLabel(value);
    restoreBtn.disabled = isOriginal;
  }

  function applyComputedPath(pathResult, candidateBytes) {
    const matches = bytesEqual(pathResult.rootBytes, check.digest.rootBytes);
    byteMeta.textContent = formatBytes(candidateBytes.length);

    const swapText = describeSinglePeriodSwap(files.readme, candidateBytes);
    if (swapText) {
      byteDiff.textContent = swapText;
      byteDiff.hidden = false;
    } else {
      byteDiff.textContent = "";
      byteDiff.hidden = true;
    }

    computedRootEl.textContent = pathResult.rootHex;
    computedRootEl.dataset.state = matches ? "ok" : "mismatch";

    merkleSizeEl.textContent =
      candidateBytes.length === SAMPLE.readmeLength
        ? formatBytes(candidateBytes.length)
        : `${formatBytes(candidateBytes.length)} (original: ${formatBytes(SAMPLE.readmeLength)})`;
    currFileShaEl.textContent = pathResult.fileHashHex;
    currLeafHashEl.textContent = pathResult.leafHashHex;

    renderMerkleDiagram(merkleDiagram, pathResult, check.originalPath, check.digest.rootBytes);
    renderMerklePathTable(merklePathBody, pathResult, check.originalPath, check.digest.rootBytes);

    const proofShort = shortHash(SAMPLE.expectedProofId);
    if (matches) {
      setStatusPill(incStatus, "ok", "✓ Matches");
      rootJunction.dataset.state = "ok";
      if (proofAnchor) proofAnchor.dataset.state = "ok";
      junctionLabel.textContent = `✓ Matches digest.merkle-v1 — covered by Proof ${proofShort}`;
      if (check.sigState === "muted") {
        statusSummary.dataset.state = "muted";
        statusSummary.textContent =
          "Merkle root matches the signed digest; Ed25519 signature verification is unsupported in this browser.";
      } else {
        statusSummary.dataset.state = "ok";
        statusSummary.textContent = "This file matches the signed snapshot.";
      }
    } else {
      setStatusPill(incStatus, "mismatch", "✕ Mismatch");
      rootJunction.dataset.state = "mismatch";
      if (proofAnchor) proofAnchor.dataset.state = "mismatch";
      junctionLabel.textContent = `✕ ${shortHash(pathResult.rootHex)} ≠ ${shortHash(check.digest.rootHex)} — not covered by Proof ${proofShort}`;
      if (check.sigState === "muted") {
        statusSummary.dataset.state = "mismatch";
        statusSummary.textContent =
          "This edit changes the Merkle root. Ed25519 signature verification is unsupported in this browser; verify independently below.";
      } else {
        statusSummary.dataset.state = "mismatch";
        statusSummary.textContent =
          "The signature and Bitcoin receipt are unchanged. This edit changes the Merkle root.";
      }
    }
  }

  async function scheduleRecompute() {
    const seq = ++computeSeq;
    const value = editor.value;
    syncEditorChrome(value);

    // Clear stale match/mismatch state before async hashing completes.
    setStatusPill(incStatus, "pending", "… Computing…");
    merkleDiagram.dataset.state = "pending";
    rootJunction.dataset.state = "pending";
    if (proofAnchor) proofAnchor.dataset.state = "pending";
    junctionLabel.textContent = "Computing…";
    computedRootEl.dataset.state = "pending";
    statusSummary.dataset.state = "muted";
    statusSummary.textContent = "Computing Merkle root…";

    const candidateBytes = buildCandidateBytes(files.readme, value);
    let pathResult;
    try {
      pathResult = await computeMerklePath(
        candidateBytes,
        check.inclusion.path,
        check.inclusion.siblings,
      );
    } catch (err) {
      if (seq !== computeSeq) return;
      setStatusPill(incStatus, "error", "✕ Error");
      merkleDiagram.dataset.state = "error";
      rootJunction.dataset.state = "error";
      if (proofAnchor) proofAnchor.dataset.state = "error";
      junctionLabel.textContent = "✕ Merkle computation failed";
      computedRootEl.dataset.state = "error";
      computedRootEl.textContent = "—";
      statusSummary.dataset.state = "error";
      statusSummary.textContent = `Merkle computation failed: ${err instanceof Error ? err.message : String(err)}`;
      return;
    }

    if (seq !== computeSeq) return;
    applyComputedPath(pathResult, candidateBytes);
  }

  editor.disabled = false;
  toggleBtn.disabled = false;
  syncEditorChrome(editor.value);
  applyComputedPath(check.originalPath, files.readme);

  editor.addEventListener("compositionstart", () => {
    isComposing = true;
  });

  editor.addEventListener("compositionend", () => {
    isComposing = false;
    void scheduleRecompute();
  });

  editor.addEventListener("input", () => {
    syncEditorChrome(editor.value);
    if (!isComposing) {
      void scheduleRecompute();
    }
  });

  toggleBtn.addEventListener("click", () => {
    isComposing = false;
    editor.value = togglePoemPunctuation(editor.value);
    void scheduleRecompute();
  });

  restoreBtn.addEventListener("click", () => {
    isComposing = false;
    editor.value = SAMPLE.originalPoem;
    void scheduleRecompute();
  });

  window.addEventListener("resize", () => autoSizeTextarea(editor));
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => void initPage());
  } else {
    void initPage();
  }
}
