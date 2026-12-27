"""Behavioral verification for the static `site/try/` Fossils v0.6.1 demo."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from fossils.merkle import parse_inclusion_json, verify_inclusion_proof
from fossils.records import ProofMaterials, compute_proof_id, validate_digest_merkle_v1
from fossils.signing import public_key_fingerprint, verify_signature

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SITE_DIR = _REPO_ROOT / "site"
_TRY_DIR = _SITE_DIR / "try"
_EVIDENCE_DIR = _TRY_DIR / "evidence"
_ARCHIVE_PATH = _TRY_DIR / "fossils-v0.6.1-readme-evidence.tar.gz"

_ORIGINAL_POEM = "Poetry is as useful as a machine."
_EXPECTED_FINGERPRINT = "SHA256:h/U2n91AoXT3fCRRTJm/X+9mC7NyOjgUjepR6BMifx8"
_EXPECTED_ROOT = "3b1ea9410f24d649b4a7741b8ff5ceca052aa705969a194fa8121292c118bfbf"
_EXPECTED_PROOF_ID = "0cf24738cdacbf5500f18fbf0d14087834c527d6e365a2ae6c906c3fbcf2be3f"
_EXPECTED_README_SHA = "e94babbd17009c7aee31f659379ebe3a02971013a9e1a687184a62bfe4a1d5e2"

_TEST_VECTORS = [
    (_ORIGINAL_POEM, "3b1ea9410f24d649b4a7741b8ff5ceca052aa705969a194fa8121292c118bfbf"),
    ("Poetry is as useful as a machine!", "5171135489781425b712b24d6e39fd46ce8e709d4d64853ef22f4ae975154877"),
    ("", "3934dbce58f7b106257a29f6d317dd1906d7e34c33ce1c8cc2181d7a4f3b8b2b"),
    ("诗与机器。", "5551361c85fd265a94b50a98f88502bccee9a581bb09964bc2b5b1659be728ef"),
    ("A\nB", "363e0ee4f2493d7363087abf3a8f13fe59eab30e2c1f85831767c6df40bc3eb7"),
    (f"{_ORIGINAL_POEM} ", "cb65d2855eb0ca98ba7027977b5511107dc999db7fbb8cb9751f766c94478353"),
]


def test_try_evidence_bytes_and_archive_parity() -> None:
    """Static evidence matches v0.6.1 constants and the downloadable archive byte-for-byte."""
    assert (_SITE_DIR / ".nojekyll").is_file()
    assert (_TRY_DIR / ".gitattributes").is_file()

    readme = (_EVIDENCE_DIR / "work" / "README.md").read_bytes()
    digest = (_EVIDENCE_DIR / "proof" / "digest.merkle-v1").read_bytes()
    author_pub = (_EVIDENCE_DIR / "proof" / "author.pub").read_bytes()
    work_sig = (_EVIDENCE_DIR / "proof" / "work.sig").read_bytes()
    signed_ots = (_EVIDENCE_DIR / "proof" / "signed.ots").read_bytes()
    inclusion_raw = (_EVIDENCE_DIR / "proof" / "inclusion.json").read_bytes()

    assert len(readme) == 8660
    assert hashlib.sha256(readme).hexdigest() == _EXPECTED_README_SHA
    assert readme[414:447] == _ORIGINAL_POEM.encode("utf-8")
    assert readme.count(_ORIGINAL_POEM.encode("utf-8")) == 1
    assert validate_digest_merkle_v1(digest) == _EXPECTED_ROOT
    assert public_key_fingerprint(author_pub) == _EXPECTED_FINGERPRINT
    materials = ProofMaterials(
        digest_merkle_v1=digest,
        author_pub=author_pub,
        work_sig=work_sig,
        signed_ots=signed_ots,
    )
    assert compute_proof_id(materials) == _EXPECTED_PROOF_ID

    verify_signature(digest, author_pub, work_sig)
    inclusion = parse_inclusion_json(inclusion_raw, expected_digest=digest)
    entry = inclusion.files[0]
    verify_inclusion_proof(
        entry.path,
        hashlib.sha256(readme).digest(),
        index=entry.index,
        tree_size=inclusion.tree_size,
        audit_path=entry.audit_path,
        expected_root=bytes.fromhex(_EXPECTED_ROOT),
    )

    # Archive extracts work/README.md, proof/*, and VERIFY.md identically at archive root.
    expected_files = sorted(
        p.relative_to(_EVIDENCE_DIR).as_posix() for p in _EVIDENCE_DIR.rglob("*") if p.is_file()
    )
    with tarfile.open(_ARCHIVE_PATH, "r:gz") as tf:
        archive_files = sorted(m.name for m in tf.getmembers() if m.isfile())
        assert archive_files == expected_files
        for rel in expected_files:
            extracted = tf.extractfile(rel)
            assert extracted is not None
            assert extracted.read() == (_EVIDENCE_DIR / rel).read_bytes()


def test_try_page_privacy_and_relative_assets() -> None:
    """Static page uses no third-party assets, no innerHTML, and relative local paths."""
    html = (_TRY_DIR / "index.html").read_text(encoding="utf-8")
    css = (_TRY_DIR / "style.css").read_text(encoding="utf-8")
    js = (_TRY_DIR / "try.js").read_text(encoding="utf-8")

    assert 'href="./style.css"' in html
    assert 'href="./favicon.svg"' in html
    assert (_TRY_DIR / "favicon.svg").is_file()
    assert 'src="./try.js"' in html
    assert 'href="./fossils-v0.6.1-readme-evidence.tar.gz"' in html
    assert 'https://fonts.' not in html and 'https://fonts.' not in css
    assert "innerHTML" not in js
    assert "localStorage" not in js and "sessionStorage" not in js


def test_try_js_vectors_tamper_and_fallback() -> None:
    """Run the actual browser module against all 6 test vectors, tamper cases, and Ed25519 fallback."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")

    script = r"""
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const tryDir = process.argv[1];
const vectors = JSON.parse(process.argv[2]);
const mod = await import(pathToFileURL(path.join(tryDir, "try.js")).href);

const ev = path.join(tryDir, "evidence");
const loadFiles = () => ({
  readme: new Uint8Array(fs.readFileSync(path.join(ev, "work", "README.md"))),
  digest: new Uint8Array(fs.readFileSync(path.join(ev, "proof", "digest.merkle-v1"))),
  authorPub: new Uint8Array(fs.readFileSync(path.join(ev, "proof", "author.pub"))),
  workSig: new Uint8Array(fs.readFileSync(path.join(ev, "proof", "work.sig"))),
  inclusion: new Uint8Array(fs.readFileSync(path.join(ev, "proof", "inclusion.json"))),
  signedOts: new Uint8Array(fs.readFileSync(path.join(ev, "proof", "signed.ots"))),
});

const base = loadFiles();
const ok = await mod.verifyEvidenceBundle(base);
assert.equal(ok.sigState, "ok");
assert.equal(ok.sigLabel, "Verified");
assert.equal(ok.canEdit, true);
assert.equal(ok.sampleError, null);
assert.equal("sides" in ok.inclusion, false);
assert.equal("inclusionSidesBottomUp" in mod, false);
assert.deepEqual(ok.inclusion.siblings.map((s) => s.side), ["R", "L", "L", "R", "R", "R", "R"]);
assert.deepEqual(ok.inclusion.siblings.map((s) => s.siblingCount), [1, 2, 4, 8, 16, 32, 6]);

// 6 deterministic test vectors
for (const [text, expectedRoot] of vectors) {
  const cand = mod.buildCandidateBytes(base.readme, text);
  const res = await mod.computeMerklePath(cand, ok.inclusion.path, ok.inclusion.siblings);
  assert.equal(res.rootHex, expectedRoot, `vector mismatch for ${JSON.stringify(text)}`);
}

// Punctuation toggle and single-byte diff behavior
assert.equal(mod.togglePoemPunctuation("Poetry is as useful as a machine."), "Poetry is as useful as a machine!");
assert.equal(mod.togglePoemPunctuation("Poetry is as useful as a machine!"), "Poetry is as useful as a machine.");
assert.equal(mod.togglePoemPunctuation("Hello  "), "Hello!  ");
assert.equal(mod.togglePoemPunctuation(""), "!");
assert.equal(mod.toggleButtonLabel("Hello  "), "Add !");
assert.equal(mod.toggleButtonLabel("Hello.  "), "Switch . ↔ !");
const swapped = mod.buildCandidateBytes(base.readme, "Poetry is as useful as a machine!");
assert.equal(swapped.length, 8660);
assert.equal(mod.describeSinglePeriodSwap(base.readme, swapped), "1 byte changed · 0x2e → 0x21");

// Tamper 1: corrupted signature
{
  const f = loadFiles();
  f.workSig[80] ^= 0x01;
  const r = await mod.verifyEvidenceBundle(f);
  assert.equal(r.sigState, "error");
  assert.equal(r.sigLabel, "Invalid");
  assert.equal(r.canEdit, false);
}

// Tamper 2: unexpected valid Ed25519 public key
{
  const f = loadFiles();
  const fakeBlob = new Uint8Array(51);
  fakeBlob.set([0,0,0,11, 115,115,104,45,101,100,50,53,53,49,57, 0,0,0,32], 0);
  fakeBlob.fill(0x42, 19);
  f.authorPub = new TextEncoder().encode(`ssh-ed25519 ${Buffer.from(fakeBlob).toString("base64")}\n`);
  const r = await mod.verifyEvidenceBundle(f);
  assert.equal(r.sigState, "error");
  assert.equal(r.sigLabel, "Unexpected key");
  assert.equal(r.canEdit, false);
}

// Tamper 3: corrupted sibling hash in inclusion.json
{
  const f = loadFiles();
  const inc = JSON.parse(new TextDecoder().decode(f.inclusion));
  inc.files[0].audit_path[0] = "0".repeat(64);
  f.inclusion = new TextEncoder().encode(JSON.stringify(inc));
  const r = await mod.verifyEvidenceBundle(f);
  assert.equal(r.sigState, "ok");
  assert.ok(r.sampleError);
  assert.equal(r.canEdit, false);
}

// Tamper 4: corrupted README.md
{
  const f = loadFiles();
  f.readme[446] = 0x21;
  const r = await mod.verifyEvidenceBundle(f);
  assert.equal(r.sigState, "ok");
  assert.ok(r.sampleError);
  assert.equal(r.canEdit, false);
}

// Tamper 5: corrupted signed.ots
{
  const f = loadFiles();
  f.signedOts[f.signedOts.length - 1] ^= 0xff;
  const r = await mod.verifyEvidenceBundle(f);
  assert.equal(r.sigState, "ok");
  assert.equal(r.proofIdMatches, false);
  assert.ok(r.sampleError);
  assert.equal(r.canEdit, false);
}

// Tamper 6: malformed digest.merkle-v1
{
  const f = loadFiles();
  f.digest = new TextEncoder().encode("not-a-valid-digest\n");
  const r = await mod.verifyEvidenceBundle(f);
  assert.equal(r.digest, null);
  assert.equal(r.sigReason, "");
  assert.match(r.sampleError, /^Invalid digest\.merkle-v1:/);
  assert.equal(r.canEdit, false);
}

// Fallback: browser without Web Crypto Ed25519
{
  const f = loadFiles();
  const subtleNoEd25519 = {
    digest: (...args) => globalThis.crypto.subtle.digest(...args),
    importKey: async () => {
      const err = new Error("Ed25519 not supported");
      err.name = "NotSupportedError";
      throw err;
    },
    verify: async () => {
      const err = new Error("Ed25519 not supported");
      err.name = "NotSupportedError";
      throw err;
    },
  };
  const r = await mod.verifyEvidenceBundle(f, subtleNoEd25519);
  assert.equal(r.sigState, "muted");
  assert.equal(r.sigLabel, "Unsupported");
  assert.equal(r.canEdit, true);
  assert.equal(r.sampleError, null);
}
"""
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script, str(_TRY_DIR), json.dumps(_TEST_VECTORS)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"node verification failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
