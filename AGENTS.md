# Fossils Engineering Guidelines

Core philosophy: **readable, intuitive code first** (Ponytail / minimalist simplicity—no clever contortions, no speculative abstractions), and **Lazy, Not Sloppy** (zero third-party runtime dependencies, strict trust and data-safety boundaries).

## Ponytail Style & PR Scope Rules (Read First)

Before writing code, verify that your change stays strictly inside these boundaries:

- **One PR, one tightly scoped fix.** Do not bundle refactors, new features, or speculative cleanups into a bugfix.
- **No unsolicited architecture.** Never invent new wire/envelope protocols, new CLI flags, new Git config keys, new production modules, JSON sidecar state files, or "legacy migration" layers without an explicit design decision.
- **Smallest clear diff wins.** Prefer deleting or simplifying code over adding layers. Do not build a 200-line generic framework for 1–3 local call sites; fix it inline in ~15–30 readable lines.
- **Proportional tests.** A 20–50 line fix should usually need 1–2 focused behavioral regression tests (reusing `tests/conftest.py`), not 200–450 lines of boilerplate, fake binary generators, or new test files.
- **Human-readable Git state.** Keep Git refs, directories, and CLI instructions readable (e.g. `refs/fossils/remote/work`, never opaque 64-character hashed ref paths).

## Hard Rules (Learned From Real Failures & Author Code Taste)

1. **Never trust the host Git environment.**
   - Do not rely on global `user.name`/`user.email`, global `.gitignore`, or SHA-1-only object IDs.
   - Use Git plumbing (`hash-object`, `mktree`, `commit-tree`) for outer/public repos instead of `checkout` + `git add -A`.
   - Always pass `--no-overwrite-ignore` on worktree `checkout` / `merge`.
   - Check `git remote get-url --push` when writing; reject split fetch/push URLs for sync; redact URL credentials in logs and errors.

2. **Verify the real invariant at consumption time, not a proxy.**
   - Fast-forward ancestry does NOT prove G-Set monotonicity: verify no old proofs were dropped.
   - `ls-remote` OID does NOT equal what a subsequent `fetch` downloaded: read the fetched ref.
   - A branch OID read before `git bundle create` may move during bundling: verify `bundle_list_heads`.
   - A folder name (`proofs/h1/<H>/<proof-id>`) does NOT prove content integrity: recompute `digest.h1` and `proof-id`.
   - Cache health means every reachable object exists (`cat-file --batch-check`), not just the root commit.

3. **Keep exception boundaries sharp.**
   - Never let broad `except FossilsError` swallow `ConflictError` into a success/deferred status.
   - Catch `OSError` at the CLI boundary so bad paths/permissions print `error: ...` instead of tracebacks.
   - Isolate single corrupted pending entries so one bad item never blocks healthy ones.

4. **No "helpful" fallbacks or cross-process cleanup.**
   - Never delete another process's temp directories (`.tmp-*`).
   - Prefer atomic `os.replace` over multi-step `rmdir` + per-file fallback moves.
   - On a dirty unborn repo, skip checkout without creating `refs/heads/<workBranch>` (otherwise Git stages everything as deleted).

5. **Delete dead paths immediately after refactoring.**
   - Do not keep production helpers that are only called by tests (enforced by `tests/unit/test_guardrails.py`).
   - Share a single implementation for repeated boundary checks (`.part` numbering, proof verification, pending listing).

6. **Batch external subprocesses instead of looping per file.**
   - Use single-process `git cat-file --batch` for hashing/extracting trees, `lru_cache` for repeated key fingerprints, and a rebuildable bare cache repo (`outer_cache.git`) for incremental outer sync.

7. **No thin wrapper / twin-variant functions (Author Code Taste).**
   - Keep one clear, single-purpose function per operation instead of splitting it into nested wrapper pairs (`foo` wrapping `foo_with_extra`) just to shave a single negligible call or avoid unpacking.
   - A function should return what its name promises; do not piggyback unrelated side-outputs onto a validator or hasher just to reuse an internal list once elsewhere. Clear provenance and direct call chains beat micro-optimizations.

8. **Never weaken fail-closed invariants for convenience.**
   - Do not silently skip untrusted, malformed, or unexpected records/proofs just to make a command succeed. When an invariant is violated, fail loudly with the proper error type.
   - Do not invent new product semantics (e.g., soft key-rotation skipping) inside a bugfix without an explicit design change.

9. **Verify completely before overwriting durable state; fail non-destructively.**
   - Never overwrite an existing valid local file or state (e.g., pending `signed.ots`) based only on a weak/offline check before full verification passes.
   - Never delete a working local cache or state before its replacement has been fetched and verified (stage first, swap last).

10. **Keep cleanup light and linear flows flat.**
    - Core commit/state-transition paths must be atomic; post-commit cleanup and rebuildable caches should stay minimal and non-fatal—never introduce tombstone prefixes, startup sweep loops, or multi-helper ceremony when reordering two lines or using `TemporaryDirectory` suffices.
    - Do not chop a single-use linear workflow into 4–6 micro-helpers, and never add display-only fields or extra tuple return values to core functions just to format a CLI notice.

11. **Keep tests proportional, behavioral, and dry.**
    - Test invariants and user-visible behavior, not private call counts or internal helper wiring.
    - Reuse `tests/conftest.py` fixtures/helpers; avoid writing 200+ lines of boilerplate tests or `time.sleep`-heavy tests for a 20–30 line change.

12. **No unsolicited protocols, frameworks, CLI flags, or schema migrations (Gall's Law).**
    - Do not introduce new cryptographic envelopes, generic concurrency/cancellation frameworks (`CancelToken`, `StreamingSubprocess`), new CLI options, JSON state caches, or backward-compatibility migration layers unless explicitly specified.
    - Respect module isolation boundaries enforced by `tests/unit/test_guardrails.py` (e.g., `sync` must stay decoupled from `ots`, `stamp`, and `pending`).

## Local Release Verification

Before tagging a release (`vX.Y.Z`), run the same checks as `.github/workflows/release.yml`:

```bash
# 1. Verify version parity across tag, pyproject.toml, and src/fossils/__init__.py
GITHUB_REF_NAME="v0.1.0" python3 - <<'PY'
import ast, os, sys, tomllib
from pathlib import Path

tag = os.environ["GITHUB_REF_NAME"]
pyproject_ver = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
init_tree = ast.parse(Path("src/fossils/__init__.py").read_text(encoding="utf-8"))
init_ver = next(
    n.value.value for n in init_tree.body
    if isinstance(n, ast.Assign)
    and any(isinstance(t, ast.Name) and t.id == "__version__" for t in n.targets)
)
assert tag == f"v{pyproject_ver}" and pyproject_ver == init_ver, (tag, pyproject_ver, init_ver)
print(f"OK: {tag}")
PY

# 2. Run lint and offline test suite
ruff check src tests
pytest -v -m "not live_ots"

# 3. Build sdist/wheel and generate/verify SHA256SUMS
python3 -m build
(cd dist && sha256sum *.whl *.tar.gz > ../SHA256SUMS && sha256sum -c ../SHA256SUMS)
```

