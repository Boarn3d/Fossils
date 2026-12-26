"""Repository-level architecture, safety, and dead-code guardrails."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = _REPO_ROOT / "src" / "fossils"
_SHA1_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

# Only the CLI entry point needs no internal caller.
_PUBLIC_ENTRY_POINTS = frozenset({("cli", "main")})


def _parse_src_modules() -> dict[str, tuple[Path, str, ast.Module]]:
    modules: dict[str, tuple[Path, str, ast.Module]] = {}
    for py_file in sorted(_SRC_DIR.rglob("*.py")):
        rel = py_file.relative_to(_SRC_DIR)
        parts = list(rel.with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        mod_name = ".".join(parts) if parts else "__init__"
        text = py_file.read_text(encoding="utf-8")
        modules[mod_name] = (py_file, text, ast.parse(text, filename=str(py_file)))
    return modules


def test_zero_third_party_runtime_dependencies_and_no_shell_true() -> None:
    """Production code must use Python stdlib only, zero `shell=True`, and no hardcoded SHA-1."""
    stdlib = sys.stdlib_module_names
    for mod_name, (py_file, text, tree) in _parse_src_modules().items():
        assert "shell=True" not in text, f"forbidden shell=True in {py_file}"
        assert _SHA1_EMPTY_TREE not in text, (
            f"hardcoded SHA-1 empty tree OID in {py_file}; use repo.empty_tree_oid()"
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top == "fossils" or top in stdlib, (
                        f"third-party runtime import {alias.name!r} in {mod_name}.py"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top == "fossils" or top in stdlib, (
                    f"third-party runtime import {node.module!r} in {mod_name}.py"
                )


def test_layer_isolation_boundaries() -> None:
    """Enforce architectural decoupling across modules."""
    modules = _parse_src_modules()

    def _local_imports(mod_name: str) -> set[str]:
        _, _, tree = modules[mod_name]
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("fossils."):
                        found.add(alias.name.split(".")[1])
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith("fossils."):
                    found.add(node.module.split(".")[1])
        return found

    def _transitive_imports(mod_name: str) -> set[str]:
        seen: set[str] = set()
        stack = list(_local_imports(mod_name))
        while stack:
            dep = stack.pop()
            if dep in seen:
                continue
            seen.add(dep)
            for mod in modules:
                if mod == dep or mod.startswith(f"{dep}."):
                    stack.extend(_local_imports(mod) - seen)
        return seen

    assert "ots" not in _transitive_imports("config")
    assert "ots" not in _local_imports("sync")
    sync_transitive = _transitive_imports("sync")
    assert "stamp" not in sync_transitive
    assert "publish" not in sync_transitive
    assert "sync" not in _local_imports("publish")
    assert "age" not in _local_imports("publish")
    assert "ots" not in _local_imports("age")
    assert "records" not in _local_imports("age")
    assert "sync" not in _local_imports("records")
    assert "age" not in _local_imports("records")
    assert "stamp" not in _local_imports("records")
    assert "status" not in _local_imports("search")
    assert "sync" not in _local_imports("search")
    assert "age" not in _local_imports("search")
    assert "publish" not in _local_imports("search")
    assert "config" not in _local_imports("search")
    assert "merkle" not in _local_imports("status")

    _, status_text, _ = modules["status"]
    assert ":proofs" not in status_text
    assert "proofs/" not in status_text

    _, search_text, search_tree = modules["search"]
    assert "fossils/pending" not in search_text
    assert "common_dir" not in search_text
    for node in ast.walk(search_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("fossils.ots."), (
                    f"forbidden internal OTS import in search.py: {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("fossils.ots."), (
                f"forbidden internal OTS from-import in search.py: {mod}"
            )

    _, sync_text, sync_tree = modules["sync"]
    assert "fossils/pending" not in sync_text
    assert "refs/fossils/pending" not in sync_text
    for node in ast.walk(sync_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "ots" not in alias.name.split("."), (
                    f"forbidden import in sync.py: {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert "ots" not in mod.split("."), f"forbidden from-import in sync.py: {mod}"
            for alias in node.names:
                assert "ots" not in alias.name.lower(), (
                    f"forbidden OTS symbol import in sync.py: {alias.name}"
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert node.value != "pending"


def test_no_orphan_public_production_functions() -> None:
    """Every public function in `src/fossils/` must have at least one production caller."""
    modules = _parse_src_modules()

    defined: dict[tuple[str, str], Path] = {}
    referenced_names: dict[str, set[str]] = {}
    referenced_attrs: dict[str, set[str]] = {}

    for mod_name, (py_file, _text, tree) in modules.items():
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
                defined[(mod_name, node.name)] = py_file

        names: set[str] = set()
        attrs: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                attrs.add(node.attr)
        referenced_names[mod_name] = names
        referenced_attrs[mod_name] = attrs

    orphans: list[str] = []
    for (mod_name, func_name), py_file in sorted(defined.items()):
        if (mod_name, func_name) in _PUBLIC_ENTRY_POINTS:
            continue
        called_elsewhere = any(
            func_name in referenced_names[other] or func_name in referenced_attrs[other]
            for other in modules
            if other != mod_name
        )
        _, _, own_tree = modules[mod_name]
        same_mod_refs = sum(
            1
            for node in ast.walk(own_tree)
            if isinstance(node, ast.Name) and node.id == func_name
        )
        if not called_elsewhere and same_mod_refs == 0:
            orphans.append(f"{py_file.name}:{func_name}")

    assert not orphans, f"orphan public functions with no production caller: {orphans}"


def test_no_raw_run_git_outside_git_module() -> None:
    """Production modules outside `git.py` must go through `Repo` / `WorkRepo`, never `run_git`."""
    for mod_name, (py_file, _text, tree) in _parse_src_modules().items():
        if mod_name == "git":
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "fossils.git":
                for alias in node.names:
                    assert alias.name not in ("run_git", "_run_git"), (
                        f"forbidden raw git import {alias.name!r} in {py_file}"
                    )
            elif isinstance(node, ast.Name):
                assert node.id not in ("run_git", "_run_git"), (
                    f"forbidden raw git call {node.id!r} in {py_file}"
                )
            elif isinstance(node, ast.Attribute):
                assert node.attr not in ("run_git", "_run_git"), (
                    f"forbidden raw git attribute {node.attr!r} in {py_file}"
                )
