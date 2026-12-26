# Architecture, Abstraction & Refactoring Philosophy

This document codifies the architectural principles, recurring anti-patterns, and simplification boundaries that guide design and refactoring across Fossils. It is intentionally written at the level of **recurring scenarios and structural invariants** rather than specific internal symbols, so the guidance stays accurate as modules evolve.

For repository-specific contributor rules, see [AGENTS.md](../../AGENTS.md). For cryptographic and trust boundaries, see [docs/SECURITY.md](../SECURITY.md).

---

## 1. First Principle: Let Lifetime and Mutability Dictate Abstraction

Most abstraction mistakes stem from choosing between classes, functions, and context managers by habit—or by chasing "more OOP" or "more functional" aesthetics—rather than analyzing **how long state lives, who owns its cleanup, and whether it can legitimately change**.

Match each construct to the category that fits its runtime lifecycle:

| Scenario / Runtime Nature | Right Abstraction | Core Invariant |
| --- | --- | --- |
| **Exclusive lock, handle, cache, or transactional staging** (acquire → use → commit or roll back on error) | **Scoped Context Manager** (`with ...`) | Lock acquisition, temporary state, commit, and exception cleanup share one lexical lifetime; callers never hand-roll `try/finally`. |
| **Validated domain snapshot or historical fact** (parsed from untrusted input, read repeatedly across steps) | **Deeply Immutable Domain Object** (`@dataclass(frozen=True)` + `tuple` / `MappingProxyType`) | **Valid by construction**; single source of truth; freely reusable across validation and merge steps without defensive copies. |
| **Birth-invariant resource identity** (determined once when a handle opens, constant for its lifetime) | **Immutable Initialization Fields** | Resolved once at construction and reused; never defensively re-probed on every operation. |
| **Pure math, cryptography, or stateless transforms** (deterministic input → output, no owned lifecycle) | **Plain Module Functions** | Explicit inputs and outputs with zero hidden state; never wrapped in stateless `Utils` or `Manager` classes. |

### Shallow vs. Deep Immutability in Python

In Python, `@dataclass(frozen=True)` only blocks attribute rebinding (`obj.x = ...`); any mutable container (`dict`, `list`, `set`) stored inside a frozen dataclass can still be mutated in place. Whenever a parsed snapshot acts as a read-only single source of truth across multiple consumers, convert its containers to `tuple` and `types.MappingProxyType` during initialization so immutability is **deep**, not merely cosmetic.

---

## 2. Common Architectural Anti-Patterns

### Interleaved State Control & Ad-Hoc Lifecycle Variables

- **Scenario**: A multi-stage workflow mixes lock management, lazy cache opening, temporary file/ref staging, and step-by-step local variable mutation inside one long procedure (*"in phase A populate variables `x, y`; in phase B mutate `z, w`; sprinkle `try/finally` cleanups around the edges"*).
- **Why it hurts**: Readers must trace every branch mentally to prove which variables are valid at each line, which cached values went stale, and which temporary artifacts leak when an exception interrupts the middle of the flow.
- **Remedy**: Group everything that shares an exclusive lock or transaction lifetime into a single **Context Manager**. Keep identity fields immutable and constrain mutable state to minimal, private lifecycle pointers (e.g., an opened handle or a single committed flag).

### Split-Brain Parameters & Leaked Caching Plumbing

- **Scenario**: To avoid re-parsing an object or re-running an expensive query, a function accepts both the raw identifier and an optional pre-parsed structure—e.g. `validate(store, oid, parsed_map=None)`—or returns/forwards loosely coupled values as positional raw tuples across internal call boundaries.
- **Why it hurts**:
  1. **Split-brain bug class**: Nothing stops a caller from passing identifier `A` paired with parsed data `B`.
  2. **Leaked internals**: Callers become responsible for caching mechanics instead of expressing domain intent.
  3. **Positional fragility**: Raw multi-element tuples obscure field meaning and spread unpacking boilerplate across every call site.
- **Remedy**: Bind the validated data **and** the operations that act on it into one **valid-by-construction domain object** loaded at the boundary. Operations become methods on that object, making identifier/payload desynchronization structurally impossible.

### Defensive Redundancy Inside the Trust Boundary

- **Scenario**: Internal helpers treat one another as untrusted—re-resolving references, re-validating tree layouts on objects the program itself just constructed, or repeatedly querying immutable repository properties inside hot loops.
- **Why it hurts**: Multiplies external subprocesses and I/O, buries the true security boundary under noise, and clutters internal code with unreachable defensive branches.
- **Remedy**: Follow **Parse, Don't Validate Everywhere**. Enforce strict, fail-closed parsing and validation **once at the outermost trust boundary** (untrusted remote data, on-disk artifacts, configuration files, CLI arguments). Once converted into a validated domain object, trust its invariants internally—without ever weakening the boundary checks themselves.

### Mode-Toggling Boolean Flags ("Boolean Multiplexing")

- **Scenario**: To share a handful of lines across two different workflows, a boolean switch (`only_requested: bool`, `include_extra: bool`, `from_external: bool`) is bolted onto a helper to toggle data sources, filtering rules, or lifecycle paths.
- **Why it hurts**: Every mode-toggling boolean doubles the internal state space, attracts companion optional parameters meaningful only in one mode, and couples unrelated callers so modifying one path silently breaks another.
- **Remedy**: Pass explicit data or candidate sets directly, or compose small single-purpose helpers at the call site. Reserve boolean parameters strictly for clear, single-axis policy toggles (such as strict vs. offline verification).

### Single-Caller Wrapper Shells, Parameter Ping-Pong & Speculative Factories

- **Scenario**:
  - Splitting a linear operation into `op()` → `_op_locked()` solely to wrap a `with lock:` block when `_op_locked` has no other caller.
  - Forwarding parallel parameter sets (e.g. three separate staging paths that always share one prefix, or eight session attributes) through multiple intermediate functions.
  - Designing generic "platform toolbox" factories, registries, or abstract base classes to handle two small OS differences.
- **Why it hurts**: Indirection without isolation forces readers to jump between functions to follow a straight-line workflow, inflates signatures, and creates speculative frameworks with one or two implementations.
- **Remedy**:
  - Flatten single-caller wrapper shells directly into the public entry point.
  - Pass coherent session objects or common prefixes rather than parallel parameter lists.
  - Lean on language and standard-library cross-platform primitives (`pathlib`, `shutil`, `tempfile`, atomic replace) first; isolate OS-specific branching only at the irreducible system primitive (such as file-locking APIs).

### The "Encapsulation LOC Illusion"

- **Scenario**: Introducing domain objects and context managers to fix architectural flaws often leaves total line count unchanged—or slightly higher—because every class adds structural syntax (class header, field annotations, deep-freeze initialization, factory constructors).
- **Why it matters**: Encapsulation with only 1–2 call sites pays off in **stronger invariants, lower cognitive load, and fewer external subprocesses**, not automatically in fewer lines. Conversely, low-level repetition (duplicated argument guards, stream framing, atomic temp-file staging, multi-branch result construction) silently bloats the codebase unless cleaned up alongside structural refactors.
- **Remedy**: Treat **encapsulation** (fixing lifecycle & invariant boundaries) and **consolidation** (removing genuine low-level boilerplate) as complementary passes. Judge a refactor by conceptual clarity, invariant rigor, and I/O efficiency—never by line count in isolation.

---

## 3. Sharp Responsibility Boundaries & Data Fidelity

Internal abstractions stay simple only when product and module responsibilities remain sharp:

- **One contract per command—never blur trust levels.**
  Read-only offline inspection/lookup must remain explicitly unverified and never masquerade as cryptographic verification or integrity auditing.
- **Stay faithful to raw data; never add "helpful" silent rewrites.**
  Cryptographic digests must hash exact committed bytes without normalizing line endings; structured exports (such as CSV) must preserve raw repository metadata without mangling values to compensate for third-party viewers. When cross-platform or external-tool pitfalls exist, address them through explicit workflows and documentation rather than silent data mutation.
- **Enforce architectural boundaries mechanically.**
  Module decoupling, gateway encapsulation (e.g., funneling all VCS subprocesses through one repository gateway), zero-dependency constraints, and dead-public-helper detection belong in automated guardrail tests rather than tribal memory.

---

## 4. True Simplification vs. False Simplification

Not all repetition is accidental, and not all line reduction is an improvement.

### True Simplification (Consolidate or Delete)

- **Single-caller wrapper shells** that only wrap a lock or forward identical arguments.
- **Copy-pasted boundary guards and framing logic** (e.g., identical control-character/option-injection checks repeated across methods, or duplicated batch-stream header parsing).
- **Repeated multi-field DTO construction** across branches of the same function (prefer a single base value plus `dataclasses.replace(...)` for branch-specific fields).
- **Duplicated transactional mechanics** (e.g., multiple hand-rolled temporary-file create/write/atomic-replace/cleanup blocks, or identical lock-guarded lookup caches across sibling implementations).
- **Dual-track parsers** issuing the same underlying command with near-identical parsing loops.

### False Simplification (Do *Not* Collapse)

- **Explicit frozen result DTOs → raw tuples or untyped dicts.** Named immutable result types add declarative lines, but they eliminate positional bugs and keep call sites and tests self-documenting.
- **Structurally similar traversals with divergent side effects or failure policies.** Two tree walkers that look alike—one mutating the object store and failing closed, the other hashing purely in memory and skipping invalid entries—should share only their pure leaf helpers. Forcing them through one callback-parameterized engine trades linear clarity for contorted control flow.
- **Distinct user-facing error contracts.** Never merge branches in a way that blurs actionable error categories or breaks documented failure messages just to save a few lines.
- **Supported product capabilities.** Removing a documented backend or workflow option is an explicit product deprecation decision, never a "code cleanup."

---

## 5. Pre-Refactor & Code Review Checklist

Use these questions before landing any refactor or new abstraction:

- **Ownership & Lifetime**: Is every lock, cache handle, temporary directory, or staging ref owned by a Context Manager rather than manual cleanup?
- **Valid by Construction**: Is untrusted input strictly validated once at the boundary into a deeply immutable domain object, with no `(identifier, cached_payload)` split-brain pairs leaking inward?
- **No Mode Multiplexing**: Does every boolean parameter express a single-axis policy rather than switching data sources or lifecycles?
- **No Empty Indirection**: Have single-caller wrapper shells and parallel parameter pass-throughs been flattened?
- **Proportional Composition**: Does every class guard a real invariant or resource lifetime—rather than serving as a stateless helper bucket, speculative factory, or unnecessary inheritance hierarchy?
- **Subprocess & I/O Discipline**: Are external commands batched and immutable handle facts queried once rather than repeatedly inside loops?
- **Fidelity & Fail-Closed Boundaries**: Are all fail-closed checks preserved intact at the trust boundary, with raw user data untouched?
- **Linear Readability**: Can a new reader understand the workflow top-to-bottom without chasing state across four files?
