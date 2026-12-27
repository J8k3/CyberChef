# Repo Working Notes

## Test And Debugging Baseline

- Use Docker/Linux for installs, builds, and tests by default.
- Treat the CI environment as the source of truth:
  - Ubuntu/Linux
  - Node 24
  - `npm ci`
  - `npm test`
- **Before committing any JS/MJS change, run the full lint suite:**
  ```
  npx grunt eslint
  ```
  This runs all five targets: `eslint:configs`, `eslint:core`, `eslint:web`, `eslint:node`, `eslint:tests`. Running only `eslint:core` misses errors in test files and other targets. Do not push without a clean lint run.
- ESLint is pure JS and runs fine via local Node on Windows: Docker is not required for lint. (`W:\` is an SMB share on the NAS, and Docker Desktop's WSL2 bind mount cannot see `node_modules` through it. Don't waste time trying.)
- Docker/Linux remains required for builds and tests (webpack output, native deps, postinstall behavior).
- Dev server with auto-rebuild: `npm start` (port 8080). Production build: `npm run build` (output in `build/prod/`). If the production build OOMs, set `NODE_OPTIONS=--max_old_space_size=2048`.
- **Do not run `npm run build` or `npm start` on Windows.** The local Node version is not guaranteed to match CI and webpack builds will silently fail or produce wrong output. Build verification belongs in Docker/Linux CI only.
- Do not spend time fixing Windows-only runtime or dependency issues unless explicitly requested.
- Do not commit repo changes whose only purpose is to make local Windows execution work.
- If a failure appears only in the local Windows shell, do not treat it as a code regression until it reproduces in Docker/Linux.
- When Docker is unavailable, restore Docker availability first rather than switching to Windows-specific debugging.

## Session Start

- At the start of a session, sync with `origin/master` before doing substantive work.
- Preferred command: `git pull --rebase origin master`
- Only do this automatically when the worktree is clean. If local changes are already present, inspect before rebasing.

## Code Style

Follow `CONTRIBUTING.md` coding conventions: 4-space indentation, CamelCase class identifiers, camelCase function/variable names, UNDERSCORE_UPPER_CASE constants, UTF-8 source encoding, UNIX line endings, all files end with a newline.

## Commit Scope

- Keep commits small and reviewable by default.
- Prefer one commit per logical change — a single coherent unit a reviewer can evaluate independently.
- Group related changes (e.g., a new feature + its test + the knowledge-base entry it required) into one commit when they can't be evaluated independently.
- Prefer squash or amend for iterative follow-ups — if a second commit only fixes or extends the immediately preceding one, squash rather than leaving noise in the log.
- Do not split a change just to make it look smaller; split when a reviewer would genuinely benefit from evaluating the pieces independently.
- When CI flags a lint or test failure after a push, fix locally and **amend or squash into the failing commit** (using `git push --force-with-lease`) rather than adding a new fix commit on top.

## Dependency Alerts (Standing Instruction)

This repo is a fork of `gchq/CyberChef` and inherits upstream's dependency alerts at all times. Do not dismiss a Dependabot alert that upstream also has, and do not clear one with `overrides` or a major version bump that upstream has not made. Those alerts close when upstream fixes them and this fork syncs.

## APC Cross-Reference (Standing Instruction)

Whenever a payment cryptography question arises — algorithm behavior, key types, format support, operation design, test vector validation — **first query the APC-agent MCP tools** to check what AWS Payment Cryptography exposes for that operation. Use ToolSearch to load the relevant tool before calling it.

If the data is not available via APC-agent (endpoint doesn't exist, key-mode constraint, API gap), **treat that as a documented gap** — file a GitHub issue at `J8k3/CyberChef` capturing the operation, what was tried, and what's needed to close it. Do not guess APC behavior from training data; use the live tools.

**Knowledge contribution (reciprocal):** When this session surfaces new payment domain knowledge — a PCI rule, an algorithm edge case, an APC API constraint, an HSM command mapping — write it back into the MCP server in the same session: `payment-knowledge-base.md` for domain facts, `hsm_analysis.py` for HSM commands, `compliance.py` for enforcement rules. Do not defer. The two repos are a knowledge loop: CyberChef proves behavior in tests; the MCP server codifies it for LLM consumption.

This check is for internal development and validation only. APC must never appear in CyberChef UI text (operation names, descriptions, inline help, arg labels).

## Security Constraint

**Never mention AWS, APC, or AWS Payment Cryptography in any CyberChef UI-facing text.** This includes operation names, descriptions, arg labels, inline help text, and output strings. Internal code comments and test file comments are fine.

## ESLint

- Continuation lines inside `args: [` must be aligned to **23 spaces**
- All module-level functions require JSDoc (`jsdoc/require-jsdoc`). Constructors must have their own JSDoc — either `/** @inheritdoc */` or a named comment block. The class-level JSDoc does not satisfy this.
- No unused imports
- No inline single-line blocks: `try { x; } catch` or `if (x) { y; }` — statement and closing brace must each be on their own line (`brace-style` rule)
- Ternary `?` and `:` must be at the **end** of the line, not the start (`operator-linebreak` rule). Write `condition ?\n    a :\n    b` not `condition\n    ? a\n    : b`.

## Payment Operation Maintenance

After completing any substantive payment operation work, ask: *"Did I learn anything in this session that isn't captured in AGENTS.md?"* If yes, add it before committing.

**Before committing any new or changed payment operation, verify all of the following are in the same commit:**
- `PAYMENT_RECIPES.md` Operation Registry updated (add/rename/remove the op name)
- `J8k3/CyberChef-Payments` README updated if the op appears in the recipe catalog or validation table
- APC-agent queried for the relevant endpoint and any gap documented
- Tests passing

Do not commit the operation first and defer docs or APC check to a follow-up. If the user has to ask whether the docs were updated, the process was not followed.

`PAYMENT_RECIPES.md` is the **developer reference** for this repo: naming conventions, operation registry, and raw APC test vectors. The user-facing recipe catalog, chaining patterns, and validation status live in [J8k3/CyberChef-Payments](https://github.com/J8k3/CyberChef-Payments). Do not duplicate catalog content in `PAYMENT_RECIPES.md`.

When adding, renaming, or removing a payment operation:

1. **Update `PAYMENT_RECIPES.md` Operation Registry** — add, rename, or remove the operation name from the relevant domain group. Remove or mark deprecated any operations that are replaced.
2. **Follow the naming convention** — all payment operation display names use Title Case. Acronyms (DUKPT, AES, EMV, MAC, PAN, TR-31, TR-34, KCV) stay upper-case. Brand names keep their canonical form (`payShield`). Pattern: `[Domain Prefix] [Verb] [Qualifier]` — the domain/protocol prefix comes first so operations sort and scan by topic in the UI list. Example: `EMV Verify MAC`, `DUKPT Derive TDES Key`, `PIN Block Parse`. When a vendor name is a sub-specifier of a PIN method, embed it after the PIN domain prefix: `PIN IBM 3624 Offset Generate`, `PIN IBM 3624 Verify`. See the Naming Convention section in `PAYMENT_RECIPES.md`. **Also update the `J8k3/CyberChef-Payments` README** if the op appears in the recipe catalog.
3. **Only operations written for this fork belong in the Payments category** — do not add upstream CyberChef ops (AES Encrypt, HMAC, CMAC, Triple DES Encrypt, AES Key Wrap, etc.) even as convenience shortcuts. If an op wasn't authored here, it stays in its own upstream category only.
4. **Keep `this.name` and file name consistent** — the CyberChef UI shows `this.name`; the file name is the class name in PascalCase. Both should reflect the same intent.
5. **Do not rename `this.name` without updating `PAYMENT_RECIPES.md`** — stale names in the doc are confusing and break recipe search.
6. **Review and update `this.description`, `this.inlineHelp`, and `this.testDataSamples`** whenever changing a recipe — operation descriptions, inline help text, and sample args must stay consistent with the current arg list and behavior. A renamed arg, added arg, or changed default silently breaks the tooltip if the description still references the old shape.
7. **Regenerate the build config after any add, rename, or delete** — three files are gitignored and auto-generated; editing `this.name` or `Categories.json` alone is not enough:
   - `src/core/operations/index.mjs` — full op list; built by `generateOpsIndex.mjs`
   - `src/core/config/modules/Payment.mjs` — maps `this.name` → constructor for the Payment module chunk; built by `generateConfig.mjs`
   - `src/core/config/OperationConfig.json` — op metadata for the UI
   Run from the project root after any op change:
   ```
   node src/core/config/scripts/generateOpsIndex.mjs && node src/core/config/scripts/generateConfig.mjs
   ```
   Or `npx grunt dev` / `npx grunt prod`, which runs both steps automatically. CI runs them on every build. **Symptom of a stale registry:** `TypeError: f[e.module][e.name] is not a constructor` at runtime.
   **Grunt alias:** if using grunt tasks directly, the correct task is `npx grunt exec:generateConfig`. `npx grunt exec:generateNodeIndex` is a *different* task — it only regenerates the Node API wrapper (`src/node/index.mjs`) and does NOT update `OperationConfig.json` or `modules/Payment.mjs`.

### Spec grounding (source attribution)

Every payment operation must carry a **`Grounding` block** in its class-level JSDoc comment (immediately above `class <Name> extends Operation {`) recording *why* it is built the way it is. This is what lets a reviewer who cannot run an HSM trust the behavior, and it is a **hard requirement** — an operation whose behavior is not grounded is not done. Grounding lives in comments, **never a runtime field**: nothing in the framework reads a `specGrounding` property, so it would be dead metadata (verified — `generateConfig` serializes only a fixed allowlist).

Format — one `@spec`/`@rule`/`@status`/`@evidence` group per load-bearing rule:

```js
/**
 * <Operation> operation.
 *
 * Grounding — one @spec group per load-bearing rule; see AGENTS.md "Spec grounding".
 * @spec     ISO 9797-1:2011 §7.2
 * @rule     Algorithm 1 is CBC-MAC with the full block cipher on every block, no output transform (TDES per §5).
 * @status   externally-verified
 * @evidence APC generate_mac ISO9797_ALGORITHM1 — apc-crossval 2impl, 2026-07-08.
 */
```

**Every group must carry appropriate source attribution. These are non-negotiable:**

1. **`@spec` names a document AND a precise section** — never a bare standard name. `ISO 9797-1:2011 §7.2`, `EMV 4.3 Book 2 Annex A1.4.1`, `PUGD0537-004 Rev A p.250 (CW)`. If a rule follows a vendor convention rather than a standard, cite the vendor document; if it follows an APC behavior, name the APC operation. A group with no citable source is not allowed to sit at any status other than `ungrounded`.
2. **Section numbers are copied from the document, not recalled from memory.** A cite you have not looked at is not a cite — if you cannot open the document, mark the rule `cited-unverified` and say the section is unconfirmed. (This rule exists because a memory-recalled ISO 9797-1 pass got three clause numbers wrong.)
3. **`@status` is exactly one of:** `externally-verified` | `cited-unverified` | `vendor-convention` | `ungrounded`.
   - `externally-verified` — confirmed against an independent implementation (APC, a published standard test vector, or a second reference implementation). **`@evidence` is REQUIRED** and must name what backs it: which APC operation, which published vector, which cross-val run, and the date.
   - `cited-unverified` — the cite is believed correct but not independently checked. `@evidence` optional.
   - `vendor-convention` — a vendor wire format / HSM convention, not a standard. Name the vendor document in `@spec`.
   - `ungrounded` — behavior with no located citation. A **tracked defect**, not a resting state: say what is unresolved, and call it out explicitly in the PR description. Do not add `ungrounded` behavior silently.
4. **When a cross-check upgrades a rule's status, update both** the `@status`/`@evidence` in the comment **and** the APC Comparison table in `PAYMENT_RECIPES.md`.
5. **Do not paraphrase a cite to make it fit.** If the code deviates from the spec (e.g. an APC quirk), the `@rule` states the deviation and `@evidence` records who confirmed it — an honest "deviates from X, matches APC" beats a tidy but false "per X".

