# HNDL-Lens

**Live demo:** https://recyclegt.github.io/hndl-lens/
**How long will your private payment stay private?** Per-component quantum exposure map for AnomaPay (BNB Chain Privacy Hackathon, AnomaPay track).

Shielded ≠ quantum-safe forever. AnomaPay's RISC Zero STARK core is hash-based and spec-marked quantum-safe, but its Groth16/BN254 wrapper and secp256k1 keyring are Shor-broken, its SHA-256 nullifier commitment is Grover-halved, and its mint/burn boundary leaks metadata today. HNDL-Lens shows all of it on one screen.

## Modules
1. Quantum exposure map (hero) — mint → pool → burn, weakest-link verdict, no fake single score.
2. Secrecy-horizon scenarios — 1–25 years × payment type vs early/mid/late CRQC scenarios (no date prophecy).
3. Boundary leak calculator — amount uniqueness, mint→burn gap, address reuse → linkability score + concrete fixes.
4. One-click demo profiles — Retail in a hurry / Privacy-conscious / HNDL high-value presets set horizon + boundary together.
5. Before/after migration simulator — "Apply recommended fixes" shows linkability before vs after (e.g. Retail 92 → 2) with an honest limit card: hygiene does not fix the Shor-broken keyring/wrapper.
6. Exportable audit report — Markdown/JSON download (local Blob, nothing uploaded) with horizon verdicts, before/after scores, Pay Address dissection, and a privacy hygiene checklist incl. domain-separation/replay + PQ signature gas warnings.
7. Pay Address dissector — real 135-byte format (3×33B secp256k1 pubkeys + 32B SHA-256 nullifier commitment + CRC32), Base58 per @anomaorg/anoma-app-sdk 2.0.1 (CRC32 big-endian; Base64URL docs format accepted but labeled non-SDK), local only, never asks private keys.

## Run / test
Static site, zero dependencies: open `index.html` or serve the folder. Tests: `node tests/run.mjs` (43 checks, deterministic, incl. SDK 2.0.1 Pay Address vector).

## Security & Self-Audit
This tool analyzes quantum risk, so its own security posture was audited before shipping — evidence, not claims:

- **43/43 tests pass** (`node tests/run.mjs`), byte-identical output across repeated runs (deterministic).
- **50,000 fuzz inputs, 0 anomalies** — 30,000 against the Pay Address parser, 20,000 against the before/after simulator + report export.
- **Local-only by design:** zero dependencies, no wallet, no telemetry, no network calls; Pay Address dissection and MD/JSON export run entirely in the browser (local Blob download). It never asks for private keys.
- **Input hardening:** strict charset + 512-char cap, NaN/range clamping on all numeric controls, error rendering via `textContent` (no HTML injection), markdown-injection sanitization in exported reports.

Findings caught and fixed during the self-audit:
1. Demo addresses used random bytes — roughly half were not valid secp256k1 points. Now generated as real on-curve keys (verified against generator vectors G and 2G), and the parser validates all three keys on-curve.
2. Demo emitted the docs' Base64URL format and the parser accepted little-endian CRC32. Cross-checked against the real `@anomaorg/anoma-app-sdk@2.0.1`: now Base58 184-char, CRC32 big-endian only; Base64URL is still accepted but labeled non-SDK.
3. Exported Markdown could be injected via crafted input (heading/link syntax) — sanitizer now strips it.
4. "After fixes" linkability could hit an implausible 0/100 — now floored at a residual 5, because boundary metadata never fully disappears.

Known limits: educational simulation, not a wallet or settlement client; scores are labeled estimates; hygiene fixes cannot repair the Shor-broken keyring/Groth16 wrapper — only a protocol-level post-quantum migration can.

## Honesty
Educational simulation. No wallet, no live AnomaPay settlement, no funds. Demo addresses use real on-curve secp256k1 keys in SDK Base58 format with valid CRC — never send assets to one. Sources: specs.anoma.net RISC0 backend; docs.anoma.net key-management + resources (linked in-app).

## Track fit
AnomaPay "Onchain Privacy Made Easy": makes the invisible quantum/metadata trade-offs of a real AnomaPay payment legible in 30 seconds, using the real Pay Address format and spec-sourced component labels.

## User parts (prepared)
- X post draft: "Your shielded payment has an expiry date. 🧵 AnomaPay's STARK core is quantum-safe — its Groth16 wrapper and secp256k1 keys aren't. I built HNDL-Lens to map every component + what leaks at the pool boundary today. [link] #BNBChain #AnomaPay" (trim to 280 chars at post time)
- Faceless video ≤3min script: 0:00 hook weakest-link line; 0:20 exposure map tour; 1:00 horizon slider salary 25y; 1:40 Retail preset → Apply fixes before/after 92→2; 2:05 export report; 2:20 Pay Address dissect demo; 2:45 honesty box + link.
