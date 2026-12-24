# STILLWATER_BUILDABLE.md

## 1. Trust Models: Custody vs. Search
*   **Option A (True Zero-Knowledge Vault):** All sensitive data is encrypted in the browser using WebCrypto (AES-GCM).
    *   **Key Hierarchy:** Argon2 (via WASM) derives a Master KEK, which wraps a random DEK (stored as an encrypted blob). DEK is imported as non-extractable 'CryptoKey'. Raw material touches JS memory briefly during derivation/import. Argon2 salt/cost and a fresh 96-bit random IV/nonce are stored with every ciphertext/wrapped DEK.
    *   **Search:** Client-side decrypt-and-filter only. No server search support unless opting into blind indexes (with documented equality leakage).
*   **Option B (Optional Trusted-Backend QE):** Server-managed KMS/DEK. Protects from Atlas admins, not from server compromise.

## 2. MongoDB Version & QE Constraints
- **Version Gate:** App checks `buildInfo` at startup. Version `< 9.0` disables QE prefix, suffix, and substring queries only.
*   **QE Setup:** Requires crypt_shared library and KMS configuration in Atlas. Checks must run under the authenticated Atlas user role.
*   **Schema Hard Constraints:** No equality+range on one field; no substring combined with prefix/suffix; substring strMaxLength 2–50 / strMaxQueryLength 2–6; no sorting/arrays/unique-index enforcement on ciphertext.

## 3. Restricted Policy DSL
*   **Mechanism:** JSON grammar. Deny-by-default; deny overrides llow.
*   **Safety:** Max AST depth limit (no recursion/eval).
*   **Scope:** Server-side evaluation runs strictly on metadata for Option A; bodies are never seen.

## 4. Append-Only Tamper-Evident Ledger
*   **Structure:** RFC 8785 (JCS) canonical JSON serialization -> SHA-256 hash -> Ed25519 signature (WebCrypto supported).
*   **Concurrency:** Unique index on (ledger_id, sequence_num); atomic E11000 retry logic; read-only DB role for observers.
*   **Integrity:** Clients pin last-seen (sequence_num, head_hash). Requires witness/cross-client checks to detect equivocation.

## 5. Threat Model
*   **Option A:** Protects against DB/MITM. Compromised host (Malicious JS) bypasses security (via crypto.subtle.decrypt()). Metadata leakage (size/timestamp/patterns) persists.
*   **Option B:** Protects against Atlas Admins. Compromised server exposes everything.

## 6. Reproducible Artifacts
*   Pinned lockfiles, deterministic build outputs, strict Content Security Policy (CSP), no runtime CDNs.