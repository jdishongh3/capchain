# Security Policy & Cryptographic Threat Model

## Cryptographic Constructions

`capchain` implements zero-dependency, constant-time cryptographic primitives over Python's `hashlib` + `hmac` (`SHA-256`):

1. **Chained HMAC-SHA256 Capability Macaroons (Birgisson et al., NDSS 2014):**
   - Root tag: `σ_0 = HMAC-SHA256(K_root, "capchain:v1:root|" || canonical(header))`
   - First-party attenuation: `σ_i = HMAC-SHA256(σ_{i-1}, "capchain:v1:fp|" || canonical(caveat_i))`
   - Third-party caveat: caveat key `c_k` is sealed using an HMAC-SHA256-CTR keystream derived from `(σ_{i-1}, nonce)` and bound into `σ_i = HMAC-SHA256(σ_{i-1}, "capchain:v1:tp|" || location || cid_hash || vid)`.
   - Discharge binding: discharge macaroon signature is bound to the root token signature via `HMAC-SHA256(σ_root, σ_discharge)` preventing discharge replay across tokens.
   - All signature comparisons use `hmac.compare_digest` (constant-time).
2. **RFC 6962 Domain-Separated Binary SHA-256 Merkle Trees:**
   - Leaves hashed as `SHA256(0x00 || canonical_json(leaf))`
   - Internal nodes hashed as `SHA256(0x01 || left_bytes || right_bytes)`
   - Domain separation prevents second-preimage attacks confusing internal nodes with leaf records.
   - Selective-disclosure proofs expose only the requested leaf + `O(log N)` sibling hashes without disclosing sibling prompts, PII, or tool outputs.

## Threat Model & Limitations

- Protects against privilege widening, caveat stripping, cross-subagent taint laundering, cross-tenant delegation, budget smurfing, token replay, revocation bypass, and selective audit omission.
- Root key `K_root` must remain isolated inside the Execution Gateway / KMS (never placed in an LLM's context window or subagent environment).

## Reporting a Vulnerability

Please report cryptographic or protocol defects privately via GitHub Security Advisories at `https://github.com/jdishongh3/capchain/security/advisories/new`.
