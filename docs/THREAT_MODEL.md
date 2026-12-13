# Threat Model
```mermaid
flowchart LR
 Agent-->Log-->Witness-->Anchor-->Auditor
 Log-->Auditor
```
Protects against log tampering, split-view equivocation, and quantum key recovery via RFC 9162 + C2SP + Ed25519/ML-DSA-65.
