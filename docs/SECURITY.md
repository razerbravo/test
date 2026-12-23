# Security and threat model

## Trusted components

The auth dashboard, API, database, and KMS are trusted. Private signing keys are configuration secrets and must remain outside source control and client responses.

## Untrusted components

FiveM servers, their owners, and player clients are untrusted. A valid license or session ticket authenticates a credential; it does not prove that the server will not copy code or capture runtime memory.

## Server payload security

Server payloads are encrypted with per-session secrets and per-chunk keys. Signed manifests and AES-GCM authentication detect tampering. The session secret is returned to the server stub so it can derive chunk keys. A determined server owner can potentially capture that secret, hook decryption, or dump memory after loading. Revocation stops future validation but cannot recall copied payloads.

## Client payload security

Client packages are signed and contain no server session keys. They are not encrypted for confidentiality because a client that decrypts its own code must possess decryption material. Treat all client code and assets as public. Keep sensitive gameplay and licensing logic server-side or in the auth backend.

## Binding and risk signals

Instance IDs and IP hints are risk signals, not proof of identity. Binding mismatches and concurrent sessions create risk events. Administrators can rebind licenses or revoke them. Behavioral detection is reactive and can produce false positives or miss normal-looking extraction.

## Production requirements

Before production deployment, perform an independent security review and verify:

- Secret storage and rotation procedures.
- D1 transactional behavior and backups.
- Rate limiting at the edge and auth service.
- Audit retention and access controls.
- Dashboard origin and session protections.
- FiveM stub verification, decay of cached sessions, and failure behavior.
- A live FiveM server smoke test with the included loader resource; automated tests do not replace that check.
- Incident response for revoked licenses and compromised signing keys.
