# ADR 0038: Distinguish connection denial from unavailable authority

Status: accepted for the current synthetic Trusted Connection implementation.

## Context

The initial participant-to-Ledger connection boundary converted every error while resolving People history into `connection denied`. That made an unavailable People Ledger indistinguishable from an explicit policy denial. The distinction matters to a participant: an outage may leave a retained working set usable only as stale derived context, while an explicit denial must restrict disclosure and withhold that context. It also obscures operational failures in logs and tests.

## Decision

Connection evaluation uses a dedicated explicit-denial error. An absent, retired, revoked, out-of-scope, expired or action-disallowed connection, an inactive participant or a missing connection relationship is a denial. A nil store or a failure to open, read or reconstruct authoritative history is unavailability. The API maps denial to `403` and unavailability to `503`.

The effect-boundary Gate rejects both classes before evaluating standing or approval authority and before recording authorisation evidence. A stale participant view is never proof of connection authority. Explicit denial prevents the participant runtime from disclosing cached context until a later authorised refresh; unavailability may preserve that context under a stale label but cannot authorise an effect.

## Consequences

Authentication, connection permission, Garden Gate authority, approval and Ledger validation remain independent checks. Tests must cover both HTTP discovery and effect-boundary failure. The mapping is a bounded implementation policy, not a complete Trusted Connection standard. Cross-host deployment, fine-grained disclosure, lifecycle management and distributed revocation remain open.
