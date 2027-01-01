# Design

## Problem

A model owner wants to run valuable weights on infrastructure it does not own.
Encryption at rest does not settle this, because something must hand over the
key. The question is who decides, on what evidence, and who can check later.

WeightLease encrypts the weights once, keeps policy separate from them, and
grants access as short leases to machines that prove their identity with
hardware attestation. The customer holds a key share the platform never sees.

## Goals

1. Neither the platform nor the customer can open a model alone.
2. No key share leaves without a durable record, and the customer's share does
   not leave unless the platform's record is in its public log.
3. Policy changes, revocation and key rotation never re-encrypt weights.
4. Every failure has a defined, bounded effect on running workloads.

## Protocol

```mermaid
sequenceDiagram
    participant G as Guest (keeper)
    participant B as Platform broker
    participant C as Customer custodian
    G->>B: challenge
    G->>C: challenge
    Note over G: New X25519 + ML-KEM-768 key.<br/>GPUs sign a nonce derived from both challenges.<br/>REPORT_DATA = H(both nonces, model, key, GPU evidence)
    G->>B: evidence
    Note over B: Verify, decide and log under one lock, fsync
    B-->>G: lease record, inclusion proof, platform share
    G->>C: evidence, lease record, proof
    Note over C: Verify hardware again, apply own policy,<br/>check record is true, logged and log not rewritten
    C-->>G: customer share
    Note over G: KEK = HKDF(both shares). Open model until TTL
```

Both shares are sealed with HPKE to the attested key and bound to the hash of
the lease record. The network, including the host that relays the traffic, can
drop messages but not use them.

## Decisions

### Two verifiers, one attestation

The report binds a nonce from each service, so both get freshness from one
hardware signature. The alternative, a token from the platform's verifier, would
make the customer trust the party it is trying to constrain.

Release needs both parties. Revocation needs either one.

### The log is the database

The broker's state is a fold over its ledger. A restart replays it, so there is
no second store that could forget a revocation or accept an older policy.

A release takes a position in the log under the same lock that evaluates
policy. That makes "was this before or after the revocation?" a question with
one answer. Slow work happens outside the lock: evidence is verified and the
share is fetched first, then policy is evaluated again at the commit point.

Fsync is shared by all requests waiting for it. After a failed write or fsync
the ledger refuses further writes until restart, because the page cache can no
longer be trusted.

### The customer checks the log before releasing its share

A transparency log normally detects misuse afterwards. Here inclusion is a
precondition, so an unlogged release yields only half a key. The custodian also
compares the logged record with the evidence, which stops a truthful-looking
entry about the wrong machine, and it remembers the newest checkpoint across
restarts to catch a rewritten log.

### Inventory, not just a valid signature

A valid report proves a genuine chip signed it. It does not prove the chip is in
your data center. Policy therefore requires the chip and each GPU to be enrolled
and paired.

One integration detail deserves attention. In go-sev-guest,
`verify.SnpAttestation` checks the signature chain but does not compare the
report's `CHIP_ID` with the hardware ID in the certificate. That comparison is
in the separate `validate` package. A verifier that uses only the first accepts
a leaked key from *any* chip claiming to be an enrolled one. The
`leaked-key-impersonation` scenario demonstrates it.

### Leases instead of revocation push

Revocation takes effect at the next renewal. Renewal is attempted every TTL/3.

| Event | Running workload | New workload |
|---|---|---|
| Revocation | Ends at next renewal, normally within TTL/3 and always within TTL | Denied at once |
| Broker, custodian or KMS outage | Continues for the rest of its lease, at least 2/3 of TTL if it was renewing normally | Waits |
| Policy published to only one service | Continues, retrying until the lease ends | Denied until both agree |
| Ledger disk failure | Continues for the rest of its lease | Waits |

TTL is therefore one number that trades revocation delay against outage
tolerance. With a 5 minute TTL, a workload survives an outage of about 3 minutes
and a revoked one stops within 5.

The deadline is measured from before the first request, on the guest's
monotonic clock, so delay and clock skew can only shorten a lease.

### Container format

Weights are encrypted in fixed-size AES-256-GCM chunks under a per-file key.
Nonces are chunk counters, which is safe because each key encrypts one file
once. The counter also pins each chunk's position. File size is authenticated
with the wrapped data key, so truncation fails when the file is opened.

Fixed chunks allow one tensor to be read without decrypting the file. Chunk size
is a tradeoff: small random reads decrypt a whole chunk.

Rotating the key-encryption key rewrites only the header.

### Post-quantum choices

| Use | Algorithm | Reason |
|---|---|---|
| Share delivery | X25519 + ML-KEM-768 (HPKE) | Recorded traffic must stay secret for the life of the weights |
| Policy, inventory, revocation | Ed25519 and ML-DSA-65, both required | Long-lived authority, and neither scheme is a single point of failure |
| Hardware evidence | ECDSA P-384 | Fixed by the hardware vendors |

The last row means an attacker with a quantum computer could forge attestation.
Share secrecy in *recorded* releases does not depend on it.

## Deployment

Each service is a single replica with a persistent volume, because its ledger has
one writer. Availability therefore depends on fast restarts, and leases are what
make that acceptable: a running workload does not notice a restart shorter than
the remainder of its lease. `/healthz` fails once the ledger has failed, so the
orchestrator restarts the service and it replays from disk.

`init` creates every party's keys in one place, which is convenient for a
demonstration and wrong for production. Its output is split by party to show who
should hold what.

## Service objectives

These are targets for a deployment, not measured results.

| Indicator | Target |
|---|---|
| Releases that do not fail with an internal error | 99.99% over 30 days |
| Release latency at each service, p99 | 250 ms |
| Ledger consistency failures | 0 |

A denial is the service working, so only errors spend the budget. Counting
denials would pressure operators to loosen policy during an attack.
[alerts.yaml](../deploy/alerts.yaml) implements the alerts.

## Performance

Profiling the release path shows ECDSA P-384 verification of hardware evidence
as the largest cost, about 36% of CPU time across client and services. Sealing
to the hybrid KEM is about 2% and fsync about 13%. Work grows with the number of
GPUs attested. If throughput mattered more, the first change would be caching
verified device certificates, since they rarely change between renewals.

The broker serializes decisions and keeps its ledger in memory, so it does not
scale horizontally as built. Sharding by model is the natural next step, because
no invariant spans two models except the inventory.

These numbers exclude the cost of moving weights onto a confidential GPU, which
[recent measurements](https://arxiv.org/abs/2606.23969) found to be substantial.

## Defects found in review

An adversarial review before release, and the tests written for it, found five
bugs that the attack lab had missed. Each now has a regression test.

| Defect | Consequence | Fix |
|---|---|---|
| Launch-time firmware level was ignored | A guest compromised on old firmware could pass after a firmware update | Minimum TCB also applies at launch |
| A retried statement was acknowledged before the original was durable | A crash could erase an acknowledged revocation | Duplicates wait for the sync |
| Leases were checked only before a storage read | A host stalling the read got plaintext out after expiry | Checked again after decryption |
| A checkpoint from a refused release was not journaled | After a restart, a forked log was accepted | Every accepted checkpoint is journaled |
| A lock was held during host-controlled I/O | A stalled read during revocation deadlocked the guest | No lock is held across I/O |

The lab tests the checks that exist. The first bug was a check that did not, and
the other four were in the time between a check and its effect.

The [fault explorer](../internal/explore/explore.go) was written in response. It
injects an event at every point where a service does I/O and checks guarantees
over the whole history. Put back into the source, all four timing bugs are found.
The current code shows no violation in any single-event run, nor in 120,000 runs
with random pairs of events. That is evidence about these workloads and events,
not a proof.

## Alternatives considered

- **[Trustee](https://github.com/confidential-containers/trustee)** is the
  mature open source key broker for confidential containers, and a better
  starting point for production. WeightLease explores what it takes to stop
  trusting the broker's operator.
- **Wrapping keys only with a cloud KMS.** The KMS sees a service identity, not
  the hardware or image, and the platform can call it unobserved.
- **Threshold signatures or MPC.** Stronger against a compromised guest during
  key assembly, but the guest must hold the data key to decrypt weights at all.
