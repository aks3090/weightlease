# Threat model

## What is protected

The plaintext weights of a sealed model and the keys that open them.

## Who is trusted for what

| Party | Trusted for | Not trusted for |
|---|---|---|
| Model owner | Signing policy | |
| Customer custodian | Holding one key share, enforcing the owner's policy | Opening a model alone |
| Platform broker and its operators | Availability, an honest hardware inventory | Opening a model alone, hiding a release, rewriting its log |
| Host OS, hypervisor, network, storage | Nothing | They can always deny service |
| Approved guest image | Enforcing its own lease | |
| AMD and the GPU vendor | Correct hardware and certificate issuance | |

## What is real and what is simulated

| Component | Status |
|---|---|
| SEV-SNP report parsing, chain and signature verification | Real. `verify-report` and a unit test check a report captured from AMD hardware against AMD's root |
| SEV-SNP reports used in the demo, lab and benchmarks | Simulated. Same binary format and verification code, signed under a throwaway root |
| GPU evidence | Simulated, in a simplified format. NVIDIA's uses SPDM measurements checked against reference manifests, which this does not implement |
| HPKE, ML-KEM, ML-DSA, AES-GCM | Go standard library |
| Merkle log proofs | `golang.org/x/mod/sumdb/tlog` |
| Vault Transit custody | Real. CI tests it against a Vault server |

Nothing here has run on confidential GPU hardware.

## Accepted gaps

**A signing key extracted from an enrolled chip.** [TEE.fail](https://tee.fail/)
showed that physical access to the memory bus can defeat current server TEEs,
and published a forged Intel TDX quote that verifies at the highest trust
level. This project applies the same scenario to SEV-SNP. Inventory stops keys
from machines the platform never installed, and certificate binding stops them
from impersonating one it did. Neither helps if the extracted key belongs to an
enrolled machine. That attack succeeds here, and the lab reports it as
succeeding. Revoking the chip stops the next release, not the one that already
happened.

**Leases cannot recall plaintext.** A lease ends because measured code inside
the guest honors it. If the guest is compromised while it holds a key, assume
the weights are gone. Rotating the key-encryption key does not help, because the
data key is already known. Re-encrypt under a new data key and treat the old
weights as disclosed.

**Inventory is the platform's word.** A platform that enrolls hardware it does
not physically control defeats the inventory check. Inventory changes are signed
and logged, so this leaves evidence, but it is not prevented.

**The guest's clock.** Lease expiry uses the guest's monotonic clock. A host
that can slow that clock can stretch a lease. Production guests should require
SecureTSC, which this policy does not check.

**First contact.** The custodian trusts the first log checkpoint it sees.
Pin one out of band in production. Detecting a log that shows different
histories to different *customers* needs shared witnesses, which are not
implemented.

**Certificate revocation lists** from AMD are not fetched.

**Key erasure.** Go cannot guarantee that every copy of a key is wiped. Expired
keys may linger in guest memory, which the hardware encrypts.

**Log checkpoints are signed with Ed25519 only**, unlike policy statements.

**Transport.** The services speak plain HTTP. Key shares are sealed to the
attested guest and statements are signed, so an eavesdropper learns metadata,
such as which machines run which models, but no keys. Put mutual TLS in front of
both services in production. Anyone who can reach a service can ask it to verify
evidence, and there is no rate limiting.

**Side channels, prompt and output leakage, and model extraction through the
inference API** are out of scope.
