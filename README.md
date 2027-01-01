# WeightLease

[![ci](https://github.com/aks3090/weightlease/actions/workflows/ci.yml/badge.svg)](https://github.com/aks3090/weightlease/actions/workflows/ci.yml)

**Run your model on someone else's GPUs without giving them your weights.**

WeightLease controls who can decrypt AI model weights, and where. Weights are
encrypted once. The key is split between the platform and the customer, and both
halves go only to a guest that proves, with hardware attestation, what it is and
where it runs. Access is a short lease that either side can stop renewing.

It is a working reference implementation in Go, with an attack lab that shows
what each defense is for by removing it.

![Architecture: a guest on an untrusted host sends one attestation to a platform broker and a customer custodian, and each returns half of the key](docs/architecture.svg)

## Try it

Go 1.27 or later. No accounts, cloud or special hardware.

```console
git clone https://github.com/aks3090/weightlease
cd weightlease
go run ./cmd/weightlease demo            # seal, release, attack, revoke, expire
go run ./cmd/weightlease attacks         # 21 attacks, each with its defense on, then off
go run ./cmd/weightlease explore         # inject a fault at every step, about 1,100 runs
go run ./cmd/weightlease verify-report   # check a genuine AMD SEV-SNP report
```

## Run it as services

The demo runs everything in one process. To run the broker and custodian
separately:

```console
go build -o weightlease ./cmd/weightlease
./weightlease init -dir deployment
./weightlease serve -config deployment/broker/config.json -listen 127.0.0.1:8081
./weightlease serve -config deployment/custodian/config.json -listen 127.0.0.1:8082
```

Then, in another terminal:

```console
urls=http://127.0.0.1:8082,http://127.0.0.1:8081
./weightlease publish -to $urls deployment/statements/*.json
./weightlease guest -dir deployment/guest
./weightlease revoke -to $urls -key deployment/owner/owner.key -kind model -value demo-model
./weightlease guest -dir deployment/guest     # now denied
```

[deploy/k8s](deploy/k8s) runs the same thing on Kubernetes, with the platform
and the customer in separate namespaces, persistent ledgers, network policies
and the restricted pod security profile. [e2e.sh](deploy/k8s/e2e.sh) deploys to a
[kind](https://kind.sigs.k8s.io/) cluster and checks that access is denied
without policy, granted with it, and still denied after a revocation when both
pods are replaced. CI runs it on every push.

These services accept only simulated hardware, because GPU evidence is not
implemented for real devices.

## What is different here

**The customer does not have to trust the platform's verifier.** Broker and
custodian check the same hardware evidence independently. Either can refuse.

**An unlogged release is useless.** The customer releases its half only after
seeing proof that the platform logged this exact release, truthfully, in a log
that has not been rewritten. Transparency is a precondition, not an audit step.

**A valid signature is not enough.** [TEE.fail](https://tee.fail/) showed that
attestation can be forged by someone with physical access to a server. So the
chip must also be one the platform enrolled, paired with these GPUs, at a site
the owner allows.

**Policy lives outside the ciphertext.** Changing who may open a model, revoking
access and rotating the key-encryption key never re-encrypt the weights.

**Post-quantum where it counts.** Key delivery uses X25519 + ML-KEM-768, and
policy needs both Ed25519 and ML-DSA-65 signatures.

## The attack lab

Each attack runs twice against real HTTP services. With every defense on, the
named check must be the one that stops it. With *only that check* removed, the
attacker must reach its goal, which for key theft means decrypting the actual
weights. CI fails if either half stops being true.

| Attack | What the attacker does | Stopped by |
|---|---|---|
| evidence-replay | Replays old evidence with a session key stolen after a past release | `nonce_freshness` |
| session-key-swap | Intercepts honest evidence and substitutes its own encryption key | `session_binding` |
| rogue-guest-image | Boots a guest image with an exfiltration backdoor | `measurement` |
| debuggable-guest | Launches the approved image with host debugging on | `guest_policy` |
| firmware-downgrade | Runs firmware with known SEV-SNP vulnerabilities | `min_tcb` |
| leaked-key-stray-chip | Signs a perfect report with a key extracted from a chip bought elsewhere | `enrolled` |
| leaked-key-impersonation | Uses that key to claim an enrolled machine's chip ID | `cert_binding` |
| leaked-key-after-revocation | Uses a key from an enrolled chip that has been revoked | `revoked` |
| gpu-relay | Presents another host's GPU evidence while its own GPUs are unprotected | `cpu_gpu_pairing` |
| gpu-evidence-replay | Reuses GPU evidence from before confidential mode was turned off | `gpu_nonce` |
| gpu-devtools-mode | Uses a GPU in devtools mode, where memory is readable | `gpu_cc_mode` |
| wrong-jurisdiction | Asks from a healthy host outside the allowed sites | `site` |
| policy-rollback | Replays an old, validly signed policy that allowed a vulnerable image | `policy_rollback` |
| quantum-policy-forgery | Has broken Ed25519 and signs its own policy | `pq_signature` |
| lattice-policy-forgery | Has broken ML-DSA and signs its own policy | `statement_signature` |
| covert-release | Platform insider redeems a release that was never logged | `log_inclusion` |
| false-log-entry | Platform insider logs the release against the wrong machine | `lease_match` |
| split-view-log | Platform insider logs the release only in a forked log | `log_consistency` |
| chunk-transplant | Swaps encrypted chunks to corrupt the model silently | `chunk_position` |
| lease-overstay | Keeps serving weights after revocation by never renewing | `lease_expiry` |
| leaked-key-enrolled-chip | Uses a key from an enrolled chip nobody knows is compromised | **nothing** |

The last row is deliberate. No key broker can tell that attacker from the real
machine. Short leases and fast revocation limit what follows, but the weights
from that release are gone. See the [threat model](docs/THREAT_MODEL.md).

## The fault explorer

The attack lab shows that each check is necessary. It cannot see bugs in the
time between a check and its effect, and review found four of those after the lab
passed. So there is a second tool.

`explore` runs a workload once to number every point where a service touches its
disk, the network, a key store or guest storage. Then it repeats the workload for
each point and each event, injecting a crash, a revocation, lease expiry or a
failed fsync exactly there. Whatever happens, these must hold:

- nothing is acknowledged or released before its record is durable
- an acknowledged revocation is never forgotten and never followed by a release
- no plaintext is returned after a lease ends
- the customer never accepts a log that contradicts one it already answered for
- nothing waits on something the host can stall

To see whether it works, we put bugs back into the source and ran it again.

| Harmful bugs put back | Attack lab | Other tests | Explorer |
|---|---:|---:|---:|
| 4 timing bugs found in review | 0 | 0 | **4** |
| 1 missing check found in review | 0 | 0 | 0 |
| 8 planted for this experiment | 0 | 2 | **8** |

The comparison leaves out tests written in response to the review. We built the
explorer knowing these bugs, so this shows that it covers their kind, not that it
would find every bug. It cannot find a check nobody wrote.
[mutants_test.go](internal/explore/mutants_test.go) has each bug and reproduces
the table.

## What is real and what is simulated

| Real | Simulated |
|---|---|
| SEV-SNP report format and verification, tested on a report from AMD hardware | The machines in the demo, lab and benchmarks |
| Cryptography, Merkle proofs, fsynced ledgers, HTTP services | GPU evidence, which uses a simplified format rather than NVIDIA's |
| Vault Transit integration, tested against a Vault server in CI | |

This has not run on confidential GPUs, has not had a professional audit, and is
not ready to guard production weights.
[Trustee](https://github.com/confidential-containers/trustee) is the established
open source key broker for confidential containers.

## Performance

One laptop (i9-13900H, 20 threads, Windows) running the client, simulated
hardware and both services. Expect different numbers elsewhere.

| Encrypted container, 1 GiB in memory | 64 KiB chunks | 1 MiB chunks | 16 MiB chunks |
|---|---:|---:|---:|
| Decrypt, 20 workers | 22 GiB/s | 15 GiB/s | 8 GiB/s |
| Decrypt, 1 worker | 2.8 GiB/s | 2.9 GiB/s | 2.4 GiB/s |
| Random 4 KiB read, mean | 0.05 ms | 0.5 ms | 6 ms |

| Full key release, durable at both services | Leases/s | p50 | p99 |
|---|---:|---:|---:|
| 1 client | 67 | 15 ms | 22 ms |
| 32 clients | 304 | 97 ms | 196 ms |

The largest cost is checking the hardware's P-384 signatures, not the
post-quantum cryptography or the audit log. Run `go run ./cmd/weightlease bench`
to measure your machine.

## Read further

- [Design](docs/DESIGN.md): protocol, decisions, failure behavior, alternatives
- [Threat model](docs/THREAT_MODEL.md): who is trusted for what, accepted gaps
- [Alerts](deploy/alerts.yaml): SLO burn rate and log misbehavior rules
- [Attack lab source](internal/lab/attacks.go)

| Package | Role |
|---|---|
| `internal/attest`, `internal/policy` | Evidence verification, authorization |
| `internal/broker`, `internal/custodian`, `internal/gate` | The two services and their shared admission path |
| `internal/keeper` | Lease handling inside the guest |
| `internal/container` | Encrypted random-access weight format |
| `internal/ledger`, `internal/keys`, `internal/sign` | Merkle journal, split keys and Vault, hybrid signatures |
| `internal/sim`, `internal/lab` | Simulated hardware, attacks |
| `internal/explore` | Fault injection at every step |
| `internal/server` | Standalone services, deployment setup and client commands |

Apache-2.0.
