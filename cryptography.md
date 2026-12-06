# Cryptographic design

## AES-128-GCM for protected values

The kernel seals scalar values with AES-128-GCM. The scalar blob layout is:

| Field | Size |
|---|---:|
| Nonce | 12 bytes |
| Ciphertext | 4 bytes |
| Authentication tag | 16 bytes |
| Total | 32 bytes |

The packed `sv_hdr_t` (44 bytes) is authenticated as Additional Authenticated Data (AAD). It is not encrypted, but changing authenticated metadata makes GCM authentication fail during unseal.

The nonce is formed from a 4-byte per-session salt and a 64-bit monotonically increasing counter. This prevents reuse within one boot/session if the counter is not reset or allowed to wrap while the same key is in use. The security of cross-session uniqueness depends on how the salt and key are provisioned. The current firmware's demo key and in-RAM counter/salt lifecycle are not a production key-management design.

Variable-length blocks use the same nonce/AAD/tag construction, with ciphertext length determined by the input buffer (maximum 256 bytes).

## HMAC-SHA256 for the execution trace

Each trace entry is represented by a 32-byte payload containing operation code, runtime IDs, logical variable/source IDs, metadata, `delta_us` and `delta_api_us`.

The chain update is:

```text
tag[i] = HMAC-SHA256(K_trace, tag[i-1] || payload[i])
```

This is a keyed, tamper-evident chain. It is not a blockchain: there is no distributed consensus or replicated ledger. The chain does not encrypt trace metadata.

## Two timing values

- `delta_us`: elapsed time since the preceding recorded operation.
- `delta_api_us`: measured execution time inside the current API.
- `delta_gap_us = delta_us - delta_api_us`: derived inter-API interval.

The values support temporal plausibility checks, but they do not prove wall-clock time or provide a tamper-proof clock.

## Credentials and keys

The code imports `secrets_encrypted.h`, which was not part of the uploaded source. The public sketch also contains fixed demonstration `K_data` and `K_trace` arrays. Treat those key values as public test material; never reuse them in a real device.

Build-time encryption of credentials does not make an embedded master key unextractable. The source itself acknowledges that flash/JTAG extraction is possible without hardware-backed protection such as a secure element, TEE or suitable flash-encryption configuration.
