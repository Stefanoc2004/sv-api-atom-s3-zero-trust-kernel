# SV-API — Embedded Zero-Trust Kernel

**Cryptographic runtime attestation prototype for the M5Stack ATOM S3 (ESP32-S3)**

[![Platform](https://img.shields.io/badge/platform-ESP32-blue)](https://www.espressif.com/)
[![Language](https://img.shields.io/badge/language-C%2B%2B-orange)](https://isocpp.org/)
[![Cryptography](https://img.shields.io/badge/crypto-AES--128--GCM%20%7C%20HMAC--SHA256-green)](https://www.nist.gov/)

SV-API is an academic embedded-systems prototype that protects application values and records selected runtime operations in a cryptographically linked execution trace. The objective is to produce evidence that can be inspected after execution for integrity, data-flow consistency and temporal plausibility.

> **Research prototype, not a production security kernel.** The API dispatch table is a software boundary within one firmware image; it does not provide hardware-enforced isolation or a complete trusted execution environment.

## Project links

- **Firmware API:** `include/sv_api.h`
- **Implementation and demos:** `src/sv_firmware.cpp`
- **Thesis:** *Certificazione crittografica dell’esecuzione di sistemi embedded: Kernel Zero-Trust per la validazione logica-temporale* — Stefano Cavoli

## At a glance

- AES-128-GCM sealing for scalar values and variable-length byte blocks.
- HMAC-SHA256 chained execution trace.
- Runtime object IDs and logical variable IDs for data-flow reconstruction.
- Two-level timing metadata: `delta_us` and `delta_api_us`.
- JSON trace export and compact summary export.
- Protected API dispatch table (`sv_kernel`).
- Button event handling through ISR/ring-buffer mechanisms.
- Cooperative application scheduling with AceRoutine.
- Optional LittleFS trace persistence.
- Optional AtomS3 / Atomic GPS Base integration.
- Optional Wi-Fi/NTRIP demonstration path.

## Architecture

![SV-API architecture](assets/architecture.svg)

The application calls the API through the `sv_kernel` function-pointer table. The implementation seals values, appends operation metadata to the trace and exposes JSON export routines.

The current cleanup separates the public API declarations into a header while keeping implementation and application code in one translation unit. This is deliberate: both sections currently share private static state. A deeper multi-file split should follow a tested interface refactor rather than a mechanical file move.

## Cryptographic workflow

![SV-API cryptographic workflow](assets/crypto-flow.svg)

### 1. AES-128-GCM — protected values

Scalar values are stored in authenticated encrypted blobs:

| Component | Size |
|---|---:|
| Nonce | 12 bytes |
| Ciphertext | 4 bytes |
| GCM tag | 16 bytes |
| **Total** | **32 bytes** |

The 44-byte `sv_hdr_t` is passed as Additional Authenticated Data (AAD). The header remains readable, but its authenticated fields cannot be modified without causing GCM verification to fail.

The nonce is composed of a 4-byte session salt and an 8-byte monotonic counter. Variable-length blocks use the same construction, with a maximum plaintext length of 256 bytes.

### 2. HMAC-SHA256 — execution trace

Each operation creates a trace entry containing the opcode, runtime input/output IDs, logical variable/source metadata and timing values.

```text
tag[i] = HMAC-SHA256(
    K_trace,
    tag[i-1] || payload[i]
)
```

Each tag authenticates the previous tag together with the current 32-byte payload. Editing or reordering an entry therefore invalidates subsequent chain verification, assuming the verifier uses the correct secret key and initial session state.

This is a **keyed tamper-evident log**, not a blockchain. It has no distributed consensus or replicated ledger.

### 3. Temporal evidence

The trace records two distinct measurements:

| Field | Meaning |
|---|---|
| `delta_us` | Time elapsed since the previous recorded API operation |
| `delta_api_us` | Execution time measured inside the current API |
| `delta_gap_us` | Derived interval outside the API: `delta_us - delta_api_us` |

This separation lets a verifier reason about API execution cost and delays between calls independently. It does not create a tamper-proof clock or prove absolute wall-clock time.

## API surface

The public interface in `sv_api.h` includes:

| Area | Representative API |
|---|---|
| Initialization | `sv_init`, `sv_calibrate`, `sv_init_var` |
| Protected values | `assign`, `assign_f` |
| Sensor I/O | `sv_read_temp_P3`, `sv_avg_lastN_temp_P3` |
| Button events | `sv_bind_button_P4`, `sv_poll_button_P4` |
| Arithmetic | `sv_add`, `sv_sub`, `sv_mul`, `sv_div`, `sv_inc` |
| Logic | `sv_gt`, `sv_lt`, `sv_eq` |
| Output | `sv_write_fan_P12` |
| Byte blocks | `sv_seal_bytes`, `sv_unseal_bytes`, `sv_block_free` |
| Trace | `sv_trace_export_json`, `sv_trace_export_summary` |
| Credentials | `sv_cred_unseal` |

The `sv_kernel` dispatch table is the intended application-facing entry point. Because the implementation runs as one firmware image without a hardware-enforced privilege boundary, this models a kernel interface architecturally rather than implementing OS-level isolation.

## Demonstration workflow

The application layer includes benchmarks and demonstrations for protected operations, sensor acquisition, button events, pipeline processing and byte-block sealing.

A representative processing pipeline is:

```mermaid
flowchart TD
    A["AVG_N<br/>Average recent temperature samples"]
    B["CONST<br/>Create threshold"]
    C["GT<br/>Compare average with threshold"]
    D["WRITE<br/>Update fan output on GPIO 12"]
    A --> B --> C --> D
    A -. input .-> C
    B -. input .-> C
```

The trace records the operations and the IDs linking their inputs and outputs, rather than only reporting the final LED/fan state.

## Hardware target and execution

The target board is the **M5Stack ATOM S3 (ESP32-S3)**. The GPS-oriented firmware path is designed for the **M5Stack Atomic GPS Base v2.0**, based on the ATGM336H GNSS module.

When `GPS_HARDWARE` is enabled, the firmware uses M5Unified and TinyGPSPlus and initializes UART1 on GPIO 5 (RX) and GPIO 6 (TX) at 115200 baud. GPS and Wi-Fi/NTRIP support remain optional build-time features.

The project owner reports that the firmware has been executed on an ATOM S3. This repository cleanup does not independently reproduce that hardware run, and it does not claim that every optional subsystem has been separately validated. Exact board package, build flags and dependency versions still need to be recorded for a reproducible build.

## Repository layout

```text
SV-API/
├── README.md
├── include/
│   ├── sv_api.h
│   └── secrets_encrypted.h.example
├── src/
│   └── sv_firmware.cpp
├── docs/
│   ├── architecture.md
│   ├── cryptography.md
│   └── limitations.md
└── assets/
    ├── architecture.svg
    └── crypto-flow.svg
```

## Build notes

The uploaded firmware includes `secrets_encrypted.h`, but that file was **not included** in the supplied source. The repository therefore contains only a template marker. The missing header contains encrypted credential blobs and must be generated locally from the original provisioning workflow.

- Do not commit real credentials or device-specific secrets.
- The source contains fixed demonstration `K_data` and `K_trace` arrays. Treat them as public test keys; never reuse them for deployment.
- `GPS_HARDWARE` and `WIFI_ENABLED` are build-time options. Enable `GPS_HARDWARE` for the ATOM S3 + Atomic GPS Base build, and `WIFI_ENABLED` only when the matching Wi-Fi/NTRIP dependencies and locally provisioned credentials are available.
- The exact dependency versions and the original credential provisioning process still need to be added before claiming a reproducible clean build.

No successful compilation is claimed for this documentation/refactoring package because the credential header and dependency lock/build configuration were not supplied.

## Security scope and limitations

1. **No hardware-enforced kernel/user isolation:** the dispatch table is a software convention in a single firmware image.
2. **Key extraction:** hardcoded demonstration keys are visible in firmware source/flash. Secure provisioning and hardware-backed key storage are required for deployment.
3. **Nonce lifecycle:** uniqueness must hold across all encryptions under a key. The current session salt/counter design requires a carefully specified key/session lifecycle, including reset and wraparound handling.
4. **Plaintext in RAM:** values are exposed briefly during unseal and processing.
5. **Transport:** JSON export is implemented, but a completed HTTPS upload with certificate validation is not.
6. **GPS trust:** GNSS metadata does not prove authenticity of location or resistance to spoofing.
7. **RTK limitation:** the ATGM336H module does not accept RTCM correction input; NTRIP is an architectural demonstration, not a complete RTK receiver.
8. **Temporal validation:** cooperative coroutine scheduling remains outside the trusted kernel boundary, limiting inter-coroutine timing guarantees.
9. **Real-time scope:** the design is soft real-time, not suitable for hard real-time safety-critical control.

More detail is available in [`docs/limitations.md`](docs/limitations.md).

## Roadmap

- [ ] Add the exact board/build configuration and dependency versions.
- [ ] Restore the encrypted credential header through a local provisioning process.
- [ ] Add host-side verification tests for HMAC-chain tampering and reordering.
- [ ] Add workflow/data-flow validation tests.
- [ ] Add temporal validation tests for `delta_us`, `delta_api_us` and `delta_gap_us`.
- [ ] Implement authenticated HTTPS transport.
- [ ] Evaluate secure-element or TEE-backed key storage.
- [ ] Refactor the implementation/application boundary into independent modules after tests are in place.

## Academic context

Developed as an academic project in embedded systems, runtime integrity and cryptographic execution evidence.

## License

No license has been selected. Until a license file is added, the default copyright rules apply.
