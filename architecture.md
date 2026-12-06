# Architecture

The firmware is organized into a public API header and one implementation translation unit.

- `include/sv_api.h`: public types, error codes, trace structures, syscall table and API declarations.
- `src/sv_firmware.cpp`: M5Stack ATOM S3 / ESP32-S3 platform integration, cryptographic implementation, trace manager, system-call dispatch table, demos and Arduino entry points.

The implementation and application layer intentionally remain in the same `.cpp` translation unit for this first cleanup. They currently share private `static` state (GPS, NTRIP client, trace internals and runtime registries). Splitting them into independent `.cpp` files without first defining explicit interfaces would break those dependencies or require a broader behavioral refactor.

```mermaid
flowchart TD
    APP["Application layer<br/>benchmarks, workflows, demos"]
    API["sv_kernel dispatch table"]
    CORE["SV-API kernel implementation"]
    VAL["Protected values<br/>AES-128-GCM"]
    TRACE["Execution trace<br/>HMAC-SHA256 chain"]
    HW["ATOM S3 peripherals / UART"]
    GPS["Atomic GPS Base / ATGM336H"]
    NTRIP["Optional Wi-Fi / NTRIP"]
    JSON["JSON + summary export"]
    APP --> API --> CORE
    CORE --> VAL
    CORE --> TRACE
    CORE --> HW
    CORE --> GPS
    CORE --> NTRIP
    TRACE --> JSON
```

The dispatch table is a software interface, not a hardware-enforced privilege boundary. Application and kernel code are linked into one firmware image and share the same address space.
