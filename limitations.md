# Security scope and limitations

- The syscall table is a software convention. There is no MMU/MPU-enforced user/kernel separation in this firmware image.
- Application code and kernel code share address space and can access shared RAM.
- Plaintext exists in RAM during unseal, processing and reseal.
- Demo keys are compiled into the source and must be considered public.
- The encrypted credential header (`secrets_encrypted.h`) was not included in the supplied files; Wi-Fi/NTRIP builds cannot be reproduced without the matching generated header.
- JSON is currently printed/prepared for transport; the source does not implement a completed HTTPS upload pipeline.
- Session ID and trace sequence are included as application-level anti-replay context, but the code comments state that they are not included in the HMAC entry payload.
- GPS data is contextual metadata, not proof of authentic location or resistance to GNSS spoofing.
- The ATGM336H module used in the design does not accept RTCM correction input; the NTRIP/RTK path is therefore an architectural demonstration rather than a complete RTK receiver.
- Cooperative AceRoutine scheduling remains in the application layer. Structural workflow branches can be represented, but inter-coroutine timing validation remains future work.
- The design is soft real-time and is not suitable for hard real-time safety-critical control.

## Future work

1. Move scheduling and sensitive operations into a stronger trusted boundary.
2. Add a host-side verifier for HMAC chain, data-flow constraints and temporal rules.
3. Define device-specific key provisioning, rotation and nonce persistence.
4. Add authenticated transport with server certificate validation.
5. Evaluate secure-element/TEE-backed key storage and hardware isolation.
6. Use a GNSS module with RTCM input for a complete RTK workflow.
