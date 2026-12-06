# Changelog

## Repository cleanup — SV_API_VERSION 9

- Extracted public API declarations and shared data structures into `include/sv_api.h`.
- Moved firmware implementation and application demos into `src/sv_firmware.cpp`.
- Removed the development-history preamble from the source file and normalized revision labels in comments.
- Preserved the kernel and application in one translation unit because they share private static state.
- Added documentation for architecture, cryptographic design and security limitations.
- Removed Wokwi circuit artifacts so the repository focuses on the physical ATOM S3 target.
- Added a placeholder for the missing encrypted-credentials header; no credentials were fabricated.
- Made GPS and Wi-Fi/NTRIP activation explicit build flags instead of enabling them implicitly in every build.
