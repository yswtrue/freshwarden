# OS System Authentication Unlock Implementation Plan

> **For agentic workers:** Executing inline in this session per user approval. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade FreshWarden's opt-in biometric unlock into a unified cross-platform **OS System Authentication Unlock** (system password/PIN + biometrics) with optional auto-prompt when locked.

**Spec:** [2026-12-25-os-system-auth-unlock-design.md](../specs/2026-12-25-os-system-auth-unlock-design.md)

## Tasks

- [x] **Task 1:** Write approved design spec and implementation plan docs.
- [x] **Task 2:** Implement Linux Polkit `pkcheck` system authentication in `fw-frb` + `packaging/linux/com.freshwarden.unlock.policy` + `build-deb.sh` installation + unit tests.
- [x] **Task 3:** Add target-gated `unlock_with_host_verified_biometrics` FRB API + tests + run `flutter_rust_bridge_codegen generate`.
- [x] **Task 4:** Update Android (`MobilePlatformChannel.kt`), iOS (`AppDelegate.swift`), and macOS (`AppDelegate.swift`) native system auth channels.
- [x] **Task 5:** Wire mobile and macOS host-verified auth in `FrbFreshWardenBridge` + add `app/test/frb_bridge_auth_test.dart`.
- [x] **Task 6:** Add `autoPromptSystemAuthOnLock` setting, manual-vs-auto lock lifecycle, `LockScreen` loop-safe auto-prompt, `SettingsScreen` sub-toggle, `en`/`zh` localization, `PlatformCopy` updates, and Flutter tests.
- [x] **Task 7:** Run full verification suite (`ast-grep`, packaging/mobile validators, `cargo fmt/clippy/test/deny`, `dart/flutter analyze & test`).
