# iOS & macOS Free-Account Implementation Plan

> **For agentic workers:** Executing directly in this session per approved Approach 1 design.

**Goal:** Complete iOS and macOS host implementations so FreshWarden builds, signs, and runs on macOS and on a physical iOS device with a free Apple ID (Personal Team), keeping AutoFill/Passkey sources and CI validators intact.

**Architecture:** Synchronous C-callback Keychain bridge (`ios_secret_store.rs` ↔ `IosKeychainSecretStore.swift`) with automatic Rust static builds (`build_rust.sh`) and clean `Runner-PersonalTeam.entitlements` for iOS; native `NSPasteboard` privacy clipboard (`macos_clipboard.m`) and `UNUserNotificationCenter` (`com.freshwarden/desktop_native`) for macOS.

**Tech Stack:** Rust (`fw-frb`, `cc`), Objective-C (`AppKit`), Swift (`Security`, `LocalAuthentication`, `UserNotifications`), Flutter 3.50.4, Xcode 27.3.

**Spec:** [2026-12-28-ios-macos-free-account-design.md](../specs/2026-12-28-ios-macos-free-account-design.md)

## Tasks

- [x] Step 0: Record approved spec and plan docs.
- [x] Step 1: Add Rust `fw-frb` iOS Keychain C ABI synchronous bridge (`fw_ios_secret_store.h`, `ios_secret_store.rs`, `lib.rs`) + unit tests.
- [x] Step 2: Add macOS native privacy `NSPasteboard` (`build.rs`, `macos_clipboard.m`, `clipboard.rs`, `Cargo.toml`) + unique-pasteboard roundtrip test.
- [x] Step 3: Add macOS native desktop notifications (`app/macos/Runner/AppDelegate.swift`, `desktop_notification.dart`) + Flutter tests.
- [x] Step 4: Scaffold iOS Xcode project (`Runner.xcodeproj`, `Runner.xcworkspace`, `build_rust.sh`, `Runner-PersonalTeam.entitlements`, `IosKeychainSecretStore.swift`, `AppDelegate.swift`, `frb_bridge.dart`).
- [x] Step 5: Update `docs/mobile-architecture-and-signing.md` & `AGENTS.md`, and run full verification gates including `flutter build macos --release` and `flutter build ios --release --no-codesign`.
