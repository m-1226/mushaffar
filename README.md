# Mushaffar (مُشفّر)

**Offline-first encrypted password vault & UTC-synced 2FA authenticator** for **iOS, Android, macOS, and Windows**.

> Official distribution & verification repository for Mushaffar releases, security documentation, and tester feedback.

---

## Downloads

- **macOS (Universal Notarized `.dmg`) & Windows (`.zip`)**: [Latest GitHub Releases](https://github.com/m-1226/mushaffar/releases)
- **iOS**: [App Store](https://apps.apple.com/app/id6753790987)
- **Android**: [Google Play](https://play.google.com/store/apps/details?id=kryptor.app)
- **Pro License (Desktop & Auto Cloud Sync)**: [Gumroad](https://mahmoudashraf.gumroad.com/l/mushaffar) · [WhatsApp (Egypt)](https://wa.link/ywzc2c)

---

## Security & Cryptography Architecture

Mushaffar is designed around an **offline-first, zero-knowledge** architecture—no central password database exists on our servers.

### 1. Key Derivation & Encryption Versioning (`v1` → `v2` → `v3`)

Mushaffar maintains full backward compatibility so older backups never break, while all newly created backups and sync uploads automatically use the latest cryptographic standard:

| Format | Key Derivation (KDF) | Encryption | Integrity / Auth | Status |
|---|---|---|---|---|
| `v1` *(Legacy)* | 100,000-round iterated SHA-256 + 32-byte salt | AES-256 (CTR/SIC) | — | Read-only restore compatibility |
| `v2` | **Argon2id v1.3** (`32 MB`, `iterations: 2`, `lanes: 2`) + 32-byte random salt | AES-256 (CTR/SIC) | **HMAC-SHA256** (constant-time) | Read-only restore compatibility |
| **`v3` *(Current)*** | **Argon2id v1.3** (`64 MB`, `iterations: 3`, `lanes: 4`) + 32-byte `Random.secure()` salt | **AES-256 (CTR/SIC)** + 16-byte random IV | **HMAC-SHA256** verified in constant time before decryption | **Default for all new backups & Drive sync** |

- **Master PIN Protection (`1.5.2+`):** Uses **Argon2id v1.3 (`64 MB`, `iterations: 3`, `lanes: 4`)** executed off the UI thread (`Isolate`), constant-time hash comparison, and a 5-attempt lockout. Legacy `v1` PINs are silently upgraded to `v2` Argon2id on first successful unlock without requiring a reset.

### 2. Local Platform Storage
- **Android:** Hardware-backed `EncryptedSharedPreferences` (`AES256-SIV` keys + `AES256-GCM` values via Android Keystore), `FLAG_SECURE` screen protection, `allowBackup="false"`, and domain-matched Autofill Service.
- **iOS / macOS:** OS Keychain storage (`UIApplicationSupportsSecureView` on iOS; hardened Developer ID notarized builds on macOS).
- **Windows:** Windows DPAPI protected local storage.

### 3. Cross-Device Sync & 2FA Authenticator
- **Zero-Knowledge Sync:** Encrypted `.mushaffar` (`v3`) payloads are written strictly to the user's own private Google Drive (`drive.appdata` / `drive.file`). Notification triggers contain only device IDs and timestamps—never credentials or keys.
- **DST-Immune 2FA (RFC 6238 TOTP):** Automatically verifies true UTC time against independent HTTPS `Date` headers so 2FA codes stay valid across winter/summer Daylight Saving Time transitions (e.g., Egypt) and device clock drift.

---

## Reporting Issues & Tester Feedback

Found a bug or have a security question? Open an issue in the [Issues tab](https://github.com/m-1226/mushaffar/issues).

---

*Copyright © 2026 Mahmoud Ashraf. All rights reserved.*
