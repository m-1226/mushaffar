# Security Policy & Verification Guide

## 1. Threat Model & Guarantees

Mushaffar is an **offline-first** password manager and 2FA authenticator:

- **Zero central password server:** Mushaffar does not operate a server holding your vault.
- **Zero-knowledge sync:** When Google Drive auto-sync is enabled, your vault is encrypted on-device into a `v3` `.mushaffar` blob before upload to your own Google Drive (`drive.appdata` / `drive.file`).
- **Sync notification metadata only:** Firestore sync triggers carry only device identifiers and server timestamps so other devices know to pull your updated encrypted Drive file.

## 2. Cryptographic Specification

### Backup & Sync Format (`v1` → `v2` → `v3`)

| Version | Prefix | Salt | IV | KDF | Cipher | Integrity |
|---|---|---|---|---|---|---|
| `v1` *(Legacy)* | *(none)* | 32B random | 16B random | 100,000 × SHA-256 | AES-256 (CTR/SIC) | None |
| `v2` | `v2` (2B) | 32B random | 16B random | Argon2id v1.3 (`32 MB`, `t=2`, `p=2`) | AES-256 (CTR/SIC) | HMAC-SHA256 (32B, constant-time) |
| **`v3` *(Current)*** | `v3` (2B) | 32B `Random.secure()` | 16B random | **Argon2id v1.3 (`64 MB`, `t=3`, `p=4`)** | **AES-256 (CTR/SIC)** | **HMAC-SHA256 (32B, constant-time before decrypt)** |

Payload layout (`v2`/`v3`, Base64-encoded):
`[2B version ("v2" | "v3")] || [32B salt] || [16B IV] || [ciphertext...] || [32B HMAC-SHA256(key, ciphertext)]`

### Master PIN (`1.5.2+`)
- Derived with **Argon2id v1.3 (`64 MB`, `t=3`, `p=4`)** + 32-byte random salt inside a background `Isolate`.
- Verified using constant-time byte comparison (`_constantTimeEquals`) with a 5-attempt lockout.
- Legacy `v1` PIN hashes are automatically upgraded to `v2` Argon2id on successful unlock.

### 2FA Authenticator (RFC 6238 TOTP)
- Supports SHA1 / SHA256 / SHA512 and 6–8 digits.
- Synchronizes true UTC via independent HTTPS `Date` headers (`google.com/generate_204`, `cloudflare.com`, fallback `apple.com`) requiring 2-source agreement within 5s, protecting codes from device clock drift and DST transitions (e.g., Egypt summer/winter time).

## 3. How Independent Testers Can Verify the Official App

1. **Verify the `.mushaffar` backup file format yourself:**
   Export any `.mushaffar` backup from the shipped iOS, Android, macOS, or Windows app and decrypt/verify it independently with:
   ```bash
   cd security-core
   dart pub get
   dart run bin/verify_backup.dart /path/to/backup.mushaffar
   ```
2. **Verify network traffic (zero exfiltration):**
   Run Proxyman, mitmproxy, Wireshark, or Little Snitch while unlocking, adding credentials, generating TOTP codes, and syncing:
   - Offline mode produces zero vault network traffic.
   - TOTP UTC sync sends only header-only `HEAD` requests (`google.com/generate_204`, `cloudflare.com`).
   - Breach audit uses k-anonymity (5-character SHA-1 prefix only).
   - Cloud sync uploads only Base64-encoded `v3` `.mushaffar` ciphertext to `googleapis.com`.
   - Desktop Pro license activation/verification (`activateLicense` / `checkLicense` on `us-central1-kryptor-app.cloudfunctions.net`) sends only your Gumroad license key and/or the email address bound to that license—never passwords, Master PINs, TOTP secrets, or vault data.
3. **Verify release binary integrity:**
   Compare downloaded release installers against the SHA-256 checksums published with each release.

## 4. Rules of Engagement & Reporting a Vulnerability

- **In Scope:** Local testing on your own device using dummy/test vaults, independent verification of `.mushaffar` exports, and static review of `security-core/`.
- **Out of Scope:** Automated scanning, stress testing, or brute-forcing live cloud endpoints (Firebase, Cloud Functions, Gumroad), and social engineering.
- **Responsible Disclosure:** Please report suspected security issues privately before public disclosure (open a lightweight issue in [GitHub Issues](https://github.com/m-1226/mushaffar/issues) requesting private contact, or reach out via the official contact link on the store/website—**never** post real passwords, `.mushaffar` backups containing personal data, or license keys publicly).
