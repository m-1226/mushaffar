# Mushaffar (مُشفّر)

**No account required · Zero-knowledge sync · Offline-first encrypted password vault & UTC-synced 2FA authenticator** for **iOS, Android, macOS, and Windows**.

> Official distribution, cryptographic verification, and tester feedback repository for Mushaffar. See [LICENSE](./LICENSE) for audit-only terms.

---

## Downloads

- **macOS (Notarized `.dmg`) & Windows (`.zip`)**: [Latest GitHub Releases](https://github.com/m-1226/mushaffar/releases)
- **iOS**: [App Store](https://apps.apple.com/app/id6753790987)
- **Android**: [Google Play](https://play.google.com/store/apps/details?id=kryptor.app)
- **Pro License (Desktop & Auto Cloud Sync)**: [Gumroad](https://mahmoudashraf.gumroad.com/l/mushaffar) · [WhatsApp (Egypt)](https://wa.link/ywzc2c)

---

## Repository Contents

- [`SECURITY.md`](./SECURITY.md) — Threat model, `v1`→`v2`→`v3` cryptographic specification, and network/binary verification guide for testers.
- [`security-core/`](./security-core) — Verifiable cryptographic core, TOTP UTC sync logic, unit tests, and a standalone `.mushaffar` backup verifier CLI (`bin/verify_backup.dart`).
- [`LICENSE`](./LICENSE) — Proprietary & Audit-Only License (`All Rights Reserved`).

---

## Key Derivation & Encryption Summary (`v1` → `v2` → `v3`)

| Version | Key Derivation (KDF) | Encryption | Integrity / Auth | Status |
|---|---|---|---|---|
| `v1` *(Legacy)* | 100,000-round iterated SHA-256 + 32B salt | AES-256 (CTR/SIC) | — | Read-only restore compatibility |
| `v2` | **Argon2id v1.3** (`32 MB`, `t=2`, `p=2`) + 32B salt | AES-256 (CTR/SIC) | **HMAC-SHA256** (constant-time) | Read-only restore compatibility |
| **`v3` *(Current)*** | **Argon2id v1.3** (`64 MB`, `t=3`, `p=4`) + 32B `Random.secure()` salt | **AES-256 (CTR/SIC)** + 16B random IV | **HMAC-SHA256** (constant-time before decrypt) | **Default for all new backups & Drive sync** |

---

## Verify Official Backups & Tests Yourself

```bash
cd security-core
dart pub get
dart test
dart run bin/verify_backup.dart /path/to/your_backup.mushaffar
```

---

## Tester Feedback & Bug Reports

Open an issue in [Issues](https://github.com/m-1226/mushaffar/issues) with your OS/app version and steps to reproduce. (Under the Audit-Only [LICENSE](./LICENSE), pull requests are not merged—please share findings or suggestions via Issues.)
