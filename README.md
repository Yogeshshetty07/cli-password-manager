# 🔐 PassFort — CLI Password Manager

**AES-256-GCM Encrypted Password Vault** — A secure, feature-rich command-line password manager built in Python.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔒 **AES-256-GCM Encryption** | Industry-standard authenticated encryption with tamper detection |
| 🔑 **PBKDF2-HMAC-SHA256** | 600,000 iteration key derivation (OWASP recommended) |
| 🎲 **Password Generator** | Random passwords & diceware-style passphrases |
| 🛡️ **Strength Analyzer** | Entropy-based scoring with actionable feedback |
| 🔍 **Security Audit** | Detect weak, reused, and old passwords |
| 📋 **Clipboard Integration** | Auto-clearing clipboard (15s timeout) |
| 📤 **Export / Import** | Encrypted vault backup & merge |
| 🎨 **Rich Terminal UI** | Beautiful panels, tables, spinners, and color-coded output |

---

## 📦 Installation

```bash
cd cli-password-manager
pip install -r requirements.txt
```

### Dependencies
- `cryptography` — AES-256-GCM + PBKDF2
- `rich` — Beautiful terminal formatting
- `pyperclip` — Clipboard access

---

## 🚀 Quick Start

### Interactive Mode (Recommended)
```bash
python main.py
```
This launches the full interactive menu. On first run, it will guide you through creating a new vault.

### Subcommands
```bash
python main.py init                 # Create a new vault
python main.py open                 # Open vault (interactive)
python main.py add                  # Add a new credential
python main.py get <service>        # Retrieve a password
python main.py list                 # List all entries
python main.py search <query>       # Search vault
python main.py edit <service>       # Edit an entry
python main.py delete <service>     # Delete an entry
python main.py generate             # Standalone password generator
python main.py audit                # Run security health scan
python main.py export               # Export vault backup
python main.py import               # Import from another vault
```

### Custom Vault Location
```bash
python main.py --vault-path ./my_vault.enc open
```

---

## 🔐 Security Architecture

```
Master Password
       │
       ▼
┌──────────────────────┐
│  PBKDF2-HMAC-SHA256  │  600,000 iterations + random 128-bit salt
│  Key Derivation       │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│    AES-256-GCM       │  Authenticated Encryption (AEAD)
│  Encrypt / Decrypt    │  96-bit nonce + 128-bit auth tag
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│  vault.enc (JSON)    │  Base64-encoded salt, nonce, ciphertext
│  Local Storage        │  Auto-backup on every write
└──────────────────────┘
```

- **Zero-knowledge**: Your master password never leaves your machine
- **Tamper detection**: GCM authentication tag catches any modification
- **No plaintext on disk**: All data is encrypted at rest

---

## 🧪 Running Tests

```bash
python test_vault.py
```

Tests cover:
- Key derivation correctness & determinism
- AES-256-GCM encrypt/decrypt round-trips
- Wrong password rejection (auth tag validation)
- Ciphertext tampering detection
- Vault CRUD (add, get, search, update, delete)
- Persistence across lock/unlock cycles
- Export/import between vaults
- Password generation (length, character classes, passphrases)
- Entropy calculation & strength scoring
- Vault security audit (weak, reused, old passwords)

---

## 📁 Project Structure

```
cli-password-manager/
├── main.py              # CLI entrypoint & interactive mode
├── crypto_engine.py     # AES-256-GCM encryption & key derivation
├── vault_manager.py     # Vault storage, CRUD, search, export/import
├── password_utils.py    # Password generator, strength, auditor
├── ui.py                # Rich terminal UI components
├── test_vault.py        # Automated test suite
├── requirements.txt     # Python dependencies
└── README.md            # This file
```

---

## 📝 License

MIT License — Use freely.
