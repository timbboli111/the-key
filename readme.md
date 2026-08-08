# 🔐 The Key

**The Key** is a lightweight local encrypted vault and note manager written in Go.

It allows you to create multiple independent encrypted vaults, each protected by its own password. Your vault data is encrypted locally using **AES-256-GCM**, while passwords are processed through **Argon2id** to derive the encryption key.

The application is designed to keep sensitive notes stored locally rather than in plaintext.

> **Current version: 2.0**

---

## ✨ Features

- 🔐 AES-256-GCM authenticated encryption
- 🛡️ Argon2id password-based key derivation
- 🧂 Unique random salt for each vault save
- 🔑 Independent password for every vault
- 📁 Multiple `.enc` vaults supported
- 📝 Add, view, delete, and search notes
- 🔄 Switch between vaults without restarting the application
- 📋 Copy selected notes to the Windows clipboard
- 💾 Export encrypted vault backups
- ⚡ Atomic vault file writing using temporary files
- 🧹 Sensitive byte buffers are explicitly wiped after use
- 🚫 No plaintext vault database
- 🖥️ Lightweight Windows command-line application
- 📦 Portable vault files

---

## 🔒 How The Encryption Works

The Key does not store your password inside the vault file.

When a vault is created or saved, a random salt is generated and combined with the password using Argon2id.

The resulting 256-bit key is then used with AES-256-GCM to encrypt the vault contents.

```text
Password ─────┐
              ├──► Argon2id ──► 256-bit Encryption Key
Random Salt ──┘
                            │
                            ▼
                       AES-256-GCM
                            │
                            ▼
                     <vault-name>.enc
