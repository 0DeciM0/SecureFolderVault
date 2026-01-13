# SecureFolderVault 🔒

**Modern, Secure, and Efficient Folder Locking System.**

SecureFolderVault is a hybrid Python/C++ application designed to securely lock and encrypt your personal folders. It combines the ease of use of a Modern Python GUI (using `customtkinter`) with the raw performance and security of a Native C++ Encryption Engine (using Windows CNG API).

## ✨ Features

- **🛡️ AES-256 Encryption**: Uses military-grade AES-256 CBC encryption via the Windows Native Cryptography API (CNG).
- **🚀 High Performance**: The core encryption engine is written in C++ for maximum speed, handling large files efficiently.
- **🎨 Modern UI**: Built with `customtkinter` for a sleek, dark-mode friendly user interface.
- **🔐 Password Derivation**: Uses PBKDF2-HMAC-SHA256 (100,000 iterations) to securely derive keys from your password.
- **📂 Easy Management**: Lock and unlock your designated vault folder with a single click.

## 🛠️ Requirements

- **OS**: Windows 10/11 (Required for Windows CNG API).
- **Python**: 3.8 or higher.
- **Dependencies**:
    - `customtkinter`
- **Compiler**: MinGW-w64 (`g++`) must be installed and added to PATH to compile the engine on first run.

## 📦 Installation

1.  **Clone the project**:
    git clone https://github.com/yourusername/SecureFolderVault.git
    cd SecureFolderVault

2.  **Install Python Dependencies**:
    pip install customtkinter

3.  **Setup C++ Compiler**:
    Ensure you have `g++` (MinGW) installed.
    - Check by running: `g++ --version` in your terminal.

## 🚀 Usage

You can start the application using the **Executive Launcher** (Recommended) or directly via the python script.

### Method 1: Executive Launcher (Recommended)
This script checks your environment and compiles the engine if necessary.

python SecureFolderVault.py

### Method 2: Direct Launch
python SecureFolderVault.py

### How to Use
1.  **First Run**: The app will compile `vault_engine.dll` automatically.
2.  **Set Password**: When you first lock the folder, your password sets the encryption key.
3.  **Unlock**: Enter the same password to unlock.
4.  **Vault Location**: The protected folder unlocks to `Desktop\vault`. When locked, it is stored as `vault.lock`.

## ⚠️ Important Notes
- **Do not lose your password!** There is no recovery mechanism. If you lose your password, your data in `vault.lock` is irretrievable.
- The encryption engine (`vault_engine.dll`) is compiled locally on your machine to ensure compatibility.

---
Developed as a Portfolio Project demonstrating Python and C++ Interoperability.
