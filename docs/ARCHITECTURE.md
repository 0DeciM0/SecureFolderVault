# 🏗️ System Architecture & Code Reference

This document provides a deep dive into the code infrastructure of SecureFolderVault. The project uses a layered architecture to separate the User Interface from the Core Security Logic.

## 🧩 Architecture Overview

graph TD
    User[User] -->|Interacts| GUI[Python GUI (secure_vault.py)]
    GUI -->|Calls| Wrapper[Python DLL Wrapper (crypto_utils.py)]
    Wrapper -->|Loads| DLL[C++ Engine (vault_engine.dll)]
    DLL -->|Uses| WinAPI[Windows CNG API (bcrypt.dll)]
    DLL -->|Writes| Lock[Encrypted File (vault.lock)]
    DLL -->|Reads| Zip[Temp Zip (temp_vault.zip)]

## 📂 Codebase Breakdown

### 1. The Launcher: `Executive.py`
Role: Bootstrap & Environment Check.
- Why it exists: To ensure the user has a valid environment (Python libraries + MinGW compiler) before the app crashes with obscure errors.
- Functionality:
    - Checks for g++ availability.
    - Checks if customtkinter is installed.
    - Launches secure_vault.py.

### 2. The Frontend: `secure_vault.py`
Role: User Interface & Application Logic.
- Library: customtkinter.
- Key Classes:
    - SecureVaultApp: The main window controller.
- Workflow:
    - Locking:
        1. Compresses the vault/ folder into a ZIP.
        2. Calls crypto_utils.encrypt_file() to encrypt the ZIP.
        3. Deletes the original folder and ZIP, leaving only vault.lock.
    - Unlocking:
        1. Derives key from user password using crypto_utils.derive_key().
        2. Calls crypto_utils.decrypt_file() to decrypt vault.lock back to a ZIP.
        3. Extracts the ZIP and restores the vault/ folder.

### 3. The Bridge: `crypto_utils.py`
Role: Interoperability (Foreign Function Interface).
- Library: ctypes.
- Functionality:
    - Compilation: Automatically invokes g++ to compile Engine.cpp into vault_engine.dll if it doesn't exist.
    - Binding: Loads the DLL and defines C-compatible data types (c_char_p, POINTER, etc.) for function arguments.
    - Functions: Exposes derive_key, encrypt_file, and decrypt_file as native Python functions.

### 4. The Core: `Engine.cpp`
Role: High-Performance Cryptography.
- API: Windows Cryptography API: Next Generation (CNG) (bcrypt.h).
- Why C++?: Processing large files in pure Python can be slow. C++ allows direct memory manipulation and efficient block processing.
- Key Functions:
    - GenerateKey(): Uses PBKDF2-HMAC-SHA256 with 100,000 iterations to turn a text password into a strong 32-byte AES key.
    - EncryptData() / DecryptData():
        - Uses AES-256-CBC (Cipher Block Chaining).
        - Generates a random IV (Initialization Vector) for every encryption to ensure semantic security.
        - The IV is prepended to the output file (first 16 bytes) so it can be retrieved for decryption.

## 🛡️ Security Details

| Component | Standard |
| **Algorithm** | AES-256-CBC |
| **Key Derivation** | PBKDF2 (HMAC-SHA256, 100k iters) |
| **RNG** | Windows BCryptGenRandom (System Preferred) |
| **Padding** | PKCS#7 (handled by BCRYPT_BLOCK_PADDING) |
Technical Reference for Developers.
