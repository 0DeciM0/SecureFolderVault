#include <windows.h>
#include <vector>
#include <string>
#include <fstream>
#include <iostream>

// --- Manual Definitions for BCrypt to avoid missing header issues ---

#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define BCRYPT_SHA256_ALGORITHM L"SHA256"
#define BCRYPT_AES_ALGORITHM L"AES"
#define BCRYPT_CHAINING_MODE L"ChainingMode"
#define BCRYPT_CHAIN_MODE_CBC L"ChainingModeCBC"
#define BCRYPT_ALG_HANDLE_HMAC_FLAG 0x00000008
#define BCRYPT_BLOCK_PADDING 0x00000001
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002

typedef LONG NTSTATUS;
typedef PVOID BCRYPT_ALG_HANDLE;
typedef PVOID BCRYPT_KEY_HANDLE;
typedef PVOID BCRYPT_HANDLE;

typedef NTSTATUS (WINAPI *P_BCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE*, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS (WINAPI *P_BCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
typedef NTSTATUS (WINAPI *P_BCryptDeriveKeyPBKDF2)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *P_BCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *P_BCryptDestroyKey)(BCRYPT_KEY_HANDLE);
typedef NTSTATUS (WINAPI *P_BCryptEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef NTSTATUS (WINAPI *P_BCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef NTSTATUS (WINAPI *P_BCryptSetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *P_BCryptGenRandom)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);

// Global Function Pointers
static P_BCryptOpenAlgorithmProvider pBCryptOpenAlgorithmProvider = NULL;
static P_BCryptCloseAlgorithmProvider pBCryptCloseAlgorithmProvider = NULL;
static P_BCryptDeriveKeyPBKDF2 pBCryptDeriveKeyPBKDF2 = NULL;
static P_BCryptGenerateSymmetricKey pBCryptGenerateSymmetricKey = NULL;
static P_BCryptDestroyKey pBCryptDestroyKey = NULL;
static P_BCryptEncrypt pBCryptEncrypt = NULL;
static P_BCryptDecrypt pBCryptDecrypt = NULL;
static P_BCryptSetProperty pBCryptSetProperty = NULL;
static P_BCryptGenRandom pBCryptGenRandom = NULL;

bool InitBCrypt() {
    if (pBCryptOpenAlgorithmProvider) return true; // Already loaded

    HMODULE hBcrypt = LoadLibraryA("bcrypt.dll");
    if (!hBcrypt) return false;

    pBCryptOpenAlgorithmProvider = (P_BCryptOpenAlgorithmProvider)GetProcAddress(hBcrypt, "BCryptOpenAlgorithmProvider");
    pBCryptCloseAlgorithmProvider = (P_BCryptCloseAlgorithmProvider)GetProcAddress(hBcrypt, "BCryptCloseAlgorithmProvider");
    pBCryptDeriveKeyPBKDF2 = (P_BCryptDeriveKeyPBKDF2)GetProcAddress(hBcrypt, "BCryptDeriveKeyPBKDF2");
    pBCryptGenerateSymmetricKey = (P_BCryptGenerateSymmetricKey)GetProcAddress(hBcrypt, "BCryptGenerateSymmetricKey");
    pBCryptDestroyKey = (P_BCryptDestroyKey)GetProcAddress(hBcrypt, "BCryptDestroyKey");
    pBCryptEncrypt = (P_BCryptEncrypt)GetProcAddress(hBcrypt, "BCryptEncrypt");
    pBCryptDecrypt = (P_BCryptDecrypt)GetProcAddress(hBcrypt, "BCryptDecrypt");
    pBCryptSetProperty = (P_BCryptSetProperty)GetProcAddress(hBcrypt, "BCryptSetProperty");
    pBCryptGenRandom = (P_BCryptGenRandom)GetProcAddress(hBcrypt, "BCryptGenRandom");

    return pBCryptOpenAlgorithmProvider && pBCryptDeriveKeyPBKDF2 && pBCryptEncrypt;
}

extern "C" {
    __declspec(dllexport) bool GenerateKey(const char* password, const char* salt, int saltLen, unsigned char* outKey, int keyLen) {
        if (!InitBCrypt()) return false;

        BCRYPT_ALG_HANDLE hAlg = NULL;
        NTSTATUS status = pBCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (!NT_SUCCESS(status)) return false;

        status = pBCryptDeriveKeyPBKDF2(
            hAlg,
            (PUCHAR)password, (ULONG)strlen(password),
            (PUCHAR)salt, (ULONG)saltLen,
            100000, 
            outKey, keyLen,
            0
        );

        pBCryptCloseAlgorithmProvider(hAlg, 0);
        return NT_SUCCESS(status);
    }

    __declspec(dllexport) bool EncryptData(const char* inputPath, const char* outputPath, const unsigned char* key, int keyLen) {
        if (!InitBCrypt()) return false;

        std::ifstream inFile(inputPath, std::ios::binary);
        if (!inFile) return false;
        std::vector<unsigned char> data((std::istreambuf_iterator<char>(inFile)), std::istreambuf_iterator<char>());
        inFile.close();

        BCRYPT_ALG_HANDLE hAlg = NULL;
        BCRYPT_KEY_HANDLE hKey = NULL;
        NTSTATUS status = 0;
        
        if (!NT_SUCCESS(pBCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0))) return false;

        if (!NT_SUCCESS(pBCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0))) {
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        if (!NT_SUCCESS(pBCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)key, keyLen, 0))) {
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        unsigned char iv[16];
        if (!NT_SUCCESS(pBCryptGenRandom(NULL, iv, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            pBCryptDestroyKey(hKey);
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        ULONG resultLen = 0;
        unsigned char ivCopy[16];
        memcpy(ivCopy, iv, 16);

        if (!NT_SUCCESS(pBCryptEncrypt(hKey, data.data(), (ULONG)data.size(), NULL, ivCopy, 16, NULL, 0, &resultLen, BCRYPT_BLOCK_PADDING))) {
            pBCryptDestroyKey(hKey);
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        std::vector<unsigned char> dataOut(resultLen);
        memcpy(ivCopy, iv, 16);

        if (!NT_SUCCESS(pBCryptEncrypt(hKey, data.data(), (ULONG)data.size(), NULL, ivCopy, 16, dataOut.data(), resultLen, &resultLen, BCRYPT_BLOCK_PADDING))) {
            pBCryptDestroyKey(hKey);
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        pBCryptDestroyKey(hKey);
        pBCryptCloseAlgorithmProvider(hAlg, 0);

        std::ofstream outFile(outputPath, std::ios::binary);
        if (!outFile) return false;
        outFile.write((char*)iv, 16);
        outFile.write((char*)dataOut.data(), resultLen);
        outFile.close();

        return true;
    }

    __declspec(dllexport) bool DecryptData(const char* inputPath, const char* outputPath, const unsigned char* key, int keyLen) {
        if (!InitBCrypt()) return false;

        std::ifstream inFile(inputPath, std::ios::binary);
        if (!inFile) return false;
        
        unsigned char iv[16];
        inFile.read((char*)iv, 16);
        if (inFile.gcount() != 16) return false;

        std::vector<unsigned char> data((std::istreambuf_iterator<char>(inFile)), std::istreambuf_iterator<char>());
        inFile.close();

        BCRYPT_ALG_HANDLE hAlg = NULL;
        BCRYPT_KEY_HANDLE hKey = NULL;

        if (!NT_SUCCESS(pBCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0))) return false;
        if (!NT_SUCCESS(pBCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0))) {
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
        if (!NT_SUCCESS(pBCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)key, keyLen, 0))) {
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        ULONG resultLen = 0;
        unsigned char ivCopy[16];
        memcpy(ivCopy, iv, 16);

        if (!NT_SUCCESS(pBCryptDecrypt(hKey, data.data(), (ULONG)data.size(), NULL, ivCopy, 16, NULL, 0, &resultLen, BCRYPT_BLOCK_PADDING))) {
            pBCryptDestroyKey(hKey);
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        std::vector<unsigned char> dataOut(resultLen);
        memcpy(ivCopy, iv, 16);

        if (!NT_SUCCESS(pBCryptDecrypt(hKey, data.data(), (ULONG)data.size(), NULL, ivCopy, 16, dataOut.data(), resultLen, &resultLen, BCRYPT_BLOCK_PADDING))) {
            pBCryptDestroyKey(hKey);
            pBCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        pBCryptDestroyKey(hKey);
        pBCryptCloseAlgorithmProvider(hAlg, 0);

        std::ofstream outFile(outputPath, std::ios::binary);
        if (!outFile) return false;
        outFile.write((char*)dataOut.data(), resultLen);
        outFile.close();

        return true;
    }
}
