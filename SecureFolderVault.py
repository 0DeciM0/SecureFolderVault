import os
import sys
import subprocess
import shutil
import time
import threading
import stat
import ctypes
from ctypes import c_bool, c_char_p, POINTER, c_ubyte, c_int

# ==========================================
# CONFIGURATION & CONSTANTS
# ==========================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VAULT_DIR = os.path.join(os.path.expanduser("~"), "Desktop", "vault")
LOCK_FILE = os.path.join(BASE_DIR, "vault.lock")
SALT_FILE = os.path.join(BASE_DIR, "vault.salt")
DLL_NAME = "vault_engine.dll"
DLL_PATH = os.path.join(BASE_DIR, DLL_NAME)
CPP_SOURCE = os.path.join(BASE_DIR, "src", "Engine.cpp")

# Global Library Reference
_lib = None

# ==========================================
# 1. DEPENDENCY & ENVIRONMENT CHECKS (Executive)
# ==========================================

def check_dependencies():
    """Checks if required Python packages are installed."""
    print("[INFO] Checking Python dependencies...")
    try:
        import customtkinter
        print("[OK] customtkinter is installed.")
    except ImportError:
        print("[WARN] customtkinter is MISSING! Installing...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "customtkinter"])
        print("[OK] customtkinter installed successfully.")

def check_gpp_version(path):
    """Helper to check g++ version."""
    try:
        if not os.path.isfile(path): return None
        out = subprocess.check_output([path, "--version"], text=True, stderr=subprocess.STDOUT)
        first_line = out.splitlines()[0]
        if "MinGW-w64" in out or "x86_64" in out:
            return f"64-BIT ({first_line})"
        return f"32-BIT ({first_line})"
    except Exception as e:
        return f"ERROR ({e})"

def find_compiler():
    """Robustly searches for a 64-bit g++ compiler."""
    print("[INFO] Scanning for g++.exe...")
    
    # 1. Check PATH
    try:
        path_gpp_list = subprocess.check_output(["where.exe", "g++"], text=True).strip().splitlines()
        for p in path_gpp_list:
            ver = check_gpp_version(p)
            if "64-BIT" in str(ver):
                print(f"[OK] Found in PATH: {p}")
                return p
    except:
        pass

    # 2. Check Common Locations
    search_roots = [
        r"C:\Program Files\mingw-w64",
        r"C:\Program Files (x86)\mingw-w64",
        r"C:\mingw64",
        os.path.join(os.path.expanduser("~"), "mingw64"),
        os.path.join(os.path.expanduser("~"), "Downloads", "mingw64"),
        r"C:\MinGW64"
    ]
    
    for root in search_roots:
        if os.path.exists(root):
            for dirpath, _, filenames in os.walk(root):
                if "g++.exe" in filenames:
                    full_path = os.path.join(dirpath, "g++.exe")
                    ver = check_gpp_version(full_path)
                    if "64-BIT" in str(ver):
                        print(f"[OK] Found in Search: {full_path}")
                        return full_path
    
    print("[WARN] Could not find 64-bit g++. Please install MinGW-w64.")
    return None

# ==========================================
# 2. CRYPTO ENGINE LAYOUT (crypto_utils)
# ==========================================

def compile_engine():
    """Compiles the C++ engine if the DLL is missing."""
    if not os.path.exists(DLL_PATH):
        print(f"[INFO] Compiling {DLL_NAME}...")
        
        compiler_path = find_compiler()
        if not compiler_path:
            input("Press Enter to exit...")
            sys.exit(1)

        # Compile with -m64 and static linking
        cmd = f"\"{compiler_path}\" -shared -m64 -static -o \"{DLL_NAME}\" \"{CPP_SOURCE}\""
        result = subprocess.run(cmd, shell=True, cwd=BASE_DIR, capture_output=True, text=True)
        
        if result.returncode != 0:
            print("[ERR] Compilation Failed!")
            print(result.stderr)
            input("Press Enter to exit...")
            sys.exit(1)
        print("[OK] Compilation Successful.")

def load_crypto_lib():
    """Loads the DLL functions."""
    global _lib
    
    if not os.path.exists(DLL_PATH):
        compile_engine()

    try:
        _lib = ctypes.CDLL(DLL_PATH)
        
        # bool GenerateKey(const char* password, const char* salt, int saltLen, unsigned char* outKey, int keyLen)
        _lib.GenerateKey.argtypes = [c_char_p, c_char_p, c_int, POINTER(c_ubyte), c_int]
        _lib.GenerateKey.restype = c_bool

        # bool EncryptData(const char* inputPath, const char* outputPath, const unsigned char* key, int keyLen)
        _lib.EncryptData.argtypes = [c_char_p, c_char_p, POINTER(c_ubyte), c_int]
        _lib.EncryptData.restype = c_bool

        # bool DecryptData(const char* inputPath, const char* outputPath, const unsigned char* key, int keyLen)
        _lib.DecryptData.argtypes = [c_char_p, c_char_p, POINTER(c_ubyte), c_int]
        _lib.DecryptData.restype = c_bool
        
    except Exception as e:
        print(f"[ERR] Failed to load DLL: {e}")
        input("Press Enter to exit...")
        sys.exit(1)

def derive_key(password: str, salt: bytes) -> bytes:
    key_len = 32
    out_key = (c_ubyte * key_len)()
    success = _lib.GenerateKey(password.encode('utf-8'), salt, len(salt), out_key, key_len)
    if not success: raise ValueError("Key derivation failed.")
    return bytes(out_key)

def encrypt_file_wrapper(input_path: str, output_path: str, key: bytes) -> bool:
    key_len = len(key)
    c_key = (c_ubyte * key_len)(*key)
    return _lib.EncryptData(input_path.encode('utf-8'), output_path.encode('utf-8'), c_key, key_len)

def decrypt_file_wrapper(input_path: str, output_path: str, key: bytes) -> bool:
    key_len = len(key)
    c_key = (c_ubyte * key_len)(*key)
    return _lib.DecryptData(input_path.encode('utf-8'), output_path.encode('utf-8'), c_key, key_len)


# ==========================================
# 3. GUI APPLICATION (SecureVaultApp)
# ==========================================

class SecureVaultApp:
    def __init__(self):
        # Delayed import to ensure it's installed
        import customtkinter as ctk
        self.ctk = ctk
        
        self.ctk.set_appearance_mode("Dark")
        self.ctk.set_default_color_theme("blue")
        
        self.root = self.ctk.CTk()
        self.root.title("SecureVault Desktop")
        self.root.geometry("400x350")
        self.root.resizable(False, False)
        
        # Center window
        x = (self.root.winfo_screenwidth() - 400) // 2
        y = (self.root.winfo_screenheight() - 350) // 2
        self.root.geometry(f"400x350+{x}+{y}")

        self.key = None
        self.is_locked = True
        
        # Check Setup
        self.has_lock_file = os.path.exists(LOCK_FILE)
        if not os.path.exists(VAULT_DIR) and not self.has_lock_file:
            os.makedirs(VAULT_DIR)

        self.create_widgets()

    def run(self):
        self.root.mainloop()

    def create_widgets(self):
        # Header
        self.header = self.ctk.CTkLabel(self.root, text="SECURE VAULT", font=("Roboto", 24, "bold"))
        self.header.pack(pady=20)

        # Content Frame
        self.frame = self.ctk.CTkFrame(self.root)
        self.frame.pack(pady=10, padx=20, fill="both", expand=True)

        # Status
        self.status_label = self.ctk.CTkLabel(self.frame, text="Status: LOCKED", text_color="#ef4444", font=("Arial", 14))
        self.status_label.pack(pady=10)

        # Controls (Dynamic)
        self.control_frame = self.ctk.CTkFrame(self.frame, fg_color="transparent")
        self.control_frame.pack(fill="both", expand=True)
        
        self.show_login_ui()

    def show_login_ui(self):
        for widget in self.control_frame.winfo_children(): widget.destroy()

        self.pass_entry = self.ctk.CTkEntry(self.control_frame, placeholder_text="Master Password", show="*")
        self.pass_entry.pack(pady=10, padx=40, fill="x")

        self.login_btn = self.ctk.CTkButton(self.control_frame, text="Unlock", command=self.unlock_vault)
        self.login_btn.pack(pady=5)

    def show_vault_ui(self):
        for widget in self.control_frame.winfo_children(): widget.destroy()
        
        self.status_label.configure(text="Status: UNLOCKED", text_color="#22c55e")
        
        btn_open = self.ctk.CTkButton(self.control_frame, text="Open Folder", command=lambda: os.startfile(VAULT_DIR))
        btn_open.pack(pady=10)

        self.ctk.CTkLabel(self.control_frame, text="Don't forget to lock when done!", font=("Arial", 10)).pack(pady=5)

        btn_lock = self.ctk.CTkButton(self.control_frame, text="LOCK and EXIT", fg_color="#ef4444", hover_color="#dc2626", command=self.lock_vault)
        btn_lock.pack(pady=10)

    def get_salt(self):
        if os.path.exists(SALT_FILE):
            with open(SALT_FILE, "rb") as f: return f.read(16)
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f: f.write(salt)
        return salt

    def clear_vault_folder(self):
        """Safely clears the vault directory. Returns False if files are in use."""
        if not os.path.exists(VAULT_DIR):
            return True
            
        max_retries = 5
        for i in range(max_retries):
            try:
                def on_rm_error(func, path, exc_info):
                    os.chmod(path, stat.S_IWRITE)
                    func(path)

                shutil.rmtree(VAULT_DIR, onerror=on_rm_error)
                return True
            except PermissionError:
                if i < max_retries - 1:
                    time.sleep(0.5) 
                    continue
                else:
                    print(f"Error removing vault folder after retries: Permission Denied")
                    return False
            except Exception as e:
                print(f"Error removing vault folder: {e}")
                return False
        return False

    def backup_existing_vault(self):
        """Backs up the vault folder if it contains files (overwrite protection)."""
        if os.path.exists(VAULT_DIR) and os.listdir(VAULT_DIR):
             timestamp = int(time.time())
             backup_path = f"{VAULT_DIR}_backup_{timestamp}"
             try:
                 os.rename(VAULT_DIR, backup_path)
                 print(f"[INFO] Existing vault folder backed up to: {backup_path}")
                 return backup_path
             except Exception as e:
                 print(f"[WARN] Failed to backup existing folder: {e}")
                 return None

    def unlock_vault(self):
        password = self.pass_entry.get()
        if not password: return

        try:
            salt = self.get_salt()
            self.key = derive_key(password, salt)
            
            # If lock file exists, try to decrypt
            if os.path.exists(LOCK_FILE):
                self.status_label.configure(text="Decrypting...", text_color="#eab308")
                self.root.update()
                
                temp_zip = "temp_vault.zip"
                if decrypt_file_wrapper(LOCK_FILE, temp_zip, self.key):
                    # Unzip
                    backup = self.backup_existing_vault()
                    if backup:
                        self.status_label.configure(text=f"Backup made: {os.path.basename(backup)}", text_color="#eab308")
                        self.root.update()
                        time.sleep(1)
                        
                    self.clear_vault_folder()
                    if not os.path.exists(VAULT_DIR):
                        os.makedirs(VAULT_DIR)
                    
                    try:
                        shutil.unpack_archive(temp_zip, VAULT_DIR)
                        os.remove(temp_zip)
                        os.remove(LOCK_FILE) # Remove lock file while open
                        self.show_vault_ui()
                    except PermissionError:
                         self.status_label.configure(text="Error: Folder might be open!", text_color="#ef4444")
                    except Exception as e:
                        self.status_label.configure(text=f"Error: {e}", text_color="#ef4444")
                else:
                    self.status_label.configure(text="Invalid Password!", text_color="#ef4444")
            else:
                # First run or empty vault
                self.show_vault_ui()

        except Exception as e:
            self.status_label.configure(text=f"Error: {e}", text_color="#ef4444")
            print(e)
            import traceback
            traceback.print_exc()

    def lock_vault(self):
        self.status_label.configure(text="Locking...", text_color="#eab308")
        self.root.update()

        try:
            # 1. Zip folder
            base_name = "temp_vault"
            try:
                zip_path = shutil.make_archive(base_name, 'zip', VAULT_DIR) # creates temp_vault.zip
            except PermissionError:
                self.status_label.configure(text="Error: Files in use!", text_color="#ef4444")
                return

            # 2. Encrypt Zip
            if encrypt_file_wrapper(zip_path, LOCK_FILE, self.key):
                # 3. Cleanup
                os.remove(zip_path)
                
                if self.clear_vault_folder():
                    self.root.destroy()
                else:
                    self.status_label.configure(text="Locked. Please delete 'vault' manually.", text_color="#eab308")
                    self.login_btn.configure(text="Exit", command=self.root.destroy)
            else:
                self.status_label.configure(text="Encryption Failed!", text_color="#ef4444")

        except Exception as e:
             self.status_label.configure(text=f"Error: {e}", text_color="#ef4444")

# ==========================================
# 4. MAIN ENTRY POINT
# ==========================================

if __name__ == "__main__":
    os.system('color') # Enable ANSI colors
    print("========================================")
    print("   SecureFolderVault (Unified)          ")
    print("========================================")

    # 1. Check Deps
    check_dependencies()
    
    # 2. Load/Compile Engine
    load_crypto_lib()
    
    # 3. Launch UI
    print("\n[INFO] Launching UI...")
    app = SecureVaultApp()
    app.run()
