#!/usr/bin/env python3
# Merzmen-Guard (basic defensive scanner for Termux/Linux/Android)
# Usage: python3 merzmen_guard.py
# IMPORTANT: Run only on your own device. Backup before deleting anything.

import os, sys, subprocess, hashlib, shutil, time
from pathlib import Path

# Config
QUARANTINE_DIR = Path(os.environ.get("HOME","/sdcard")) / "Merzmen_Quarantine"
LOG_FILE = QUARANTINE_DIR / "merzmen_log.txt"
SUSPICIOUS_KEYWORDS = [
    b"keylogger", b"spy", b"monitor", b"recorder", b"steal", b"backdoor",
    b"rat", b"persistence", b"sms", b"hook", b"capture", b"screen", b"record"
]
SUSPICIOUS_NAMES = [
    "xposed", "mobilespy", "mspy", "flexispy", "cerberus", "spy", "remote",
    "monitor", "backdoor", "wscript", "keylogger", "rat"
]
SCAN_PATHS = [
    Path("/sdcard"), Path("/storage/emulated/0"), Path("/data/local/tmp"),
    Path.home(), Path("/data/data")  # /data/data may need root to access
]
WHITELIST_PACKAGES = set([
    # Add package names you trust (android example)
    "com.android.settings", "com.android.phone", "com.termux"
])

# Helpers
def ensure_quarantine():
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    if not LOG_FILE.exists():
        LOG_FILE.write_text("Merzmen Guard Log\n\n")

def log(msg):
    t = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{t}] {msg}\n"
    LOG_FILE.write_text(entry, append=True) if hasattr(LOG_FILE, "write_text") else open(LOG_FILE, "a").write(entry)

def sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        return None

def is_text_file(path):
    try:
        with open(path, "rb") as f:
            chunk = f.read(2048)
        # crude check
        return b"\0" not in chunk
    except:
        return False

def scan_file_for_indicators(path: Path):
    try:
        name = path.name.lower()
        for token in SUSPICIOUS_NAMES:
            if token in name:
                return ("name", token.decode() if isinstance(token, bytes) else token)
        # check content for keywords if file is reasonably small or text
        if path.stat().st_size < 5_000_000 and is_text_file(path):
            with open(path, "rb", errors="ignore") as f:
                content = f.read()
            for kw in SUSPICIOUS_KEYWORDS:
                if kw in content.lower():
                    return ("content", kw.decode())
        # check exec bit
        if os.access(str(path), os.X_OK):
            return ("executable", "")
    except Exception as e:
        return None
    return None

def quarantine_file(path: Path):
    ensure_quarantine()
    try:
        target = QUARANTINE_DIR / f"{int(time.time())}_{path.name}"
        shutil.move(str(path), str(target))
        entry = f"QUARANTINE: {path} -> {target} (sha256={sha256_file(target)})"
        open(LOG_FILE, "a").write(entry + "\n")
        return True, entry
    except Exception as e:
        return False, f"Failed to quarantine {path}: {e}"

def scan_paths():
    found = []
    for base in SCAN_PATHS:
        if not base.exists():
            continue
        for root, dirs, files in os.walk(base, topdown=True):
            # optional: skip huge system folders if not root
            for fname in files:
                fpath = Path(root) / fname
                res = scan_file_for_indicators(fpath)
                if res:
                    found.append((fpath, res))
    return found

def list_running_processes():
    procs = []
    try:
        out = subprocess.check_output(["ps", "aux"], stderr=subprocess.DEVNULL).decode(errors="ignore")
        lines = out.splitlines()
        for ln in lines[1:]:
            parts = ln.split()
            if len(parts) > 10:
                pid = parts[1]
                cmd = " ".join(parts[10:])
                procs.append((pid, cmd))
    except Exception:
        # fallback for Android (toy)
        try:
            out = subprocess.check_output(["ps"], stderr=subprocess.DEVNULL).decode(errors="ignore")
            for ln in out.splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 9:
                    pid = parts[1]
                    cmd = " ".join(parts[8:])
                    procs.append((pid, cmd))
        except Exception:
            pass
    return procs

def list_installed_packages_android():
    pkgs = []
    try:
        out = subprocess.check_output(["pm", "list", "packages"], stderr=subprocess.DEVNULL).decode(errors="ignore")
        for ln in out.splitlines():
            if ln.startswith("package:"):
                pkgs.append(ln.split("package:")[1].strip())
    except Exception:
        pass
    return pkgs

# CLI
def show_menu():
    print("""
Merzmen-Guard
1) Quick scan (files + processes)
2) Full scan (may take long)
3) Show running processes
4) Show installed packages (Android)
5) Show quarantine & logs
6) Empty quarantine (manual confirm)
7) Exit
""")

def quick_scan():
    print("Running quick scan...")
    found = scan_paths()
    if not found:
        print("No suspicious files found in scanned paths.")
        return
    print(f"Found {len(found)} suspicious items:")
    for i,(p,res) in enumerate(found,1):
        kind, detail = res
        print(f"{i}. {p}  -> {kind} {detail}")
    for p,res in found:
        confirm = input(f"Quarantine {p}? (y/n) ")
        if confirm.lower().startswith("y"):
            ok, msg = quarantine_file(p)
            print(msg)

def full_scan():
    print("Starting full scan... (this may take long)")
    found = scan_paths()
    print(f"Scan complete. {len(found)} issues found.")
    for p,res in found:
        print(p, res)
    # optional: batch quarantine
    if found:
        yn = input("Quarantine all found files? (y/n) ")
        if yn.lower().startswith("y"):
            for p,_ in found:
                ok, msg = quarantine_file(p)
                print(msg)

def show_processes():
    procs = list_running_processes()
    print(f"Found {len(procs)} processes. (Showing first 50)")
    for pid,cmd in procs[:50]:
        print(pid, cmd)

def show_packages():
    pkgs = list_installed_packages_android()
    if not pkgs:
        print("No package manager found or no permission.")
        return
    suspicious = [p for p in pkgs if not any(w in p for w in WHITELIST_PACKAGES)]
    print(f"Installed packages: {len(pkgs)}; flagged (not in whitelist) sample:")
    for p in suspicious[:80]:
        print(p)

def show_quarantine():
    ensure_quarantine()
    items = list(QUARANTINE_DIR.iterdir())
    if not items:
        print("Quarantine is empty.")
        return
    for it in items:
        print(it.name)

def empty_quarantine():
    ensure_quarantine()
    yn = input("Are you SURE you want to permanently DELETE all quarantined files? (type DELETE) ")
    if yn == "DELETE":
        for it in QUARANTINE_DIR.iterdir():
            try:
                if it.is_file():
                    it.unlink()
                elif it.is_dir():
                    shutil.rmtree(it)
            except Exception as e:
                print("Failed to delete", it, e)
        print("Quarantine emptied.")
    else:
        print("Canceled.")

def main():
    ensure_quarantine()
    while True:
        show_menu()
        choice = input("Choice> ").strip()
        if choice == "1":
            quick_scan()
        elif choice == "2":
            full_scan()
        elif choice == "3":
            show_processes()
        elif choice == "4":
            show_packages()
        elif choice == "5":
            show_quarantine()
        elif choice == "6":
            empty_quarantine()
        elif choice == "7":
            print("Exiting.")
            break
        else:
            print("Invalid option.")

if __name__ == "__main__":
    main()