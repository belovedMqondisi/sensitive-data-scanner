import os
import re

# ── Patterns to detect sensitive data ──────────────────────────────────────
PATTERNS = {
    "Email Address":        r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}',
    "Credit Card Number":   r'\b(?:\d[ -]?){13,16}\b',
    "Phone Number":         r'\b(\+?\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b',
    "IP Address":           r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
    "National ID (generic)":r'\b\d{2}[- ]?\d{6}[- ]?\d{1}\b',
}

# ── Scan a single file ──────────────────────────────────────────────────────
def scan_file(filepath):
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        for label, pattern in PATTERNS.items():
            matches = re.findall(pattern, content)
            if matches:
                findings.append((label, matches))
    except Exception as e:
        findings.append(("ERROR", [str(e)]))
    return findings

# ── Scan an entire folder ───────────────────────────────────────────────────
def scan_folder(folder_path):
    print(f"\n🔍 Scanning folder: {folder_path}\n")
    found_anything = False
    for root, dirs, files in os.walk(folder_path):
        for filename in files:
            if filename.endswith(('.txt', '.csv', '.log', '.html', '.json')):
                filepath = os.path.join(root, filename)
                results = scan_file(filepath)
                if results:
                    found_anything = True
                    print(f"⚠️  FILE: {filepath}")
                    for label, matches in results:
                        print(f"   [{label}] → {matches}")
                    print()
    if not found_anything:
        print("✅ No sensitive data found.")

# ── Entry point ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    folder = input("Enter the folder path to scan: ").strip()
    if os.path.isdir(folder):
        scan_folder(folder)
    else:
        print("❌ Invalid folder path. Please try again.")