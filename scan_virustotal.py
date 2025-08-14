import os
import hashlib
import time
import requests
from dotenv import load_dotenv

# Load API key from .env
load_dotenv()
API_KEY = os.getenv('VT_API_KEY')

# Extensions to check
EXTENSIONS = ['.exe', '.bat', '.cmd', '.ps1', '.vbs']

# Output file
INFECTED_FILE = 'infected files.txt'

# VirusTotal API endpoint
VT_URL = 'https://www.virustotal.com/api/v3/files/'
HEADERS = {'x-apikey': API_KEY}

# Get all drives
import string
from ctypes import windll

drives = []
bitmask = windll.kernel32.GetLogicalDrives()
for letter in string.ascii_uppercase:
    if bitmask & 1:
        drives.append(f'{letter}:\\')
    bitmask >>= 1

def get_file_hash(filepath):
    try:
        with open(filepath, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return None

def check_virustotal(file_hash):
    url = VT_URL + file_hash
    response = requests.get(url, headers=HEADERS)
    if response.status_code == 200:
        data = response.json()
        stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
        if stats.get('malicious', 0) > 0:
            return True
    return False

def scan_files():
    checked = 0
    infected_count = 0
    minute_start = time.time()
    minute_requests = 0
    with open(INFECTED_FILE, 'w') as out:
        for drive in drives:
            print(f"Scanning drive: {drive}")
            for root, _, files in os.walk(drive):
                for file in files:
                    if any(file.lower().endswith(ext) for ext in EXTENSIONS):
                        full_path = os.path.join(root, file)
                        print(f"Checking: {full_path}")
                        file_hash = get_file_hash(full_path)
                        if not file_hash:
                            print(f"Could not read file: {full_path}")
                            continue
                        # Rate limiting: 4 lookups/min
                        if minute_requests == 4:
                            elapsed = time.time() - minute_start
                            if elapsed < 60:
                                wait_time = 60 - elapsed
                                print(f"Rate limit reached, waiting {int(wait_time)} seconds...")
                                time.sleep(wait_time)
                            minute_start = time.time()
                            minute_requests = 0
                        result = check_virustotal(file_hash)
                        minute_requests += 1
                        if result:
                            print(f"INFECTED: {full_path}")
                            out.write(f'{full_path}\n')
                            infected_count += 1
                        else:
                            print(f"Clean: {full_path}")
                        checked += 1
                        if checked >= 500:
                            print('Daily quota reached.')
                            print(f'Total files checked: {checked}')
                            print(f'Total infected files found: {infected_count}')
                            return
    print(f'Total files checked: {checked}')
    print(f'Total infected files found: {infected_count}')

if __name__ == '__main__':
    scan_files()
    print('Scan complete.')
