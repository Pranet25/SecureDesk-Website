import os
import re
import hashlib

# Try to import magic, but provide a fallback if it's not available
try:
    import magic
    MAGIC_AVAILABLE = True
except ImportError:
    MAGIC_AVAILABLE = False
    print("Warning: python-magic not available. Using basic file type detection.")

# Only truly dangerous extensions that should be flagged
HIGHLY_SUSPICIOUS_EXTENSIONS = [
    '.scr', '.pif', '.bat', '.cmd', '.ps1', '.vbs', '.hta', '.reg'
]

# Common safe extensions that should never be flagged
SAFE_EXTENSIONS = [
    '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.webp', '.svg',
    '.mp4', '.avi', '.mkv', '.mov', '.wmv', '.flv', '.webm', '.mp3', '.wav', '.flac',
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.rtf',
    '.zip', '.rar', '.7z', '.tar', '.gz', '.iso', '.dmg'
]

# Known malicious patterns (more specific)
MALICIOUS_PATTERNS = [
    rb'mimikatz', rb'PsExec', rb'procdump', rb'bloodhound', rb'sharphound',
    rb'powersploit', rb'empire', rb'metasploit', rb'cobalt.*strike',
    rb'wannacry', rb'petya', rb'notpetya', rb'ransomware',
    rb'keylogger', rb'backdoor', rb'trojan', rb'rootkit'
]

# Suspicious but not necessarily malicious patterns
SUSPICIOUS_PATTERNS = [
    rb'CreateRemoteThread', rb'WriteProcessMemory', rb'VirtualAllocEx',
    rb'SetWindowsHookEx', rb'GetAsyncKeyState', rb'FindWindow',
    rb'RegCreateKey.*HKEY_LOCAL_MACHINE.*Run', rb'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'
]

# Known safe file hashes (you can expand this with known good software)
KNOWN_SAFE_HASHES = set([
    # Add hashes of known safe files here
    # Example: 'd41d8cd98f00b204e9800998ecf8427e'  # Empty file hash
])

# Known malicious file hashes
KNOWN_MALICIOUS_HASHES = set([
    # Add known malicious hashes here
])

def predict_file(file_path):
    """
    Perform intelligent rule-based safety prediction on a file.
    Returns 'safe', 'suspicious', or 'malicious'
    """
    try:
        # Check if file exists
        if not os.path.exists(file_path):
            return "suspicious"
        
        # Get file info
        file_size = os.path.getsize(file_path)
        _, ext = os.path.splitext(file_path.lower())
        filename = os.path.basename(file_path).lower()
        
        # Calculate file hash
        file_hash = calculate_file_hash(file_path)
        
        # Check against known hashes first
        if file_hash in KNOWN_SAFE_HASHES:
            return "safe"
        if file_hash in KNOWN_MALICIOUS_HASHES:
            return "malicious"
        
        # Check if it's a known safe extension
        if ext in SAFE_EXTENSIONS:
            return "safe"
        
        # Check for highly suspicious extensions
        if ext in HIGHLY_SUSPICIOUS_EXTENSIONS:
            return "suspicious"
        
        # Check for suspicious filenames
        if is_suspicious_filename(filename):
            return "suspicious"
        
        # For executable files, do deeper analysis
        if ext in ['.exe', '.dll', '.msi']:
            return analyze_executable(file_path, file_size)
        
        # For script files, check content
        if ext in ['.js', '.vbs', '.ps1', '.py', '.pl']:
            return analyze_script(file_path)
        
        # Default to safe for other file types
        return "safe"
        
    except Exception as e:
        print(f"Error analyzing file {file_path}: {e}")
        return "suspicious"

def calculate_file_hash(file_path):
    """Calculate SHA256 hash of file"""
    try:
        hash_sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_sha256.update(chunk)
        return hash_sha256.hexdigest()
    except:
        return ""

def is_suspicious_filename(filename):
    """Check if filename contains suspicious patterns"""
    suspicious_names = [
        'crack', 'keygen', 'patch', 'hack', 'cheat', 'bot', 'rat',
        'backdoor', 'trojan', 'virus', 'malware', 'ransomware',
        'keylogger', 'stealer', 'miner', 'crypter', 'loader'
    ]
    
    for suspicious in suspicious_names:
        if suspicious in filename:
            return True
    return False

def analyze_executable(file_path, file_size):
    """Analyze executable files more carefully"""
    try:
        # Very large executables might be suspicious
        if file_size > 100 * 1024 * 1024:  # 100MB
            return "suspicious"
        
        # Very small executables might be suspicious
        if file_size < 1024:  # Less than 1KB
            return "suspicious"
        
        # Check file content for malicious patterns
        with open(file_path, 'rb') as f:
            # Read first 64KB for analysis
            content = f.read(65536)
            
            # Check for known malicious patterns
            for pattern in MALICIOUS_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    return "malicious"
            
            # Check for suspicious patterns
            suspicious_count = 0
            for pattern in SUSPICIOUS_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    suspicious_count += 1
            
            # If multiple suspicious patterns found
            if suspicious_count >= 3:
                return "suspicious"
            elif suspicious_count >= 1:
                return "suspicious"
        
        return "safe"
        
    except Exception:
        return "suspicious"

def analyze_script(file_path):
    """Analyze script files"""
    try:
        with open(file_path, 'rb') as f:
            content = f.read(10240)  # Read first 10KB
            
            # Check for malicious patterns
            for pattern in MALICIOUS_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    return "malicious"
            
            # Check for obfuscation or suspicious patterns
            if re.search(rb'eval\s*\(', content, re.IGNORECASE):
                return "suspicious"
            if re.search(rb'fromCharCode', content, re.IGNORECASE):
                return "suspicious"
            if re.search(rb'unescape\s*\(', content, re.IGNORECASE):
                return "suspicious"
        
        return "safe"
        
    except Exception:
        return "suspicious"