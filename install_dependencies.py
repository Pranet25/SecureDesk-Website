#!/usr/bin/env python3
"""
Installation script for SecureDesk dependencies
"""

import subprocess
import sys
import os

def install_package(package):
    """Install a package using pip"""
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", package])
        print(f"✓ Successfully installed {package}")
        return True
    except subprocess.CalledProcessError:
        print(f"✗ Failed to install {package}")
        return False

def main():
    print("SecureDesk Dependency Installer")
    print("=" * 40)
    
    # Check if requirements.txt exists
    if not os.path.exists('requirements.txt'):
        print("Error: requirements.txt not found!")
        return
    
    # Read requirements
    with open('requirements.txt', 'r') as f:
        packages = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    
    print(f"Installing {len(packages)} packages...")
    print()
    
    failed_packages = []
    
    for package in packages:
        if not install_package(package):
            failed_packages.append(package)
    
    print()
    print("Installation Summary:")
    print(f"✓ Successfully installed: {len(packages) - len(failed_packages)} packages")
    
    if failed_packages:
        print(f"✗ Failed to install: {len(failed_packages)} packages")
        print("Failed packages:")
        for package in failed_packages:
            print(f"  - {package}")
        print()
        print("Note: Some packages may require system-level dependencies.")
        print("For scapy on Windows, you may need to install Npcap or WinPcap.")
        print("For python-magic, you may need to install libmagic.")
    else:
        print("All packages installed successfully!")
    
    print()
    print("You can now run SecureDesk with: python start_securedesk.py")

if __name__ == "__main__":
    main()