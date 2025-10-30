#!/usr/bin/env python3
"""
SecureDesk Startup Script
Starts all required backend services and the main Flask application
"""

import subprocess
import time
import sys
import os
import threading
import requests
from pathlib import Path

def check_service(url, name, timeout=5):
    """Check if a service is running"""
    try:
        response = requests.get(url, timeout=timeout)
        return response.status_code == 200
    except:
        return False

def start_service(command, name, cwd=None):
    """Start a service in the background"""
    print(f"Starting {name}...")
    try:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=True
        )
        return process
    except Exception as e:
        print(f"Failed to start {name}: {e}")
        return None

def main():
    print("🚀 Starting SecureDesk Platform...")
    print("=" * 50)
    
    # Check if backend directories exist
    backend_dir = Path("BE_DIV_B_SEM7-8_25-26-main")
    if not backend_dir.exists():
        print("❌ Backend directory not found!")
        print("Please ensure the BE_DIV_B_SEM7-8_25-26-main folder is in the current directory.")
        sys.exit(1)
    
    url_dir = backend_dir / "URL"
    file_dir = backend_dir / "ExecutableMonitor"
    
    processes = []
    
    # Start URL Analyzer (Port 8000)
    if not check_service("http://localhost:8000/docs", "URL Analyzer"):
        print("🔗 Starting URL Analyzer service...")
        url_process = start_service(
            f"{sys.executable} app.py",
            "URL Analyzer",
            cwd=str(url_dir)
        )
        if url_process:
            processes.append(("URL Analyzer", url_process))
            time.sleep(3)  # Give it time to start
    else:
        print("✅ URL Analyzer already running")
    
    # Start File Analyzer (Port 5000)
    if not check_service("http://localhost:5000/api/status", "File Analyzer"):
        print("📁 Starting File Analyzer service...")
        file_process = start_service(
            f"{sys.executable} server.py",
            "File Analyzer", 
            cwd=str(file_dir)
        )
        if file_process:
            processes.append(("File Analyzer", file_process))
            time.sleep(3)  # Give it time to start
    else:
        print("✅ File Analyzer already running")
    
    # Wait for services to be ready
    print("\n⏳ Waiting for services to be ready...")
    
    # Check URL Analyzer
    for i in range(10):
        if check_service("http://localhost:8000/docs", "URL Analyzer"):
            print("✅ URL Analyzer ready")
            break
        time.sleep(1)
    else:
        print("⚠️  URL Analyzer may not be ready")
    
    # Check File Analyzer
    for i in range(10):
        if check_service("http://localhost:5000/api/status", "File Analyzer"):
            print("✅ File Analyzer ready")
            break
        time.sleep(1)
    else:
        print("⚠️  File Analyzer may not be ready")
    
    print("\n🌐 Starting SecureDesk Web Application...")
    
    # Start main Flask app (Port 3000)
    try:
        main_process = subprocess.run([sys.executable, "app.py"], check=True)
    except KeyboardInterrupt:
        print("\n🛑 Shutting down services...")
        for name, process in processes:
            print(f"Stopping {name}...")
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        print("✅ All services stopped")
    except Exception as e:
        print(f"❌ Error running main application: {e}")
        # Clean up background processes
        for name, process in processes:
            process.terminate()

if __name__ == "__main__":
    main()