#!/usr/bin/env python3
"""
Gemini API Configuration Helper
Helps users configure their Gemini API key for AI-powered analysis
"""

import os
import json
from pathlib import Path

def setup_gemini_api():
    """Setup Gemini API key for the application"""
    print("🤖 Gemini AI Configuration")
    print("=" * 40)
    print("To enable AI-powered file analysis, you need a Gemini API key.")
    print("Get your free API key at: https://makersuite.google.com/app/apikey")
    print()
    
    api_key = input("Enter your Gemini API key (or press Enter to skip): ").strip()
    
    if not api_key:
        print("⚠️  Skipping Gemini configuration. AI analysis will be disabled.")
        return False
    
    # Set environment variable for current session
    os.environ["GEMINI_API_KEY"] = api_key
    
    # Save to .env file in ExecutableMonitor directory
    env_file = Path("BE_DIV_B_SEM7-8_25-26-main/ExecutableMonitor/.env")
    try:
        with open(env_file, "w") as f:
            f.write(f"GEMINI_API_KEY={api_key}\n")
        print(f"✅ API key saved to {env_file}")
    except Exception as e:
        print(f"⚠️  Could not save to .env file: {e}")
    
    # Also save to user profile database (will be used by Flask app)
    print("✅ Gemini API configured successfully!")
    print("🔍 AI-powered file analysis is now enabled.")
    return True

def check_gemini_config():
    """Check if Gemini API is configured"""
    # Check environment variable
    if os.getenv("GEMINI_API_KEY"):
        return True
    
    # Check .env file
    env_file = Path("BE_DIV_B_SEM7-8_25-26-main/ExecutableMonitor/.env")
    if env_file.exists():
        try:
            with open(env_file, "r") as f:
                content = f.read()
                if "GEMINI_API_KEY=" in content:
                    return True
        except:
            pass
    
    return False

if __name__ == "__main__":
    if check_gemini_config():
        print("✅ Gemini API is already configured!")
        reconfigure = input("Do you want to reconfigure? (y/N): ").strip().lower()
        if reconfigure == 'y':
            setup_gemini_api()
    else:
        setup_gemini_api()