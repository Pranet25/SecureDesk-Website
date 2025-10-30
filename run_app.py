#!/usr/bin/env python3
"""
Simple launcher for SecureDesk app
"""

import sys
import os

def main():
    print("🚀 SecureDesk Simple Launcher")
    print("=" * 40)
    
    try:
        # Import and run the app
        from app import app, init_db
        
        print("📊 Initializing database...")
        init_db()
        
        print("🌐 Starting web server...")
        print("📱 Open your browser to: http://localhost:8080")
        print("=" * 40)
        
        # Run with minimal configuration
        app.run(
            debug=True, 
            port=8080, 
            host='127.0.0.1',
            use_reloader=False  # Disable reloader to avoid permission issues
        )
        
    except Exception as e:
        print(f"❌ Error starting application: {e}")
        print("\n🔧 Troubleshooting tips:")
        print("1. Try running as administrator")
        print("2. Check if port 8080 is available")
        print("3. Use: python start_securedesk.py instead")
        return False
    
    return True

if __name__ == "__main__":
    main()