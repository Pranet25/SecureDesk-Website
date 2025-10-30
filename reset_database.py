#!/usr/bin/env python3
"""
Database Reset Script for SecureDesk
Use this if you encounter database schema issues
"""

import os
import sqlite3
from datetime import datetime

def reset_database():
    """Reset the database by deleting and recreating it"""
    db_file = 'securedesk.db'
    
    print("🗑️ Resetting SecureDesk Database...")
    print("=" * 40)
    
    # Backup existing database if it exists
    if os.path.exists(db_file):
        backup_name = f"securedesk_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
        try:
            os.rename(db_file, backup_name)
            print(f"✅ Existing database backed up as: {backup_name}")
        except Exception as e:
            print(f"⚠️ Could not backup database: {e}")
            # Try to delete the file
            try:
                os.remove(db_file)
                print("✅ Removed existing database file")
            except Exception as e2:
                print(f"❌ Could not remove database file: {e2}")
                return False
    
    # Import and run the initialization
    try:
        from app import init_db
        init_db()
        print("✅ Database recreated successfully!")
        print("🚀 You can now run the application with: python app.py")
        return True
    except Exception as e:
        print(f"❌ Error recreating database: {e}")
        return False

if __name__ == "__main__":
    success = reset_database()
    if not success:
        print("\n💡 If problems persist, try manually deleting 'securedesk.db' and running the app again.")
    
    input("\nPress Enter to exit...")