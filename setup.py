#!/usr/bin/env python3
"""
Security Scanner PRO - Installation Script
Automatic dependency installation and application launcher
"""

import subprocess
import sys
import os
from pathlib import Path

def check_python_version():
    """Check if Python version is compatible"""
    if sys.version_info < (3, 8):
        print("❌ Error: Python 3.8 or higher is required!")
        print(f"Current version: {sys.version}")
        return False
    print(f"✅ Python version OK: {sys.version}")
    return True

def install_dependencies():
    """Install all required dependencies"""
    print("\n📦 Installing dependencies...")
    
    dependencies = [
        "ttkbootstrap",
        "reportlab", 
        "matplotlib",
        "requests",
        "beautifulsoup4"
    ]
    
    for dep in dependencies:
        print(f"📥 Installing {dep}...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", dep])
            print(f"✅ {dep} installed successfully")
        except subprocess.CalledProcessError as e:
            print(f"❌ Error installing {dep}: {e}")
            return False
    
    print("✅ All dependencies installed successfully!")
    return True

def create_directories():
    """Create necessary directories"""
    print("\n📁 Creating directories...")
    
    directories = [
        "scan_results",
        "downloaded_files", 
        "logs",
        "exports"
    ]
    
    for dir_name in directories:
        try:
            os.makedirs(dir_name, exist_ok=True)
            print(f"✅ Created directory: {dir_name}")
        except Exception as e:
            print(f"❌ Error creating directory {dir_name}: {e}")
            return False
    
    print("✅ All directories created successfully!")
    return True

def launch_application():
    """Launch the Security Scanner PRO application"""
    print("\n🚀 Launching Security Scanner PRO...")
    
    try:
        # Try to launch GUI version first
        if "DISPLAY" not in os.environ:
            print("⚠️ Warning: No DISPLAY detected, launching console demo...")
            subprocess.run([sys.executable, "test_scanner_pro.py"])
        else:
            subprocess.run([sys.executable, "security_scanner_pro.py"])
    except Exception as e:
        print(f"❌ Error launching application: {e}")
        return False
    
    return True

def main():
    """Main installation process"""
    print("╔" + "═"*70 + "╗")
    print("║" + " "*20 + "🔍 SECURITY SCANNER PRO 🔍" + " "*20 + "║")
    print("║" + " "*15 + "Automatic Installation & Launcher" + " "*15 + "║")
    print("╚" + "═"*70 + "╝")
    
    print("\n🎯 Starting installation process...")
    
    # Step 1: Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Step 2: Install dependencies
    if not install_dependencies():
        sys.exit(1)
    
    # Step 3: Create directories
    if not create_directories():
        sys.exit(1)
    
    # Step 4: Launch application
    print("\n" + "="*70)
    print("🎉 Installation completed successfully!")
    print("="*70)
    
    choice = input("\nWould you like to launch Security Scanner PRO now? (y/n): ").lower()
    if choice in ['y', 'yes', 'да']:
        launch_application()
    else:
        print("\n✅ Installation complete! Run 'python security_scanner_pro.py' to start.")
    
    print("\n📚 Documentation available in: README_PRO.md")
    print("🧪 Test console version with: python test_scanner_pro.py")

if __name__ == "__main__":
    main()