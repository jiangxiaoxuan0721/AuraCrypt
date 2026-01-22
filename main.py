#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AuraCrypt - Modern Hybrid Encryption System
Main entry point for the application
"""

import sys
import os

# Add src to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

try:
    from gui.main_window import AuraCryptApp
except ImportError as e:
    print(f"Failed to import GUI: {e}")
    print("\nPlease install required dependencies:")
    print("pip install -r requirements.txt")
    sys.exit(1)


def main():
    """Main application entry point"""
    try:
        # Initialize and run the GUI application
        app = AuraCryptApp()
        app.mainloop()
    except Exception as e:
        print(f"Application failed to start: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
