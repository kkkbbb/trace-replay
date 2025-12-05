# -*- coding: utf-8 -*-
"""
Script runner for IDA (Alt+F7).

Use this file when running as a script in IDA.
For plugin mode, IDA will load emu_client.py directly.
"""

import sys
import os

# Add parent directory to path for package imports
plugin_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(plugin_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

# Now import from package
from ida_plugin.client import EmuClient
from ida_plugin.highlight import clear_all_highlights
from ida_plugin.dialogs import EmuSetupDialog
from ida_plugin.forms import open_emu_views, close_emu_views, EmuRegForm
from ida_plugin.actions import register_actions, unregister_actions


def cleanup_emu():
    """Clean up all emulator resources."""
    print("[*] Cleaning up emulator resources...")

    client = EmuClient.instance()
    if client.connected:
        client.disconnect()
        print("[*] Disconnected from server")

    EmuClient._instance = None
    close_emu_views()
    print("[*] Closed emulator views")

    clear_all_highlights()
    print("[*] Cleared highlights")

    print("[+] Emulator cleanup complete")


# Set callbacks
EmuSetupDialog.open_views_callback = open_emu_views
EmuSetupDialog.cleanup_callback = cleanup_emu
EmuRegForm.cleanup_callback = cleanup_emu

# Register actions and show dialog
register_actions()
dialog = EmuSetupDialog()
dialog.exec()
