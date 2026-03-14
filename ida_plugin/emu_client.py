# -*- coding: utf-8 -*-
"""
ARM64 Trace Replay Emulator - IDA Plugin Client

Main entry point for the IDA plugin.
"""

import idaapi

from .client import EmuClient
from .highlight import clear_all_highlights
from .dialogs import EmuSetupDialog
from .forms import open_emu_views, close_emu_views, EmuRegForm
from .actions import register_actions, unregister_actions


def cleanup_emu():
    """Clean up all emulator resources and exit.

    This function:
    - Disconnects from the server
    - Closes all emulator views
    - Clears highlights
    - Resets global state
    """
    print("[*] Cleaning up emulator resources...")

    # Disconnect client
    client = EmuClient.instance()
    if client.connected:
        client.disconnect()
        print("[*] Disconnected from server")

    # Reset client singleton
    EmuClient._instance = None

    # Close views
    close_emu_views()
    print("[*] Closed emulator views")

    # Clear all highlights
    clear_all_highlights()
    print("[*] Cleared highlights")

    # Remove emu segments and rebase back
    try:
        from .dialogs import cleanup_ida_segments
        cleanup_ida_segments()
    except Exception as e:
        import traceback
        print(f"[-] Cleanup segments error: {e}")
        traceback.print_exc()

    print("[+] Emulator cleanup complete")


# Set callbacks to avoid circular imports
EmuSetupDialog.open_views_callback = open_emu_views
EmuSetupDialog.cleanup_callback = cleanup_emu
EmuRegForm.cleanup_callback = cleanup_emu


class EmuPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "ARM64 Trace Replay Emulator"
    help = "Trace-driven ARM64 emulation"
    wanted_name = "Trace Replay Emulator"
    wanted_hotkey = "Ctrl+Shift+E"

    def init(self):
        register_actions()
        return idaapi.PLUGIN_OK

    def run(self, arg):
        dialog = EmuSetupDialog()
        dialog.exec()

    def term(self):
        """Called when plugin is unloaded."""
        unregister_actions()
        cleanup_emu()


def PLUGIN_ENTRY():
    return EmuPlugin()


# Run as script
if __name__ == "__main__":
    register_actions()
    dialog = EmuSetupDialog()
    dialog.exec()
