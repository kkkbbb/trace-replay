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

# Reload all modules to pick up code changes without restarting IDA
import importlib
import ida_plugin.proto
import ida_plugin.client
import ida_plugin.highlight
import ida_plugin.dialogs
import ida_plugin.forms
import ida_plugin.actions
import ida_plugin.emu_client
for mod in [
    ida_plugin.proto, ida_plugin.client, ida_plugin.highlight,
    ida_plugin.dialogs, ida_plugin.forms, ida_plugin.actions,
    ida_plugin.emu_client,
]:
    importlib.reload(mod)

# Use emu_client's setup (single source of truth)
from ida_plugin.emu_client import cleanup_emu, register_actions, EmuSetupDialog, open_emu_views, EmuRegForm

EmuSetupDialog.open_views_callback = open_emu_views
EmuSetupDialog.cleanup_callback = cleanup_emu
EmuRegForm.cleanup_callback = cleanup_emu

register_actions()
dialog = EmuSetupDialog()
dialog.exec()
