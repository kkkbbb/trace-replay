# -*- coding: utf-8 -*-
"""
ARM64 Trace Replay Emulator - IDA Plugin

Package structure:
- proto.py      : Protobuf encoding/decoding
- client.py     : EmuClient singleton for server communication
- highlight.py  : IDA highlight helper functions
- dialogs.py    : Setup and history dialogs
- forms.py      : Dockable register/memory views
- actions.py    : IDA action handlers (F4 run-to)
- emu_client.py : Main plugin entry point
"""
