# -*- coding: utf-8 -*-
"""
IDA Action handlers for emulator commands.
"""

import idaapi
import idc

from .client import EmuClient
from .highlight import highlight_ea, highlight_upcoming


class RunToActionHandler(idaapi.action_handler_t):
    """Action handler for 'Run to cursor' command."""

    def __init__(self):
        idaapi.action_handler_t.__init__(self)

    def activate(self, ctx):
        """Execute run_to when action is triggered."""
        client = EmuClient.instance()
        if not client.connected:
            print("[-] Not connected to emulator server")
            return 1

        ea = idc.get_screen_ea()
        if ea == idaapi.BADADDR:
            print("[-] Invalid address")
            return 1

        target_addr = ea + client.so_base
        print(f"[*] Running to 0x{target_addr:X} (IDA EA: 0x{ea:X})")

        result, err = client.run_to(target_addr, max_steps=100000)
        if err:
            print(f"[-] RunTo failed: {err}")
            return 1

        final_pc = result['final_pc']
        reached = result['reached_target']
        steps = result.get('steps_executed', 0)
        stop_reason = result.get('error', '')

        if reached:
            print(f"[+] Reached target 0x{target_addr:X} after {steps} steps")
        else:
            print(f"[*] Stopped at 0x{final_pc:X} after {steps} steps (target was 0x{target_addr:X})")
            if stop_reason:
                print(f"    Reason: {stop_reason}")

        final_ea = final_pc - client.so_base
        highlight_ea(final_ea)

        if client.inst_trace_loaded:
            addresses, _ = client.get_upcoming_instructions(5)
            if addresses:
                highlight_upcoming(addresses, client.so_base)

        client.notify('run_to', result)

        return 1

    def update(self, ctx):
        """Enable action when in disassembly view."""
        if ctx.widget_type == idaapi.BWN_DISASM:
            return idaapi.AST_ENABLE_FOR_WIDGET
        return idaapi.AST_DISABLE_FOR_WIDGET


# Action descriptor for Run To
RUN_TO_ACTION_NAME = "emu:run_to_cursor"
RUN_TO_ACTION_DESC = idaapi.action_desc_t(
    RUN_TO_ACTION_NAME,
    "Emu: Run to cursor",
    RunToActionHandler(),
    "F4",
    "Run emulation to cursor position",
    -1
)


def register_actions():
    """Register IDA actions."""
    idaapi.unregister_action(RUN_TO_ACTION_NAME)
    if idaapi.register_action(RUN_TO_ACTION_DESC):
        print(f"[+] Registered action: {RUN_TO_ACTION_NAME} (Hotkey: F4)")
    else:
        print(f"[-] Failed to register action: {RUN_TO_ACTION_NAME}")


def unregister_actions():
    """Unregister IDA actions."""
    idaapi.unregister_action(RUN_TO_ACTION_NAME)
