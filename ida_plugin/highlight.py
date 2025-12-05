# -*- coding: utf-8 -*-
"""
IDA Highlight Helper functions for emulator visualization.
"""

import ida_nalt
import idc


# Colors (BGR format)
HIGHLIGHT_COLOR = 0x00FFFF   # Yellow - current instruction
UPCOMING_COLOR = 0xFF9999    # Blue - upcoming instructions
HISTORY_COLOR = 0x00FF00     # Green - history jump target

# State tracking
PREV_HIGHLIGHT_EA = None
PREV_UPCOMING_EAS = []
PREV_HISTORY_EA = None


def highlight_ea(ea):
    """Highlight current instruction and jump to it."""
    global PREV_HIGHLIGHT_EA

    if PREV_HIGHLIGHT_EA is not None:
        ida_nalt.set_item_color(PREV_HIGHLIGHT_EA, 0xFFFFFFFF)

    ida_nalt.set_item_color(ea, HIGHLIGHT_COLOR)
    PREV_HIGHLIGHT_EA = ea
    idc.jumpto(ea)


def highlight_upcoming(addresses, so_base):
    """Highlight upcoming instructions in blue.

    Args:
        addresses: List of absolute PC addresses
        so_base: SO base address to convert to IDA EA
    """
    global PREV_UPCOMING_EAS

    # Clear previous upcoming highlights
    for ea in PREV_UPCOMING_EAS:
        if ea != PREV_HIGHLIGHT_EA:
            ida_nalt.set_item_color(ea, 0xFFFFFFFF)

    # Set new upcoming highlights
    PREV_UPCOMING_EAS = []
    for addr in addresses:
        ea = addr - so_base
        if ea != PREV_HIGHLIGHT_EA:
            ida_nalt.set_item_color(ea, UPCOMING_COLOR)
            PREV_UPCOMING_EAS.append(ea)


def highlight_history_ea(ea):
    """Highlight an address in green and jump to it."""
    global PREV_HISTORY_EA

    # Clear previous history highlight
    if PREV_HISTORY_EA is not None:
        if PREV_HISTORY_EA != PREV_HIGHLIGHT_EA and PREV_HISTORY_EA not in PREV_UPCOMING_EAS:
            ida_nalt.set_item_color(PREV_HISTORY_EA, 0xFFFFFFFF)

    ida_nalt.set_item_color(ea, HISTORY_COLOR)
    PREV_HISTORY_EA = ea
    idc.jumpto(ea)


def clear_history_highlight():
    """Clear only the history (green) highlight."""
    global PREV_HISTORY_EA

    if PREV_HISTORY_EA is not None:
        if PREV_HISTORY_EA != PREV_HIGHLIGHT_EA and PREV_HISTORY_EA not in PREV_UPCOMING_EAS:
            ida_nalt.set_item_color(PREV_HISTORY_EA, 0xFFFFFFFF)
        PREV_HISTORY_EA = None


def clear_all_highlights():
    """Clear all highlights."""
    global PREV_HIGHLIGHT_EA, PREV_UPCOMING_EAS, PREV_HISTORY_EA

    if PREV_HIGHLIGHT_EA is not None:
        ida_nalt.set_item_color(PREV_HIGHLIGHT_EA, 0xFFFFFFFF)
        PREV_HIGHLIGHT_EA = None

    for ea in PREV_UPCOMING_EAS:
        ida_nalt.set_item_color(ea, 0xFFFFFFFF)
    PREV_UPCOMING_EAS = []

    if PREV_HISTORY_EA is not None:
        ida_nalt.set_item_color(PREV_HISTORY_EA, 0xFFFFFFFF)
        PREV_HISTORY_EA = None
