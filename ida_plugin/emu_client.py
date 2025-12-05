# -*- coding: utf-8 -*-
"""
ARM64 Trace Replay Emulator - IDA Plugin Client
"""

import struct
import socket

import idaapi
import idc
import ida_kernwin
import ida_nalt

from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QLineEdit, QPushButton, QTextEdit, QGroupBox,
    QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem,
    QHeaderView, QWidget, QScrollBar, QSpinBox
)
from PyQt5.QtCore import Qt, QTimer, QObject, QEvent
from PyQt5.QtGui import QFont, QColor


# ============================================================================
# Protobuf Encoding/Decoding
# ============================================================================

def encode_varint(value):
    bits = value & 0x7f
    value >>= 7
    result = b''
    while value:
        result += bytes([0x80 | bits])
        bits = value & 0x7f
        value >>= 7
    result += bytes([bits])
    return result


def decode_varint(data, pos):
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7f) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos


def encode_field(tag, wire_type, value):
    key = (tag << 3) | wire_type
    return encode_varint(key) + value


def encode_uint64(tag, value):
    return encode_field(tag, 0, encode_varint(value))


def encode_uint32(tag, value):
    return encode_field(tag, 0, encode_varint(value))


def encode_int32(tag, value):
    if value < 0:
        value = value + (1 << 32)
    return encode_field(tag, 0, encode_varint(value))


def encode_bytes(tag, value):
    return encode_field(tag, 2, encode_varint(len(value)) + value)


def encode_string(tag, value):
    data = value.encode('utf-8')
    return encode_field(tag, 2, encode_varint(len(data)) + data)


def encode_message(tag, value):
    return encode_bytes(tag, value)


def decode_message(data):
    fields = {}
    pos = 0
    while pos < len(data):
        key, pos = decode_varint(data, pos)
        tag = key >> 3
        wire_type = key & 0x7

        if wire_type == 0:
            value, pos = decode_varint(data, pos)
        elif wire_type == 2:
            length, pos = decode_varint(data, pos)
            value = data[pos:pos + length]
            pos += length
        elif wire_type == 1:
            value = struct.unpack('<Q', data[pos:pos + 8])[0]
            pos += 8
        elif wire_type == 5:
            value = struct.unpack('<I', data[pos:pos + 4])[0]
            pos += 4
        else:
            raise ValueError(f"Unsupported wire type: {wire_type}")

        fields[tag] = value
    return fields


# ============================================================================
# Protocol Commands
# ============================================================================

class Command:
    LOAD_SO = 0
    SETUP_STACK = 1
    READ_REG = 3
    WRITE_REG = 4
    READ_MEM = 5
    WRITE_MEM = 6
    MAP_MEM = 7
    STEP = 8
    LOAD_TRACE = 9
    MEM_MAPS = 10
    GET_INFO = 11
    RESET = 14
    LOAD_INSTRUCTION_TRACE = 15
    GET_TRACE_POSITION = 16
    GET_UPCOMING_INSTRUCTIONS = 17
    RUN_TO = 18


class RegId:
    FP = 29
    LR = 30
    SP = 31
    PC = 32

    @staticmethod
    def name(reg_id):
        if 0 <= reg_id <= 28:
            return f"X{reg_id}"
        names = {29: "FP", 30: "LR", 31: "SP", 32: "PC"}
        return names.get(reg_id, f"R{reg_id}")


# ============================================================================
# Emulator Client (Singleton)
# ============================================================================

class EmuClient:
    _instance = None

    @classmethod
    def instance(cls):
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        self.sock = None
        self.connected = False
        self.so_base = 0
        self.so_loaded = False
        self.trace_loaded = False
        self.stack_setup = False
        self.inst_trace_loaded = False  # Instruction trace loaded flag
        self.callbacks = []  # For notifying views

    def add_callback(self, cb):
        if cb not in self.callbacks:
            self.callbacks.append(cb)

    def remove_callback(self, cb):
        if cb in self.callbacks:
            self.callbacks.remove(cb)

    def notify(self, event, data=None):
        for cb in self.callbacks:
            try:
                cb(event, data)
            except:
                pass

    def connect(self, host, port):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.settimeout(5.0)  # 5 second timeout
            self.sock.connect((host, port))
            self.connected = True
            # Auto-fetch server info to get so_base
            self._fetch_server_info()
            self.notify('connected')
            return True, "Connected"
        except Exception as e:
            self.connected = False
            return False, str(e)

    def _fetch_server_info(self):
        """Fetch server info and update local state."""
        try:
            info, err = self.get_info()
            if not err and info:
                self.so_base = info.get('so_base', 0)
                self.so_loaded = info.get('so_loaded', False)
                self.trace_loaded = info.get('trace_loaded', False)
                self.stack_setup = info.get('stack_setup', False)
                self.inst_trace_loaded = info.get('inst_trace_loaded', False)
                print(f"[*] Server info: so_base=0x{self.so_base:X}, so_loaded={self.so_loaded}, "
                      f"trace_loaded={self.trace_loaded}, stack_setup={self.stack_setup}, "
                      f"inst_trace_loaded={self.inst_trace_loaded}")
            else:
                print(f"[!] Failed to fetch server info: {err}")
        except Exception as e:
            print(f"[!] Exception fetching server info: {e}")

    def disconnect(self):
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
        self.sock = None
        self.connected = False
        self.notify('disconnected')

    def _send_request(self, data):
        if not self.connected:
            return None, "Not connected"

        try:
            length = struct.pack('<I', len(data))
            self.sock.sendall(length + data)

            len_data = self._recv_exact(4)
            if not len_data:
                return None, "Connection closed"
            resp_len = struct.unpack('<I', len_data)[0]

            resp_data = self._recv_exact(resp_len)
            if not resp_data:
                return None, "Connection closed"

            return resp_data, None
        except Exception as e:
            self.disconnect()
            return None, str(e)

    def _recv_exact(self, size):
        data = b''
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def load_so(self, path, base_addr):
        self.so_base = base_addr
        load_so_msg = encode_string(1, path) + encode_uint64(2, base_addr)
        req = encode_int32(1, Command.LOAD_SO) + encode_message(10, load_so_msg)

        resp_data, err = self._send_request(req)
        if err:
            return False, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''
        return success, error if not success else "OK"

    def setup_stack(self, stack_base, stack_size):
        stack_msg = encode_uint64(1, stack_base) + encode_uint64(2, stack_size)
        req = encode_int32(1, Command.SETUP_STACK) + encode_message(11, stack_msg)

        resp_data, err = self._send_request(req)
        if err:
            return False, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''
        if success:
            self.notify('regs_changed')
        return success, error if not success else "OK"

    def load_trace(self, path):
        trace_msg = encode_string(1, path)
        req = encode_int32(1, Command.LOAD_TRACE) + encode_message(19, trace_msg)

        resp_data, err = self._send_request(req)
        if err:
            return False, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''
        return success, error if not success else "OK"

    def step(self):
        req = encode_int32(1, Command.STEP) + encode_message(18, b'')

        resp_data, err = self._send_request(req)
        if err:
            return False, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return False, error

        step_resp = fields.get(12, b'')
        if step_resp:
            step_fields = decode_message(step_resp)
            pc = step_fields.get(1, 0)
            self.notify('step', pc)
            return True, pc
        return True, 0

    def read_reg(self, reg_id):
        read_msg = encode_uint32(1, reg_id)
        req = encode_int32(1, Command.READ_REG) + encode_message(13, read_msg)

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        reg_resp = fields.get(10, b'')
        if reg_resp:
            reg_fields = decode_message(reg_resp)
            return reg_fields.get(1, 0), None
        return 0, None

    def write_reg(self, reg_id, value):
        write_msg = encode_uint32(1, reg_id) + encode_uint64(2, value)
        req = encode_int32(1, Command.WRITE_REG) + encode_message(14, write_msg)

        resp_data, err = self._send_request(req)
        if err:
            return False, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''
        if success:
            self.notify('regs_changed')
        return success, error if not success else "OK"

    def read_mem(self, addr, size):
        read_msg = encode_uint64(1, addr) + encode_uint64(2, size)
        req = encode_int32(1, Command.READ_MEM) + encode_message(15, read_msg)

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        mem_resp = fields.get(11, b'')
        if mem_resp:
            mem_fields = decode_message(mem_resp)
            return mem_fields.get(1, b''), None
        return b'', None

    def read_all_regs(self):
        regs = {}
        for i in range(33):
            val, err = self.read_reg(i)
            regs[i] = val if not err else None
        return regs

    def mem_maps(self):
        """Get all mapped memory regions.
        Returns: (list of (begin, end, perm), error)
        """
        req = encode_int32(1, Command.MEM_MAPS) + encode_message(20, b'')

        resp_data, err = self._send_request(req)
        if err:
            print(f"[mem_maps] send error: {err}")
            return None, err

        fields = decode_message(resp_data)
        print(f"[mem_maps] response fields: {fields}")
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            print(f"[mem_maps] server error: {error}")
            return None, error

        maps_resp = fields.get(13, b'')
        print(f"[mem_maps] maps_resp (tag 13): {maps_resp.hex() if maps_resp else 'empty'}")
        regions = []
        if maps_resp:
            regions = self._parse_regions(maps_resp)
            print(f"[mem_maps] parsed regions: {regions}")
        return regions, None

    def get_info(self):
        """Get server info including SO base address.
        Returns: (info_dict, error)
        """
        req = encode_int32(1, Command.GET_INFO) + encode_message(21, b'')

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        info_resp = fields.get(14, None)
        if info_resp is not None:
            info_fields = decode_message(info_resp) if info_resp else {}
            info = {
                'so_base': info_fields.get(1, 0),
                'so_loaded': info_fields.get(2, 0) == 1,
                'trace_loaded': info_fields.get(3, 0) == 1,
                'stack_setup': info_fields.get(4, 0) == 1,
                'inst_trace_loaded': info_fields.get(5, 0) == 1,
            }
            return info, None
        # No GetInfoResponse in reply - return defaults
        return {'so_base': 0, 'so_loaded': False, 'trace_loaded': False, 'stack_setup': False, 'inst_trace_loaded': False}, None

    def reset(self):
        """Reset emulator to initial state.
        Returns: (success, error_msg)
        """
        req = encode_int32(1, Command.RESET) + encode_message(24, b'')

        resp_data, err = self._send_request(req)
        if err:
            return False, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if success:
            # Reset local state
            self.so_base = 0
            self.so_loaded = False
            self.trace_loaded = False
            self.stack_setup = False
            self.inst_trace_loaded = False
            self.notify('reset')
        return success, error if not success else "OK"

    def _parse_regions(self, data):
        """Parse repeated MemRegion messages from MemMapsResponse."""
        regions = []
        pos = 0
        while pos < len(data):
            key, pos = decode_varint(data, pos)
            tag = key >> 3
            wire_type = key & 0x7

            if wire_type == 2:  # Length-delimited (message)
                length, pos = decode_varint(data, pos)
                if tag == 1:  # regions field
                    region_data = data[pos:pos + length]
                    region_fields = decode_message(region_data)
                    begin = region_fields.get(1, 0)
                    end = region_fields.get(2, 0)
                    perm = region_fields.get(3, 0)
                    regions.append((begin, end, perm))
                pos += length
            elif wire_type == 0:
                _, pos = decode_varint(data, pos)
            else:
                break
        return regions

    def load_instruction_trace(self, path):
        """Load instruction execution trace file.
        Returns: (success, error_msg)
        """
        trace_msg = encode_string(1, path)
        req = encode_int32(1, Command.LOAD_INSTRUCTION_TRACE) + encode_message(25, trace_msg)

        resp_data, err = self._send_request(req)
        if err:
            return False, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''
        if success:
            self.inst_trace_loaded = True
        return success, error if not success else "OK"

    def get_trace_position(self):
        """Get current trace position and verify match with unicorn PC.
        Returns: (dict with position/expected_pc/current_pc/matched, error)
        """
        req = encode_int32(1, Command.GET_TRACE_POSITION) + encode_message(26, b'')

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        # GetTracePositionResponse is at tag 15
        pos_resp = fields.get(15, b'')
        if pos_resp:
            pos_fields = decode_message(pos_resp)
            return {
                'position': pos_fields.get(1, 0),
                'expected_pc': pos_fields.get(2, 0),
                'current_pc': pos_fields.get(3, 0),
                'matched': pos_fields.get(4, 0) == 1,
            }, None
        return None, "No response data"

    def get_upcoming_instructions(self, count=5):
        """Get upcoming instruction addresses from trace.
        Returns: (list of addresses, error)
        """
        upcoming_msg = encode_uint32(1, count)
        req = encode_int32(1, Command.GET_UPCOMING_INSTRUCTIONS) + encode_message(27, upcoming_msg)

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        # GetUpcomingInstructionsResponse is at tag 16
        upcoming_resp = fields.get(16, b'')
        if upcoming_resp:
            return self._parse_upcoming_addresses(upcoming_resp), None
        return [], None

    def _parse_upcoming_addresses(self, data):
        """Parse repeated uint64 addresses from GetUpcomingInstructionsResponse."""
        addresses = []
        pos = 0
        while pos < len(data):
            key, pos = decode_varint(data, pos)
            tag = key >> 3
            wire_type = key & 0x7

            if wire_type == 0:  # Varint (packed uint64)
                value, pos = decode_varint(data, pos)
                if tag == 1:  # addresses field
                    addresses.append(value)
            elif wire_type == 2:  # Length-delimited (packed repeated)
                length, pos = decode_varint(data, pos)
                if tag == 1:
                    end_pos = pos + length
                    while pos < end_pos:
                        value, pos = decode_varint(data, pos)
                        addresses.append(value)
            else:
                break
        return addresses

    def run_to(self, target_addr, max_steps=0):
        """Run emulation until reaching target address.
        Args:
            target_addr: Target address to run to
            max_steps: Maximum steps (0 = unlimited)
        Returns: (dict with final_pc/steps_executed/reached_target/error, error)
        """
        run_to_msg = encode_uint64(1, target_addr) + encode_uint64(2, max_steps)
        req = encode_int32(1, Command.RUN_TO) + encode_message(28, run_to_msg)

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success and not fields.get(17):
            return None, error

        # RunToResponse is at tag 17
        run_to_resp = fields.get(17, b'')
        if run_to_resp:
            resp_fields = decode_message(run_to_resp)
            result = {
                'final_pc': resp_fields.get(1, 0),
                'steps_executed': resp_fields.get(2, 0),
                'reached_target': resp_fields.get(3, 0) == 1,
                'error': error,  # Include error message (e.g., MAP error reason)
            }
            self.notify('run_to', result)
            return result, None
        return None, "No response data"


# ============================================================================
# IDA Highlight Helper
# ============================================================================

HIGHLIGHT_COLOR = 0x00FFFF  # Yellow (BGR) - current instruction
UPCOMING_COLOR = 0xFF9999   # Blue (BGR) - upcoming instructions
PREV_HIGHLIGHT_EA = None
PREV_UPCOMING_EAS = []


def highlight_ea(ea):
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
        # Don't clear if it's the current highlight
        if ea != PREV_HIGHLIGHT_EA:
            ida_nalt.set_item_color(ea, 0xFFFFFFFF)

    # Set new upcoming highlights
    PREV_UPCOMING_EAS = []
    for addr in addresses:
        ea = addr - so_base
        # Skip if this is the current instruction highlight
        if ea != PREV_HIGHLIGHT_EA:
            ida_nalt.set_item_color(ea, UPCOMING_COLOR)
            PREV_UPCOMING_EAS.append(ea)


def clear_all_highlights():
    """Clear all highlights."""
    global PREV_HIGHLIGHT_EA, PREV_UPCOMING_EAS

    if PREV_HIGHLIGHT_EA is not None:
        ida_nalt.set_item_color(PREV_HIGHLIGHT_EA, 0xFFFFFFFF)
        PREV_HIGHLIGHT_EA = None

    for ea in PREV_UPCOMING_EAS:
        ida_nalt.set_item_color(ea, 0xFFFFFFFF)
    PREV_UPCOMING_EAS = []


# ============================================================================
# Setup Dialog (Modal)
# ============================================================================

class EmuSetupDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.client = EmuClient.instance()

        self.setWindowTitle("Emulator Setup")
        self.setMinimumWidth(500)
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)

        # Connection
        conn_group = QGroupBox("Server Connection")
        conn_layout = QHBoxLayout(conn_group)

        conn_layout.addWidget(QLabel("Host:"))
        self.host_input = QLineEdit("127.0.0.1")
        self.host_input.setFixedWidth(120)
        conn_layout.addWidget(self.host_input)

        conn_layout.addWidget(QLabel("Port:"))
        self.port_input = QLineEdit("9999")
        self.port_input.setFixedWidth(60)
        conn_layout.addWidget(self.port_input)

        self.connect_btn = QPushButton("Connect")
        self.connect_btn.clicked.connect(self.on_connect)
        conn_layout.addWidget(self.connect_btn)

        self.status_label = QLabel("Disconnected")
        self.status_label.setStyleSheet("color: red;")
        conn_layout.addWidget(self.status_label)
        conn_layout.addStretch()

        layout.addWidget(conn_group)

        # Setup
        setup_group = QGroupBox("Emulator Setup")
        setup_layout = QGridLayout(setup_group)

        # SO File
        setup_layout.addWidget(QLabel("SO File:"), 0, 0)
        self.so_path_input = QLineEdit()
        setup_layout.addWidget(self.so_path_input, 0, 1)
        self.so_browse_btn = QPushButton("...")
        self.so_browse_btn.setFixedWidth(30)
        self.so_browse_btn.clicked.connect(self.browse_so)
        setup_layout.addWidget(self.so_browse_btn, 0, 2)
        setup_layout.addWidget(QLabel("Base:"), 0, 3)
        self.so_base_input = QLineEdit("0x0")
        self.so_base_input.setFixedWidth(120)
        setup_layout.addWidget(self.so_base_input, 0, 4)
        self.load_so_btn = QPushButton("Load")
        self.load_so_btn.clicked.connect(self.on_load_so)
        setup_layout.addWidget(self.load_so_btn, 0, 5)
        self.set_base_btn = QPushButton("Set Base")
        self.set_base_btn.clicked.connect(self.on_set_base)
        setup_layout.addWidget(self.set_base_btn, 0, 6)

        # Stack
        setup_layout.addWidget(QLabel("Stack Base:"), 1, 0)
        self.stack_base_input = QLineEdit("0x7F00000000")
        setup_layout.addWidget(self.stack_base_input, 1, 1)
        setup_layout.addWidget(QLabel("Size:"), 1, 3)
        self.stack_size_input = QLineEdit("0x100000")
        self.stack_size_input.setFixedWidth(120)
        setup_layout.addWidget(self.stack_size_input, 1, 4)
        self.setup_stack_btn = QPushButton("Setup")
        self.setup_stack_btn.clicked.connect(self.on_setup_stack)
        setup_layout.addWidget(self.setup_stack_btn, 1, 5)

        # Entry
        setup_layout.addWidget(QLabel("Entry (PC):"), 2, 0)
        self.entry_input = QLineEdit("0x0")
        setup_layout.addWidget(self.entry_input, 2, 1)
        self.set_entry_btn = QPushButton("Set")
        self.set_entry_btn.clicked.connect(self.on_set_entry)
        setup_layout.addWidget(self.set_entry_btn, 2, 5)

        # Trace (memory access trace)
        setup_layout.addWidget(QLabel("Mem Trace:"), 3, 0)
        self.trace_path_input = QLineEdit()
        setup_layout.addWidget(self.trace_path_input, 3, 1)
        self.trace_browse_btn = QPushButton("...")
        self.trace_browse_btn.setFixedWidth(30)
        self.trace_browse_btn.clicked.connect(self.browse_trace)
        setup_layout.addWidget(self.trace_browse_btn, 3, 2)
        self.load_trace_btn = QPushButton("Load")
        self.load_trace_btn.clicked.connect(self.on_load_trace)
        setup_layout.addWidget(self.load_trace_btn, 3, 5)

        # Instruction Trace
        setup_layout.addWidget(QLabel("Inst Trace:"), 4, 0)
        self.inst_trace_path_input = QLineEdit()
        setup_layout.addWidget(self.inst_trace_path_input, 4, 1)
        self.inst_trace_browse_btn = QPushButton("...")
        self.inst_trace_browse_btn.setFixedWidth(30)
        self.inst_trace_browse_btn.clicked.connect(self.browse_inst_trace)
        setup_layout.addWidget(self.inst_trace_browse_btn, 4, 2)
        self.load_inst_trace_btn = QPushButton("Load")
        self.load_inst_trace_btn.clicked.connect(self.on_load_inst_trace)
        setup_layout.addWidget(self.load_inst_trace_btn, 4, 5)

        layout.addWidget(setup_group)

        # Log
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setFont(QFont("Consolas", 9))
        self.log_output.setMaximumHeight(80)
        layout.addWidget(self.log_output)

        # Buttons
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()

        self.open_views_btn = QPushButton("Open Views")
        self.open_views_btn.clicked.connect(self.open_views)
        btn_layout.addWidget(self.open_views_btn)

        self.close_btn = QPushButton("Close")
        self.close_btn.clicked.connect(self.close)
        btn_layout.addWidget(self.close_btn)

        self.exit_btn = QPushButton("Exit && Cleanup")
        self.exit_btn.setStyleSheet("color: red;")
        self.exit_btn.clicked.connect(self.on_exit)
        btn_layout.addWidget(self.exit_btn)

        layout.addLayout(btn_layout)

        self.update_status()

    def log(self, msg):
        self.log_output.append(msg)

    def update_status(self):
        if self.client.connected:
            self.connect_btn.setText("Disconnect")
            self.status_label.setText("Connected")
            self.status_label.setStyleSheet("color: green;")
        else:
            self.connect_btn.setText("Connect")
            self.status_label.setText("Disconnected")
            self.status_label.setStyleSheet("color: red;")

    def on_connect(self):
        if self.client.connected:
            self.client.disconnect()
            self.log("Disconnected")
        else:
            host = self.host_input.text().strip()
            try:
                port = int(self.port_input.text().strip())
            except ValueError:
                QMessageBox.warning(self, "Error", "Invalid port")
                return

            success, msg = self.client.connect(host, port)
            if success:
                self.log(f"Connected to {host}:{port}")
                # Show server state
                if self.client.so_loaded:
                    self.log(f"  SO loaded at base 0x{self.client.so_base:X}")
                    self.so_base_input.setText(f"0x{self.client.so_base:X}")
                if self.client.stack_setup:
                    self.log("  Stack setup: Yes")
                if self.client.trace_loaded:
                    self.log("  Trace loaded: Yes")
            else:
                QMessageBox.warning(self, "Error", f"Connection failed: {msg}")

        self.update_status()

    def browse_so(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select SO File", "", "SO Files (*.so);;All Files (*)")
        if path:
            self.so_path_input.setText(path)

    def browse_trace(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Trace File", "", "All Files (*)")
        if path:
            self.trace_path_input.setText(path)

    def on_load_so(self):
        if not self.client.connected:
            QMessageBox.warning(self, "Error", "Not connected")
            return

        path = self.so_path_input.text().strip()
        if not path:
            QMessageBox.warning(self, "Error", "Select SO file")
            return

        try:
            base = int(self.so_base_input.text().strip(), 0)
        except ValueError:
            QMessageBox.warning(self, "Error", "Invalid base address")
            return

        success, msg = self.client.load_so(path, base)
        if success:
            self.log(f"Loaded SO at 0x{base:X}")
        else:
            QMessageBox.warning(self, "Error", f"Load failed: {msg}")

    def on_set_base(self):
        """Set SO base address without loading SO (for server-side preload)."""
        try:
            base = int(self.so_base_input.text().strip(), 0)
        except ValueError:
            QMessageBox.warning(self, "Error", "Invalid base address")
            return

        self.client.so_base = base
        self.log(f"SO base set to 0x{base:X} (for highlight calculation)")

    def on_setup_stack(self):
        if not self.client.connected:
            QMessageBox.warning(self, "Error", "Not connected")
            return

        try:
            stack_base = int(self.stack_base_input.text().strip(), 0)
            stack_size = int(self.stack_size_input.text().strip(), 0)
        except ValueError:
            QMessageBox.warning(self, "Error", "Invalid stack params")
            return

        success, msg = self.client.setup_stack(stack_base, stack_size)
        if success:
            self.log(f"Stack: 0x{stack_base:X}, size=0x{stack_size:X}")
        else:
            QMessageBox.warning(self, "Error", f"Setup failed: {msg}")

    def on_set_entry(self):
        if not self.client.connected:
            QMessageBox.warning(self, "Error", "Not connected")
            return

        try:
            entry = int(self.entry_input.text().strip(), 0)
        except ValueError:
            QMessageBox.warning(self, "Error", "Invalid entry address")
            return

        success, msg = self.client.write_reg(RegId.PC, entry)
        if success:
            self.log(f"Entry set to 0x{entry:X}")
            highlight_ea(entry - self.client.so_base)
        else:
            QMessageBox.warning(self, "Error", f"Set entry failed: {msg}")

    def on_load_trace(self):
        if not self.client.connected:
            QMessageBox.warning(self, "Error", "Not connected")
            return

        path = self.trace_path_input.text().strip()
        if not path:
            QMessageBox.warning(self, "Error", "Select trace file")
            return

        success, msg = self.client.load_trace(path)
        if success:
            self.log(f"Loaded trace: {path}")
        else:
            QMessageBox.warning(self, "Error", f"Load failed: {msg}")

    def browse_inst_trace(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Instruction Trace File", "", "All Files (*)")
        if path:
            self.inst_trace_path_input.setText(path)

    def on_load_inst_trace(self):
        if not self.client.connected:
            QMessageBox.warning(self, "Error", "Not connected")
            return

        path = self.inst_trace_path_input.text().strip()
        if not path:
            QMessageBox.warning(self, "Error", "Select instruction trace file")
            return

        success, msg = self.client.load_instruction_trace(path)
        if success:
            self.log(f"Loaded instruction trace: {path}")
            # Show upcoming instructions
            self.refresh_upcoming_highlights()
        else:
            QMessageBox.warning(self, "Error", f"Load failed: {msg}")

    def refresh_upcoming_highlights(self):
        """Refresh upcoming instruction highlights."""
        if not self.client.connected:
            return

        # Only fetch upcoming instructions if inst_trace is loaded
        if not self.client.inst_trace_loaded:
            return

        addresses, err = self.client.get_upcoming_instructions(5)
        if not err and addresses:
            highlight_upcoming(addresses, self.client.so_base)
            self.log(f"Upcoming: {', '.join(f'0x{a:X}' for a in addresses)}")

    def open_views(self):
        open_emu_views()

    def on_exit(self):
        """Exit and cleanup all emulator resources."""
        reply = QMessageBox.question(
            self, "Exit Emulator",
            "This will disconnect and close all emulator views.\nContinue?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            self.close()
            # Delay cleanup to avoid crashing
            QTimer.singleShot(100, cleanup_emu)


# ============================================================================
# IDA Dockable Views
# ============================================================================

class EmuRegForm(idaapi.PluginForm):
    """Register view - dockable in IDA"""

    def OnCreate(self, form):
        self.parent = self.FormToPyQtWidget(form)
        self.client = EmuClient.instance()
        self.prev_regs = {}
        self.step_count = 0
        self.init_ui()
        self.client.add_callback(self.on_event)

    def init_ui(self):
        layout = QVBoxLayout(self.parent)
        layout.setContentsMargins(2, 2, 2, 2)

        # Control buttons
        ctrl_layout = QHBoxLayout()

        self.step_btn = QPushButton("Step")
        self.step_btn.clicked.connect(self.on_step)
        ctrl_layout.addWidget(self.step_btn)

        self.step_n_input = QSpinBox()
        self.step_n_input.setRange(1, 10000)
        self.step_n_input.setValue(10)
        ctrl_layout.addWidget(self.step_n_input)

        self.step_n_btn = QPushButton("Step N")
        self.step_n_btn.clicked.connect(self.on_step_n)
        ctrl_layout.addWidget(self.step_n_btn)

        self.step_label = QLabel("0")
        ctrl_layout.addWidget(self.step_label)

        ctrl_layout.addStretch()

        self.reset_btn = QPushButton("Reset")
        self.reset_btn.clicked.connect(self.on_reset)
        ctrl_layout.addWidget(self.reset_btn)

        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh_regs)
        ctrl_layout.addWidget(self.refresh_btn)

        self.exit_btn = QPushButton("Exit")
        self.exit_btn.setStyleSheet("color: red;")
        self.exit_btn.clicked.connect(self.on_exit)
        ctrl_layout.addWidget(self.exit_btn)

        layout.addLayout(ctrl_layout)

        # Register table - 2 registers per row
        num_rows = (33 + 1) // 2  # 17 rows for 33 registers
        self.reg_table = QTableWidget(num_rows, 4)
        self.reg_table.setHorizontalHeaderLabels(["Reg", "Value", "Reg", "Value"])
        self.reg_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.reg_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.reg_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.reg_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.reg_table.verticalHeader().setVisible(False)
        self.reg_table.setFont(QFont("Consolas", 9))

        for i in range(33):
            row = i // 2
            col_base = (i % 2) * 2  # 0 or 2

            name_item = QTableWidgetItem(RegId.name(i))
            name_item.setFlags(name_item.flags() & ~Qt.ItemIsEditable)
            self.reg_table.setItem(row, col_base, name_item)

            val_item = QTableWidgetItem("---")
            val_item.setFlags(val_item.flags() & ~Qt.ItemIsEditable)
            self.reg_table.setItem(row, col_base + 1, val_item)

        # Double-click to jump to memory address
        self.reg_table.cellDoubleClicked.connect(self.on_cell_double_click)

        layout.addWidget(self.reg_table)

    def on_event(self, event, data=None):
        if event in ('step', 'regs_changed', 'connected', 'run_to'):
            self.refresh_regs()
            if event == 'run_to' and data:
                self.step_count += data.get('steps_executed', 0)
                self.step_label.setText(str(self.step_count))
        elif event == 'reset':
            self.step_count = 0
            self.step_label.setText("0")
            self.prev_regs = {}
            self.refresh_regs()

    def on_reset(self):
        if not self.client.connected:
            return

        success, msg = self.client.reset()
        if success:
            self.step_count = 0
            self.step_label.setText("0")
            self.prev_regs = {}
            # Refresh server info first (so_base may have changed)
            self.client._fetch_server_info()
            # Refresh registers
            self.refresh_regs()
            # Highlight current PC
            pc, err = self.client.read_reg(RegId.PC)
            if not err and pc:
                highlight_ea(pc - self.client.so_base)
            print("[+] Emulator reset")
        else:
            print(f"[-] Reset failed: {msg}")

    def on_step(self):
        if not self.client.connected:
            return

        success, result = self.client.step()
        if success:
            self.step_count += 1
            self.step_label.setText(str(self.step_count))
            ida_ea = result - self.client.so_base
            highlight_ea(ida_ea)
            self.refresh_regs()
            self.refresh_upcoming_highlights()
        else:
            # Step failed - show error
            print(f"[-] Step failed: {result}")

    def refresh_upcoming_highlights(self):
        """Refresh upcoming instruction highlights."""
        # Only fetch upcoming instructions if inst_trace is loaded
        if not self.client.inst_trace_loaded:
            return

        addresses, err = self.client.get_upcoming_instructions(5)
        if not err and addresses:
            highlight_upcoming(addresses, self.client.so_base)

    def on_step_n(self):
        if not self.client.connected:
            return

        n = self.step_n_input.value()
        for _ in range(n):
            success, result = self.client.step()
            if not success:
                print(f"[-] Step failed: {result}")
                break
            self.step_count += 1

        self.step_label.setText(str(self.step_count))

        pc, err = self.client.read_reg(RegId.PC)
        if not err and pc:
            highlight_ea(pc - self.client.so_base)

        self.refresh_regs()
        self.refresh_upcoming_highlights()

    def refresh_regs(self):
        if not self.client.connected:
            return

        regs = self.client.read_all_regs()

        for i in range(33):
            row = i // 2
            col_base = (i % 2) * 2  # 0 or 2
            val = regs.get(i)
            item = self.reg_table.item(row, col_base + 1)
            if val is not None:
                item.setText(f"0x{val:016X}")
                prev = self.prev_regs.get(i)
                if prev is not None and prev != val:
                    item.setBackground(QColor(255, 255, 150))
                else:
                    item.setBackground(QColor(255, 255, 255))
            else:
                item.setText("Error")

        self.prev_regs = regs.copy()

    def on_cell_double_click(self, row, col):
        """Double-click on register value to jump to that address in memory view."""
        if col not in (1, 3):  # Only value columns
            return
        item = self.reg_table.item(row, col)
        if not item:
            return
        text = item.text()
        if text.startswith("0x"):
            try:
                addr = int(text, 16)
                # Notify memory view to jump to this address
                self.client.notify('goto_mem', addr)
            except ValueError:
                pass

    def on_exit(self):
        """Exit and cleanup all emulator resources."""
        # Delay cleanup to avoid crashing when closing self
        QTimer.singleShot(100, cleanup_emu)

    def OnClose(self, form):
        self.client.remove_callback(self.on_event)


class WheelEventFilter(QObject):
    """Event filter to capture wheel events."""
    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Wheel:
            self.callback(event.angleDelta().y())
            return True
        return False


class EmuMemForm(idaapi.PluginForm):
    """Memory view - dockable in IDA with auto-refresh scrolling"""

    BYTES_PER_LINE = 16
    LINES_VISIBLE = 20  # Small buffer, scroll to see more
    PAGE_SIZE = 0x200  # Size to load per page

    def OnCreate(self, form):
        self.parent = self.FormToPyQtWidget(form)
        self.client = EmuClient.instance()
        self.view_addr = 0  # Current view start address
        self.mem_regions = []  # Cached memory regions
        self.current_region = None  # (begin, end, perm) of current region
        self.LINES_VISIBLE = 20  # Instance variable for visible lines
        self.highlight_addr = None  # Address to highlight
        self.init_ui()
        self.client.add_callback(self.on_event)

    def init_ui(self):
        layout = QVBoxLayout(self.parent)
        layout.setContentsMargins(2, 2, 2, 2)

        # Address input
        addr_layout = QHBoxLayout()
        addr_layout.addWidget(QLabel("Addr:"))
        self.addr_input = QLineEdit()
        self.addr_input.setPlaceholderText("0x... or SP/PC")
        self.addr_input.returnPressed.connect(self.on_goto)
        addr_layout.addWidget(self.addr_input)

        addr_layout.addWidget(QLabel("Lines:"))
        self.lines_input = QSpinBox()
        self.lines_input.setRange(4, 32)
        self.lines_input.setValue(8)
        self.lines_input.valueChanged.connect(self.on_lines_changed)
        addr_layout.addWidget(self.lines_input)

        self.goto_btn = QPushButton("Go")
        self.goto_btn.clicked.connect(self.on_goto)
        addr_layout.addWidget(self.goto_btn)

        self.refresh_maps_btn = QPushButton("Maps")
        self.refresh_maps_btn.clicked.connect(self.refresh_mem_maps)
        addr_layout.addWidget(self.refresh_maps_btn)

        layout.addLayout(addr_layout)

        # Region info label
        self.region_label = QLabel("Region: ---")
        self.region_label.setStyleSheet("color: gray; font-size: 9px;")
        layout.addWidget(self.region_label)

        # Hex display with scrollbar
        hex_layout = QHBoxLayout()
        self.hex_display = QTextEdit()
        self.hex_display.setReadOnly(True)
        self.hex_display.setFont(QFont("Consolas", 9))
        self.hex_display.setLineWrapMode(QTextEdit.NoWrap)
        self.hex_display.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        # Install event filter to capture wheel events
        self.wheel_filter = WheelEventFilter(self._handle_wheel)
        self.hex_display.installEventFilter(self.wheel_filter)
        hex_layout.addWidget(self.hex_display)

        self.scrollbar = QScrollBar(Qt.Vertical)
        self.scrollbar.valueChanged.connect(self.on_scroll)
        hex_layout.addWidget(self.scrollbar)

        layout.addLayout(hex_layout)

    def _handle_wheel(self, delta):
        """Handle mouse wheel to scroll memory view, supports cross-region scrolling."""
        lines_to_scroll = 3  # Scroll 3 lines per wheel tick

        if not self.current_region:
            return

        begin, end, _ = self.current_region
        bytes_to_scroll = lines_to_scroll * self.BYTES_PER_LINE

        if delta > 0:
            # Scroll up
            new_addr = self.view_addr - bytes_to_scroll
            if new_addr < begin:
                # Try to switch to previous region
                prev_region = self._find_prev_region(begin)
                if prev_region:
                    self.current_region = prev_region
                    self.view_addr = prev_region[1] - (self.LINES_VISIBLE * self.BYTES_PER_LINE)
                    self.view_addr = max(prev_region[0], self.view_addr)
                    self.update_current_region()
                    self.load_and_display()
                    return
                else:
                    new_addr = begin
        else:
            # Scroll down
            new_addr = self.view_addr + bytes_to_scroll
            max_view = end - (self.LINES_VISIBLE * self.BYTES_PER_LINE)
            if new_addr > max_view:
                # Try to switch to next region
                next_region = self._find_next_region(end)
                if next_region:
                    self.current_region = next_region
                    self.view_addr = next_region[0]
                    self.update_current_region()
                    self.load_and_display()
                    return
                else:
                    new_addr = max(begin, max_view)

        self.view_addr = new_addr
        self.update_scrollbar()
        self.load_and_display()

    def _find_prev_region(self, current_begin):
        """Find the region before the current one."""
        prev = None
        for region in self.mem_regions:
            if region[1] <= current_begin:
                if prev is None or region[0] > prev[0]:
                    prev = region
        return prev

    def _find_next_region(self, current_end):
        """Find the region after the current one."""
        for region in sorted(self.mem_regions, key=lambda r: r[0]):
            if region[0] >= current_end:
                return region
        return None

    def on_event(self, event, data=None):
        if event == 'connected':
            self.refresh_mem_maps()
        elif event == 'disconnected':
            self.mem_regions = []
            self.current_region = None
            self.region_label.setText("Region: ---")
        elif event == 'goto_mem' and data is not None:
            # Jump to address and highlight it
            self.highlight_addr = data
            self.refresh_mem_maps()
            self.goto_address(data)

    def refresh_mem_maps(self):
        if not self.client.connected:
            print("[MemForm] Not connected")
            return

        regions, err = self.client.mem_maps()
        print(f"[MemForm] mem_maps returned: regions={regions}, err={err}")
        if err:
            self.mem_regions = []
            return

        self.mem_regions = sorted(regions, key=lambda r: r[0])
        print(f"[MemForm] mem_regions: {[(hex(b), hex(e), p) for b, e, p in self.mem_regions]}")
        if self.view_addr:
            self.update_current_region()

    def find_region(self, addr):
        """Find the memory region containing the given address."""
        for begin, end, perm in self.mem_regions:
            if begin <= addr < end:
                return (begin, end, perm)
        return None

    def update_current_region(self):
        """Update current region info based on view_addr."""
        self.current_region = self.find_region(self.view_addr)
        if self.current_region:
            begin, end, perm = self.current_region
            perm_str = ""
            perm_str += "R" if perm & 1 else "-"
            perm_str += "W" if perm & 2 else "-"
            perm_str += "X" if perm & 4 else "-"
            self.region_label.setText(
                f"Region: 0x{begin:X} - 0x{end:X} [{perm_str}] (size: 0x{end - begin:X})"
            )
            self.update_scrollbar()
        else:
            self.region_label.setText("Region: Invalid/Unmapped")
            self.region_label.setStyleSheet("color: red; font-size: 9px;")

    def on_lines_changed(self, value):
        """Handle lines count change."""
        self.LINES_VISIBLE = value
        if self.current_region:
            self.update_scrollbar()
            self.load_and_display()

    def update_scrollbar(self):
        """Update scrollbar range based on current region."""
        if not self.current_region:
            self.scrollbar.setMaximum(0)
            return

        begin, end, _ = self.current_region
        total_bytes = end - begin
        total_lines = (total_bytes + self.BYTES_PER_LINE - 1) // self.BYTES_PER_LINE
        max_scroll = max(0, total_lines - self.LINES_VISIBLE)
        self.scrollbar.setMaximum(max_scroll)

        # Set current position
        offset_from_begin = self.view_addr - begin
        current_line = offset_from_begin // self.BYTES_PER_LINE
        self.scrollbar.blockSignals(True)
        self.scrollbar.setValue(current_line)
        self.scrollbar.blockSignals(False)

    def on_goto(self):
        addr_text = self.addr_input.text().strip().upper()
        reg_names = {f'X{i}': i for i in range(29)}
        reg_names.update({'FP': 29, 'LR': 30, 'SP': 31, 'PC': 32})

        if addr_text in reg_names:
            val, err = self.client.read_reg(reg_names[addr_text])
            if err:
                return
            addr = val
        else:
            try:
                addr = int(addr_text, 0)
            except ValueError:
                return

        # Set highlight and refresh
        self.highlight_addr = addr
        self.refresh_mem_maps()
        self.goto_address(addr)

    def goto_address(self, addr):
        """Navigate to a specific address, centering it in the view."""
        if not self.client.connected:
            return

        # Find region for this address first
        region = self.find_region(addr)
        if not region:
            # Try to find nearest region
            region = self.find_nearest_region(addr)
            if region:
                addr = region[0]  # Jump to region start

        # Align address to line boundary
        target_line_addr = (addr // self.BYTES_PER_LINE) * self.BYTES_PER_LINE

        # Calculate view_addr to center the target line
        # Put target line in the middle of visible area
        lines_before = self.LINES_VISIBLE // 2
        self.view_addr = target_line_addr - (lines_before * self.BYTES_PER_LINE)

        # Clamp to region bounds if we have a region
        if region:
            begin, end, _ = region
            if self.view_addr < begin:
                self.view_addr = begin
            max_view = end - (self.LINES_VISIBLE * self.BYTES_PER_LINE)
            if self.view_addr > max_view:
                self.view_addr = max(begin, max_view)

        self.update_current_region()
        self.load_and_display()

    def on_scroll(self, value):
        """Handle scrollbar value change - auto-refresh data."""
        if not self.current_region:
            return

        begin, end, _ = self.current_region
        new_addr = begin + value * self.BYTES_PER_LINE

        # Clamp to region bounds
        if new_addr < begin:
            new_addr = begin
        if new_addr >= end:
            new_addr = max(begin, end - self.LINES_VISIBLE * self.BYTES_PER_LINE)

        self.view_addr = new_addr
        self.load_and_display()

    def load_and_display(self):
        """Load memory data for current view and display it."""
        if not self.client.connected:
            return

        # If no current region, try to find nearest valid region
        if not self.current_region:
            nearest = self.find_nearest_region(self.view_addr)
            if nearest:
                self.view_addr = nearest[0]  # Jump to region start
                self.current_region = nearest
                self.update_current_region()
            else:
                if not self.mem_regions:
                    self.hex_display.setPlainText(
                        "No mapped memory regions.\n"
                        "Please load SO and setup stack first."
                    )
                else:
                    self.hex_display.setPlainText(
                        f"Address 0x{self.view_addr:X} not in any mapped region.\n"
                        f"Available regions: {len(self.mem_regions)}"
                    )
                self.region_label.setStyleSheet("color: red; font-size: 9px;")
                return

        self.region_label.setStyleSheet("color: green; font-size: 9px;")

        begin, end, _ = self.current_region
        read_size = self.LINES_VISIBLE * self.BYTES_PER_LINE

        # Auto-adjust view_addr to ensure full display
        if self.view_addr < begin:
            self.view_addr = begin

        # If view_addr + read_size exceeds end, adjust view_addr backwards
        if self.view_addr + read_size > end:
            self.view_addr = max(begin, end - read_size)
            # Update scrollbar position
            self.scrollbar.blockSignals(True)
            offset_from_begin = self.view_addr - begin
            self.scrollbar.setValue(offset_from_begin // self.BYTES_PER_LINE)
            self.scrollbar.blockSignals(False)

        # Recalculate actual read size (for small regions)
        read_size = min(read_size, end - self.view_addr)

        if read_size <= 0:
            self.hex_display.setPlainText("Region too small")
            return

        data, err = self.client.read_mem(self.view_addr, read_size)
        if err:
            self.hex_display.setPlainText(f"Error: {err}")
            return

        data = data or b''
        self.update_display(data)

    def find_nearest_region(self, addr):
        """Find the nearest memory region to the given address."""
        if not self.mem_regions:
            return None

        # First check if addr is in any region
        for region in self.mem_regions:
            if region[0] <= addr < region[1]:
                return region

        # Find nearest region
        nearest = None
        min_distance = float('inf')
        for region in self.mem_regions:
            begin, end, _ = region
            if addr < begin:
                dist = begin - addr
            else:
                dist = addr - end
            if dist < min_distance:
                min_distance = dist
                nearest = region

        return nearest

    def update_display(self, data):
        """Update hex display with given data, highlighting target address."""
        if not data:
            self.hex_display.setPlainText("No data")
            return

        # Determine which line should be highlighted
        highlight_line = -1
        if self.highlight_addr is not None:
            highlight_line_addr = (self.highlight_addr // self.BYTES_PER_LINE) * self.BYTES_PER_LINE
            if self.view_addr <= highlight_line_addr < self.view_addr + len(data):
                highlight_line = (highlight_line_addr - self.view_addr) // self.BYTES_PER_LINE

        lines = []
        for i in range(0, len(data), self.BYTES_PER_LINE):
            addr = self.view_addr + i
            chunk = data[i:i + self.BYTES_PER_LINE]

            hex_str = " ".join(f"{b:02X}" for b in chunk)
            hex_str = hex_str.ljust(self.BYTES_PER_LINE * 3 - 1)

            ascii_str = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)

            line_idx = i // self.BYTES_PER_LINE
            line_text = f"{addr:012X}  {hex_str}  {ascii_str}"

            if line_idx == highlight_line:
                # Highlight this line with yellow background
                lines.append(f'<span style="background-color: #FFFF99;">{line_text}</span>')
            else:
                lines.append(line_text)

        # Use HTML to support highlighting
        html = '<pre style="font-family: Consolas; font-size: 9pt; margin: 0;">' + "<br>".join(lines) + '</pre>'
        self.hex_display.setHtml(html)

    def OnClose(self, form):
        self.client.remove_callback(self.on_event)


# ============================================================================
# View Management
# ============================================================================

EMU_REG_FORM = None
EMU_MEM_FORM = None


def close_widget_by_name(name):
    """Close existing widget by name (from previous script run)."""
    widget = ida_kernwin.find_widget(name)
    if widget:
        ida_kernwin.close_widget(widget, 0)


def cleanup_emu():
    """Clean up all emulator resources and exit.

    This function:
    - Disconnects from the server
    - Closes all emulator views
    - Clears highlights
    - Resets global state
    """
    global EMU_REG_FORM, EMU_MEM_FORM

    print("[*] Cleaning up emulator resources...")

    # Disconnect client
    client = EmuClient.instance()
    if client.connected:
        client.disconnect()
        print("[*] Disconnected from server")

    # Reset client singleton
    EmuClient._instance = None

    # Close views
    close_widget_by_name("Emu Registers")
    close_widget_by_name("Emu Memory")
    EMU_REG_FORM = None
    EMU_MEM_FORM = None
    print("[*] Closed emulator views")

    # Clear all highlights (current and upcoming)
    clear_all_highlights()
    print("[*] Cleared highlights")

    print("[+] Emulator cleanup complete")


def open_emu_views():
    global EMU_REG_FORM, EMU_MEM_FORM

    # Close existing windows from previous script run
    close_widget_by_name("Emu Registers")
    close_widget_by_name("Emu Memory")

    EMU_REG_FORM = None
    EMU_MEM_FORM = None

    # Register view
    EMU_REG_FORM = EmuRegForm()
    EMU_REG_FORM.Show("Emu Registers")

    # Memory view
    EMU_MEM_FORM = EmuMemForm()
    EMU_MEM_FORM.Show("Emu Memory")

    # Dock registers to right of IDA View, memory below registers
    ida_kernwin.set_dock_pos("Emu Registers", "IDA View-A", ida_kernwin.DP_RIGHT)
    ida_kernwin.set_dock_pos("Emu Memory", "Emu Registers", ida_kernwin.DP_BOTTOM)

    # Resize dock width using QMainWindow.resizeDocks()
    reg_widget = ida_kernwin.find_widget("Emu Registers")
    if reg_widget:
        qt_widget = ida_kernwin.PluginForm.TWidgetToPyQtWidget(reg_widget)
        if qt_widget:
            main_window = qt_widget.window()
            if main_window and hasattr(main_window, 'resizeDocks'):
                # Find the dock widgets
                dock = qt_widget.parent()
                while dock and dock.__class__.__name__ != 'QDockWidget':
                    dock = dock.parent()
                if dock:
                    from PyQt5.QtCore import Qt
                    main_window.resizeDocks([dock], [180], Qt.Horizontal)


# ============================================================================
# IDA Actions - Run To Cursor
# ============================================================================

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

        # Get current cursor address in IDA View
        ea = idc.get_screen_ea()
        if ea == idaapi.BADADDR:
            print("[-] Invalid address")
            return 1

        # Convert IDA EA to emulator address (add so_base)
        target_addr = ea + client.so_base
        print(f"[*] Running to 0x{target_addr:X} (IDA EA: 0x{ea:X})")

        # Execute run_to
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

        # Highlight final position
        final_ea = final_pc - client.so_base
        highlight_ea(final_ea)

        # Refresh upcoming instructions if available
        if client.inst_trace_loaded:
            addresses, _ = client.get_upcoming_instructions(5)
            if addresses:
                highlight_upcoming(addresses, client.so_base)

        # Notify views to refresh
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
    "F4",  # Hotkey
    "Run emulation to cursor position",
    -1
)


def register_actions():
    """Register IDA actions."""
    # Unregister first in case of reload
    idaapi.unregister_action(RUN_TO_ACTION_NAME)
    # Register action
    if idaapi.register_action(RUN_TO_ACTION_DESC):
        print(f"[+] Registered action: {RUN_TO_ACTION_NAME} (Hotkey: F4)")
    else:
        print(f"[-] Failed to register action: {RUN_TO_ACTION_NAME}")


def unregister_actions():
    """Unregister IDA actions."""
    idaapi.unregister_action(RUN_TO_ACTION_NAME)


# ============================================================================
# IDA Plugin
# ============================================================================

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
        dialog.exec_()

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
    dialog.exec_()
