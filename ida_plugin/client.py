# -*- coding: utf-8 -*-
"""
Emulator Client - Singleton class for server communication.
"""

import struct
import socket

from .proto import (
    decode_varint, decode_message,
    encode_int32, encode_uint32, encode_uint64,
    encode_string, encode_message
)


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
    QUERY_READ_HISTORY = 19
    QUERY_WRITE_HISTORY = 20
    GET_DYNAMIC_REGIONS = 21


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
        self.inst_trace_loaded = False
        self.callbacks = []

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
            self.sock.settimeout(5.0)
            self.sock.connect((host, port))
            self.connected = True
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
        if success:
            self._fetch_server_info()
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

            if wire_type == 2:
                length, pos = decode_varint(data, pos)
                if tag == 1:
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
        return False, "LoadInstructionTrace is obsolete; use Load Trace with trace_bundle.pb"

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

            if wire_type == 0:
                value, pos = decode_varint(data, pos)
                if tag == 1:
                    addresses.append(value)
            elif wire_type == 2:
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

        run_to_resp = fields.get(17, b'')
        if run_to_resp:
            resp_fields = decode_message(run_to_resp)
            result = {
                'final_pc': resp_fields.get(1, 0),
                'steps_executed': resp_fields.get(2, 0),
                'reached_target': resp_fields.get(3, 0) == 1,
                'error': error,
            }
            self.notify('run_to', result)
            return result, None
        return None, "No response data"

    def _parse_mem_access_records(self, data):
        """Parse repeated MemAccessRecordProto messages."""
        records = []
        pos = 0
        while pos < len(data):
            key, pos = decode_varint(data, pos)
            tag = key >> 3
            wire_type = key & 0x7

            if wire_type == 2:
                length, pos = decode_varint(data, pos)
                if tag == 1:
                    record_data = data[pos:pos + length]
                    record_fields = decode_message(record_data)
                    records.append({
                        'pc': record_fields.get(1, 0),
                        'addr': record_fields.get(2, 0),
                        'value': record_fields.get(3, 0),
                        'size': record_fields.get(4, 0),
                    })
                pos += length
            elif wire_type == 0:
                _, pos = decode_varint(data, pos)
            else:
                break
        return records

    def query_read_history(self, addr):
        """Query memory read history for an address.
        Args:
            addr: Memory address to query
        Returns: (list of {pc, addr, value, size}, error)
        """
        query_msg = encode_uint64(1, addr)
        req = encode_int32(1, Command.QUERY_READ_HISTORY) + encode_message(29, query_msg)

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        history_resp = fields.get(18, b'')
        if history_resp:
            return self._parse_mem_access_records(history_resp), None
        return [], None

    def query_write_history(self, addr):
        """Query memory write history for an address.
        Args:
            addr: Memory address to query
        Returns: (list of {pc, addr, value, size}, error)
        """
        query_msg = encode_uint64(1, addr)
        req = encode_int32(1, Command.QUERY_WRITE_HISTORY) + encode_message(30, query_msg)

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        history_resp = fields.get(19, b'')
        if history_resp:
            return self._parse_mem_access_records(history_resp), None
        return [], None

    def get_dynamic_regions(self):
        """Get dynamic execution memory regions loaded from trace bundle.
        Returns: (list of {start_addr, end_addr, perm, path, data}, error)
        """
        req = encode_int32(1, Command.GET_DYNAMIC_REGIONS) + encode_message(31, b'')

        resp_data, err = self._send_request(req)
        if err:
            return None, err

        fields = decode_message(resp_data)
        success = fields.get(1, 0) == 1
        error = fields.get(2, b'').decode('utf-8') if isinstance(fields.get(2), bytes) else ''

        if not success:
            return None, error

        regions_resp = fields.get(20, b'')
        if regions_resp:
            return self._parse_dynamic_regions(regions_resp), None
        return [], None

    def _parse_dynamic_regions(self, data):
        """Parse repeated DynamicExecRegionProto messages from GetDynamicRegionsResponse."""
        regions = []
        pos = 0
        while pos < len(data):
            key, pos = decode_varint(data, pos)
            tag = key >> 3
            wire_type = key & 0x7

            if wire_type == 2:
                length, pos = decode_varint(data, pos)
                if tag == 1:
                    region_data = data[pos:pos + length]
                    region_fields = decode_message(region_data)
                    regions.append({
                        'start_addr': region_fields.get(1, 0),
                        'end_addr': region_fields.get(2, 0),
                        'perm': region_fields.get(3, 0),
                        'path': region_fields.get(4, b'').decode('utf-8') if isinstance(region_fields.get(4), bytes) else region_fields.get(4, ''),
                        'data': region_fields.get(5, b''),
                    })
                pos += length
            elif wire_type == 0:
                _, pos = decode_varint(data, pos)
            else:
                break
        return regions
