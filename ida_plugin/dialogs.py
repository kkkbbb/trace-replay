# -*- coding: utf-8 -*-
"""
Dialog classes for emulator setup and memory history.
"""

from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QLineEdit, QPushButton, QTextEdit, QGroupBox,
    QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem,
    QHeaderView, QTabWidget
)
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QFont

from .client import EmuClient, RegId
from .highlight import highlight_ea, highlight_upcoming, highlight_history_ea, clear_history_highlight


def cleanup_ida_segments():
    """Remove segments created by sync and rebase IDA back to original base."""
    import idaapi
    import ida_segment
    import idc

    print("[*] cleanup_ida_segments: starting...")

    # 1. Delete all emu_* segments (created by sync_server_regions_to_ida)
    segs_to_delete = []
    n = ida_segment.get_segm_qty()
    print(f"[*] Total segments: {n}")
    for i in range(n):
        seg = ida_segment.getnseg(i)
        if seg:
            name = idc.get_segm_name(seg.start_ea)
            if name and name.startswith("emu_"):
                segs_to_delete.append(seg.start_ea)
                print(f"[*] Will delete: '{name}' at 0x{seg.start_ea:X}")

    for ea in segs_to_delete:
        ok = idaapi.del_segm(ea, idaapi.SEGMOD_KILL)
        print(f"[*] del_segm(0x{ea:X}) -> {ok}")

    # 2. Rebase back to 0
    current_base = idaapi.get_imagebase()
    print(f"[*] Current image base: 0x{current_base:X}")
    if current_base != 0:
        delta = -current_base
        print(f"[*] Rebasing IDA back: 0x{current_base:X} -> 0x0 (delta=-0x{current_base:X})")
        result = idaapi.rebase_program(delta, idaapi.MSF_FIXONCE)
        if result == 0:
            print("[+] Rebase back to 0x0 OK")
        else:
            print(f"[-] Rebase back failed (code {result})")

    print(f"[+] cleanup_ida_segments done: removed {len(segs_to_delete)} segment(s)")


def rebase_ida_to(so_base, log_func=None):
    """Rebase IDA database so that addresses match the server's absolute addresses."""
    import idaapi

    def log(msg):
        if log_func:
            log_func(msg)
        print(msg)

    if so_base == 0:
        log("[*] so_base is 0, no rebase needed")
        return

    current_base = idaapi.get_imagebase()
    if current_base == so_base:
        log(f"[*] Already rebased to 0x{so_base:X}")
        return

    delta = so_base - current_base
    log(f"[*] Rebasing IDA: 0x{current_base:X} -> 0x{so_base:X} (delta=0x{delta:X})")

    try:
        result = idaapi.rebase_program(delta, idaapi.MSF_FIXONCE)
        if result == 0:
            log(f"[+] Rebase OK")
        else:
            log(f"[-] Rebase failed (code {result})")
    except Exception as e:
        log(f"[-] Rebase exception: {e}")


def _create_ida_segment(start, end, perm, seg_name, data, log):
    """Create a single IDA segment with data. Returns True on success.

    Does NOT call auto_mark_range to avoid undo buffer overflow.
    """
    import idaapi
    import ida_segment

    existing = ida_segment.getseg(start)
    if existing and existing.start_ea == start:
        return False

    size = end - start

    seg = idaapi.segment_t()
    seg.start_ea = start
    seg.end_ea = end
    seg.align = idaapi.saRelByte
    seg.comb = idaapi.scPub
    seg.bitness = 2  # 64-bit

    if perm & 4:
        seg.type = idaapi.SEG_CODE
    else:
        seg.type = idaapi.SEG_DATA

    seg_class = "CODE" if perm & 4 else "DATA"
    ok = idaapi.add_segm_ex(seg, seg_name, seg_class, idaapi.ADDSEG_NOSREG)
    if not ok:
        log(f"[-] Failed to create segment '{seg_name}' at 0x{start:X}-0x{end:X}")
        return False

    if data and len(data) > 0:
        idaapi.put_bytes(start, data)

    # NOT calling auto_mark_range here to avoid undo buffer overflow.
    # User navigates to the segment and IDA will disassemble on demand,
    # or user presses 'C' to create code.

    log(f"[+] Created segment '{seg_name}': 0x{start:X}-0x{end:X} (size=0x{size:X}, "
        f"perm={'R' if perm & 1 else '-'}{'W' if perm & 2 else '-'}{'X' if perm & 4 else '-'})")
    return True



def sync_server_regions_to_ida(client, log_func=None):
    """Sync all memory regions from server to IDA that IDA doesn't already have.

    Uses mem_maps() to list regions, then read_mem() per region.
    After rebase, all addresses are absolute - no translation needed.
    """
    import ida_segment

    MAX_REGION_SIZE = 0x10000000  # 256MB max per region

    def log(msg):
        if log_func:
            log_func(msg)
        print(msg)

    regions, err = client.mem_maps()
    if err:
        log(f"[-] Failed to get mem_maps: {err}")
        return

    if not regions:
        log("[*] No memory regions on server")
        return

    log(f"[*] Server has {len(regions)} memory regions")
    created = 0

    for begin, end, perm in regions:
        size = end - begin
        if size <= 0 or size > MAX_REGION_SIZE:
            log(f"[*] Skip 0x{begin:X}-0x{end:X} (size 0x{size:X} too large)")
            continue

        # Skip if IDA already has a segment at this start address
        existing = ida_segment.getseg(begin)
        if existing:
            continue

        perm_str = f"{'R' if perm & 1 else '-'}{'W' if perm & 2 else '-'}{'X' if perm & 4 else '-'}"
        seg_name = f"emu_{begin:X}"

        # Read data from server
        data = None
        try:
            data, read_err = client.read_mem(begin, size)
            if read_err:
                log(f"[!] read_mem 0x{begin:X} failed: {read_err}")
                data = None
        except Exception as e:
            log(f"[!] read_mem 0x{begin:X} exception: {e}")

        if _create_ida_segment(begin, end, perm, seg_name, data, log):
            created += 1

    if created > 0:
        log(f"[+] Synced {created} new region(s) to IDA")
    else:
        log("[*] No new regions to sync (all already in IDA)")


class MemHistoryDialog(QDialog):
    """Dialog to display memory access history for an address."""

    def __init__(self, addr, parent=None):
        super().__init__(parent)
        self.addr = addr
        self.client = EmuClient.instance()
        self.read_records = []
        self.write_records = []

        self.setWindowTitle(f"Memory History: 0x{addr:X}")
        self.setMinimumSize(600, 400)
        self.init_ui()
        self.load_history()

    def closeEvent(self, event):
        """Clear green highlight when dialog is closed."""
        clear_history_highlight()
        super().closeEvent(event)

    def init_ui(self):
        layout = QVBoxLayout(self)

        # Address label
        addr_label = QLabel(f"Address: 0x{self.addr:X}")
        addr_label.setFont(QFont("Consolas", 10))
        layout.addWidget(addr_label)

        # Tab widget for Reads/Writes
        self.tab_widget = QTabWidget()

        # Read history table
        self.read_table = QTableWidget()
        self.read_table.setColumnCount(3)
        self.read_table.setHorizontalHeaderLabels(["PC", "Value", "Size"])
        self.read_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.read_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.read_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.read_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.read_table.setFont(QFont("Consolas", 9))
        self.read_table.doubleClicked.connect(lambda idx: self.on_row_double_click(self.read_table, idx))
        self.tab_widget.addTab(self.read_table, "Reads")

        # Write history table
        self.write_table = QTableWidget()
        self.write_table.setColumnCount(3)
        self.write_table.setHorizontalHeaderLabels(["PC", "Value", "Size"])
        self.write_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.write_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.write_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.write_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.write_table.setFont(QFont("Consolas", 9))
        self.write_table.doubleClicked.connect(lambda idx: self.on_row_double_click(self.write_table, idx))
        self.tab_widget.addTab(self.write_table, "Writes")

        layout.addWidget(self.tab_widget)

        # Close button
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.close)
        btn_layout.addWidget(close_btn)
        layout.addLayout(btn_layout)

    def load_history(self):
        """Load read and write history from server."""
        if not self.client.connected:
            return

        # Load read history
        reads, err = self.client.query_read_history(self.addr)
        if not err and reads:
            self.read_records = reads
            self.populate_table(self.read_table, reads)

        # Load write history
        writes, err = self.client.query_write_history(self.addr)
        if not err and writes:
            self.write_records = writes
            self.populate_table(self.write_table, writes)

        # Update tab titles with counts
        self.tab_widget.setTabText(0, f"Reads ({len(self.read_records)})")
        self.tab_widget.setTabText(1, f"Writes ({len(self.write_records)})")

    def populate_table(self, table, records):
        """Populate table with memory access records."""
        table.setRowCount(len(records))
        for row, record in enumerate(records):
            pc_item = QTableWidgetItem(f"0x{record['pc']:X}")
            pc_item.setFlags(pc_item.flags() & ~Qt.ItemIsEditable)
            table.setItem(row, 0, pc_item)

            value_item = QTableWidgetItem(f"0x{record['value']:X}")
            value_item.setFlags(value_item.flags() & ~Qt.ItemIsEditable)
            table.setItem(row, 1, value_item)

            size_item = QTableWidgetItem(str(record['size']))
            size_item.setFlags(size_item.flags() & ~Qt.ItemIsEditable)
            table.setItem(row, 2, size_item)

    def on_row_double_click(self, table, index):
        """Handle double-click on a row - jump to PC in IDA and highlight green."""
        row = index.row()
        pc_item = table.item(row, 0)
        if pc_item:
            try:
                pc = int(pc_item.text(), 16)
                ida_ea = self.client.server_to_ida(pc)
                highlight_history_ea(ida_ea)
            except ValueError:
                pass


class EmuSetupDialog(QDialog):
    """Setup dialog for emulator configuration."""

    # Callback for opening views (set by main module to avoid circular import)
    open_views_callback = None
    # Callback for cleanup (set by main module)
    cleanup_callback = None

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

        # Trace bundle
        setup_layout.addWidget(QLabel("Trace Bundle:"), 3, 0)
        self.trace_path_input = QLineEdit()
        setup_layout.addWidget(self.trace_path_input, 3, 1)
        self.trace_browse_btn = QPushButton("...")
        self.trace_browse_btn.setFixedWidth(30)
        self.trace_browse_btn.clicked.connect(self.browse_trace)
        setup_layout.addWidget(self.trace_browse_btn, 3, 2)
        self.load_trace_btn = QPushButton("Load")
        self.load_trace_btn.clicked.connect(self.on_load_trace)
        setup_layout.addWidget(self.load_trace_btn, 3, 5)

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
                if self.client.so_loaded:
                    self.log(f"  SO loaded at base 0x{self.client.so_base:X}")
                    self.so_base_input.setText(f"0x{self.client.so_base:X}")
                if self.client.stack_setup:
                    self.log("  Stack setup: Yes")
                if self.client.so_loaded:
                    try:
                        rebase_ida_to(self.client.so_base, self.log)
                    except Exception as e:
                        self.log(f"[-] Rebase error: {e}")
                if self.client.trace_loaded:
                    self.log("  Trace loaded: Yes")
                    try:
                        sync_server_regions_to_ida(self.client, self.log)
                    except Exception as e:
                        self.log(f"[-] Sync error: {e}")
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
            rebase_ida_to(base, self.log)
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
            highlight_ea(self.client.server_to_ida(entry))
        else:
            QMessageBox.warning(self, "Error", f"Set entry failed: {msg}")

    def on_load_trace(self):
        if not self.client.connected:
            QMessageBox.warning(self, "Error", "Not connected")
            return

        path = self.trace_path_input.text().strip()
        if not path:
            QMessageBox.warning(self, "Error", "Select trace_bundle.pb")
            return

        success, msg = self.client.load_trace(path)
        if success:
            self.log(f"Loaded trace bundle: {path}")
            try:
                rebase_ida_to(self.client.so_base, self.log)
            except Exception as e:
                self.log(f"[-] Rebase error: {e}")
            try:
                sync_server_regions_to_ida(self.client, self.log)
            except Exception as e:
                self.log(f"[-] Sync error: {e}")
            self.refresh_upcoming_highlights()
        else:
            QMessageBox.warning(self, "Error", f"Load failed: {msg}")

    def refresh_upcoming_highlights(self):
        """Refresh upcoming instruction highlights."""
        if not self.client.connected:
            return

        if not self.client.inst_trace_loaded:
            return

        addresses, err = self.client.get_upcoming_instructions(5)
        if not err and addresses:
            highlight_upcoming(addresses)
            self.log(f"Upcoming: {', '.join(f'0x{a:X}' for a in addresses)}")

    def open_views(self):
        if EmuSetupDialog.open_views_callback:
            EmuSetupDialog.open_views_callback()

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
            if EmuSetupDialog.cleanup_callback:
                QTimer.singleShot(100, EmuSetupDialog.cleanup_callback)
