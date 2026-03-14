# -*- coding: utf-8 -*-
"""
IDA Dockable Forms for emulator views (Registers and Memory).
"""

import idaapi
import ida_kernwin

from PySide6.QtWidgets import (
    QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView, QScrollBar,
    QSpinBox, QPlainTextEdit, QMenu
)
from PySide6.QtCore import Qt, QTimer, QObject, QEvent
from PySide6.QtGui import QFont, QColor, QFontMetrics

from .client import EmuClient, RegId
from .highlight import highlight_ea, highlight_upcoming
from .dialogs import MemHistoryDialog, sync_server_regions_to_ida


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


class EmuRegForm(idaapi.PluginForm):
    """Register view - dockable in IDA"""

    # Callback for cleanup (set by main module)
    cleanup_callback = None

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

        self.goto_pc_btn = QPushButton("Go to PC")
        self.goto_pc_btn.clicked.connect(self.on_goto_pc)
        ctrl_layout.addWidget(self.goto_pc_btn)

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
        num_rows = (33 + 1) // 2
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
            col_base = (i % 2) * 2

            name_item = QTableWidgetItem(RegId.name(i))
            name_item.setFlags(name_item.flags() & ~Qt.ItemIsEditable)
            self.reg_table.setItem(row, col_base, name_item)

            val_item = QTableWidgetItem("---")
            val_item.setFlags(val_item.flags() & ~Qt.ItemIsEditable)
            self.reg_table.setItem(row, col_base + 1, val_item)

        self.reg_table.cellDoubleClicked.connect(self.on_cell_double_click)

        layout.addWidget(self.reg_table)

    def on_event(self, event, data=None):
        try:
            if event in ('step', 'regs_changed', 'connected', 'run_to'):
                self.refresh_regs()
                if event == 'run_to' and data:
                    self.step_count += data.get('steps_executed', 0)
                    self.step_label.setText(str(self.step_count))
                    sync_server_regions_to_ida(self.client)
            elif event == 'reset':
                self.step_count = 0
                self.step_label.setText("0")
                self.prev_regs = {}
                self.refresh_regs()
        except Exception as e:
            print(f"[-] on_event({event}) exception: {e}")

    def on_goto_pc(self):
        """Jump to current PC position in IDA view."""
        if not self.client.connected:
            return

        pc, err = self.client.read_reg(RegId.PC)
        if err:
            print(f"[-] Failed to read PC: {err}")
            return

        if pc:
            ida_ea = self.client.server_to_ida(pc)
            highlight_ea(ida_ea)
            print(f"[*] Jumped to PC: 0x{pc:X} (IDA EA: 0x{ida_ea:X})")

    def on_reset(self):
        if not self.client.connected:
            return

        success, msg = self.client.reset()
        if success:
            self.step_count = 0
            self.step_label.setText("0")
            self.prev_regs = {}
            self.client._fetch_server_info()
            self.refresh_regs()
            pc, err = self.client.read_reg(RegId.PC)
            if not err and pc:
                highlight_ea(self.client.server_to_ida(pc))
            print("[+] Emulator reset")
        else:
            print(f"[-] Reset failed: {msg}")

    def on_step(self):
        if not self.client.connected:
            return

        try:
            success, result = self.client.step()
            if success:
                self.step_count += 1
                self.step_label.setText(str(self.step_count))
                ida_ea = self.client.server_to_ida(result)
                highlight_ea(ida_ea)
                self.refresh_regs()
                self.refresh_upcoming_highlights()
            else:
                print(f"[-] Step failed: {result}")
        except Exception as e:
            print(f"[-] Step exception: {e}")

    def refresh_upcoming_highlights(self):
        """Refresh upcoming instruction highlights."""
        if not self.client.inst_trace_loaded:
            return

        addresses, err = self.client.get_upcoming_instructions(5)
        if not err and addresses:
            highlight_upcoming(addresses)

    def on_step_n(self):
        if not self.client.connected:
            return

        try:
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
                highlight_ea(self.client.server_to_ida(pc))

            self.refresh_regs()
            self.refresh_upcoming_highlights()
            sync_server_regions_to_ida(self.client)
        except Exception as e:
            print(f"[-] Step N exception: {e}")

    def refresh_regs(self):
        if not self.client.connected:
            return

        regs = self.client.read_all_regs()

        for i in range(33):
            row = i // 2
            col_base = (i % 2) * 2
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
        if col not in (1, 3):
            return
        item = self.reg_table.item(row, col)
        if not item:
            return
        text = item.text()
        if text.startswith("0x"):
            try:
                addr = int(text, 16)
                self.client.notify('goto_mem', addr)
            except ValueError:
                pass

    def on_exit(self):
        """Exit and cleanup all emulator resources."""
        if EmuRegForm.cleanup_callback:
            QTimer.singleShot(100, EmuRegForm.cleanup_callback)

    def OnClose(self, form):
        self.client.remove_callback(self.on_event)


class EmuMemForm(idaapi.PluginForm):
    """Memory view - dockable in IDA with auto-refresh scrolling"""

    BYTES_PER_LINE = 16
    LINES_VISIBLE = 20
    PAGE_SIZE = 0x200

    def OnCreate(self, form):
        self.parent = self.FormToPyQtWidget(form)
        self.client = EmuClient.instance()
        self.view_addr = 0
        self.mem_regions = []
        self.current_region = None
        self.LINES_VISIBLE = 20
        self.highlight_addr = None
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

        # Hex display
        hex_layout = QHBoxLayout()

        self.hex_display = QPlainTextEdit()
        self.hex_display.setReadOnly(True)
        self.hex_font = QFont("Consolas", 9)
        self.hex_display.setFont(self.hex_font)
        self.hex_display.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.hex_display.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        self.font_metrics = QFontMetrics(self.hex_font)
        self.char_width = self.font_metrics.horizontalAdvance('0')
        self.line_height = self.font_metrics.lineSpacing()

        self.wheel_filter = WheelEventFilter(self._handle_wheel)
        self.hex_display.installEventFilter(self.wheel_filter)

        self.hex_display.setContextMenuPolicy(Qt.CustomContextMenu)
        self.hex_display.customContextMenuRequested.connect(self.show_context_menu)

        hex_layout.addWidget(self.hex_display)

        self.scrollbar = QScrollBar(Qt.Vertical)
        self.scrollbar.valueChanged.connect(self.on_scroll)
        hex_layout.addWidget(self.scrollbar)

        layout.addLayout(hex_layout)

    def _handle_wheel(self, delta):
        """Handle mouse wheel to scroll memory view, supports cross-region scrolling."""
        lines_to_scroll = 3

        if not self.current_region:
            return

        begin, end, _ = self.current_region
        bytes_to_scroll = lines_to_scroll * self.BYTES_PER_LINE

        if delta > 0:
            new_addr = self.view_addr - bytes_to_scroll
            if new_addr < begin:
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
            new_addr = self.view_addr + bytes_to_scroll
            max_view = end - (self.LINES_VISIBLE * self.BYTES_PER_LINE)
            if new_addr > max_view:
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
            self.highlight_addr = data
            self.refresh_mem_maps()
            self.goto_address(data)

    def refresh_mem_maps(self):
        if not self.client.connected:
            return

        regions, err = self.client.mem_maps()
        if err:
            self.mem_regions = []
            return

        self.mem_regions = sorted(regions, key=lambda r: r[0])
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

        self.highlight_addr = addr
        self.refresh_mem_maps()
        self.goto_address(addr)

    def goto_address(self, addr):
        """Navigate to a specific address, centering it in the view."""
        if not self.client.connected:
            return

        region = self.find_region(addr)
        if not region:
            region = self.find_nearest_region(addr)
            if region:
                addr = region[0]

        target_line_addr = (addr // self.BYTES_PER_LINE) * self.BYTES_PER_LINE

        lines_before = self.LINES_VISIBLE // 2
        self.view_addr = target_line_addr - (lines_before * self.BYTES_PER_LINE)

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

        if not self.current_region:
            nearest = self.find_nearest_region(self.view_addr)
            if nearest:
                self.view_addr = nearest[0]
                self.current_region = nearest
                self.update_current_region()
            else:
                if not self.mem_regions:
                    self._show_table_message("No mapped memory regions. Please load SO and setup stack first.")
                else:
                    self._show_table_message(f"Address 0x{self.view_addr:X} not in any mapped region.")
                self.region_label.setStyleSheet("color: red; font-size: 9px;")
                return

        self.region_label.setStyleSheet("color: green; font-size: 9px;")

        begin, end, _ = self.current_region
        read_size = self.LINES_VISIBLE * self.BYTES_PER_LINE

        if self.view_addr < begin:
            self.view_addr = begin

        if self.view_addr + read_size > end:
            self.view_addr = max(begin, end - read_size)
            self.scrollbar.blockSignals(True)
            offset_from_begin = self.view_addr - begin
            self.scrollbar.setValue(offset_from_begin // self.BYTES_PER_LINE)
            self.scrollbar.blockSignals(False)

        read_size = min(read_size, end - self.view_addr)

        if read_size <= 0:
            self._show_table_message("Region too small")
            return

        data, err = self.client.read_mem(self.view_addr, read_size)
        if err:
            self._show_table_message(f"Error: {err}")
            return

        data = data or b''
        self.update_display(data)

    def find_nearest_region(self, addr):
        """Find the nearest memory region to the given address."""
        if not self.mem_regions:
            return None

        for region in self.mem_regions:
            if region[0] <= addr < region[1]:
                return region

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

            line_text = f"{addr:012X}  {hex_str}  {ascii_str}"

            line_idx = i // self.BYTES_PER_LINE
            if line_idx == highlight_line:
                lines.append(f">{line_text}")
            else:
                lines.append(f" {line_text}")

        self.hex_display.setPlainText("\n".join(lines))

    def _show_table_message(self, message):
        """Show a message in the display."""
        self.hex_display.setPlainText(message)

    def get_address_at_position(self, pos):
        """Get the memory address at the given widget position using cursor."""
        cursor = self.hex_display.cursorForPosition(pos)
        block_num = cursor.blockNumber()
        col = cursor.positionInBlock()

        line_addr = self.view_addr + block_num * self.BYTES_PER_LINE

        HEX_START = 15
        HEX_END = 15 + 47
        ASCII_START = 64

        if col < HEX_START:
            return line_addr
        elif col < HEX_END:
            hex_col = col - HEX_START
            byte_offset = hex_col // 3
            return line_addr + min(byte_offset, 15)
        elif col >= ASCII_START:
            ascii_col = col - ASCII_START
            return line_addr + min(ascii_col, 15)
        else:
            return line_addr + 15

    def show_context_menu(self, pos):
        """Show context menu at the given position."""
        addr = self.get_address_at_position(pos)
        if addr is None:
            return

        menu = QMenu(self.hex_display)

        addr_action = menu.addAction(f"Address: 0x{addr:X}")
        addr_action.setEnabled(False)
        menu.addSeparator()

        history_action = menu.addAction("Show Read/Write History")
        history_action.triggered.connect(lambda: self.show_history_dialog(addr))

        menu.exec(self.hex_display.mapToGlobal(pos))

    def show_history_dialog(self, addr):
        """Show the memory history dialog for the given address."""
        dialog = MemHistoryDialog(addr, self.parent)
        dialog.exec()

    def OnClose(self, form):
        self.client.remove_callback(self.on_event)


# View management globals
EMU_REG_FORM = None
EMU_MEM_FORM = None


def close_widget_by_name(name):
    """Close existing widget by name (from previous script run)."""
    widget = ida_kernwin.find_widget(name)
    if widget:
        ida_kernwin.close_widget(widget, 0)


def open_emu_views():
    global EMU_REG_FORM, EMU_MEM_FORM

    close_widget_by_name("Emu Registers")
    close_widget_by_name("Emu Memory")

    EMU_REG_FORM = None
    EMU_MEM_FORM = None

    EMU_REG_FORM = EmuRegForm()
    EMU_REG_FORM.Show("Emu Registers")

    EMU_MEM_FORM = EmuMemForm()
    EMU_MEM_FORM.Show("Emu Memory")

    ida_kernwin.set_dock_pos("Emu Registers", "IDA View-A", ida_kernwin.DP_RIGHT)
    ida_kernwin.set_dock_pos("Emu Memory", "Emu Registers", ida_kernwin.DP_BOTTOM)

    reg_widget = ida_kernwin.find_widget("Emu Registers")
    if reg_widget:
        qt_widget = ida_kernwin.PluginForm.TWidgetToPyQtWidget(reg_widget)
        if qt_widget:
            main_window = qt_widget.window()
            if main_window and hasattr(main_window, 'resizeDocks'):
                dock = qt_widget.parent()
                while dock and dock.__class__.__name__ != 'QDockWidget':
                    dock = dock.parent()
                if dock:
                    from PySide6.QtCore import Qt as QtCore_Qt
                    main_window.resizeDocks([dock], [180], QtCore_Qt.Horizontal)


def close_emu_views():
    """Close all emulator views."""
    global EMU_REG_FORM, EMU_MEM_FORM

    close_widget_by_name("Emu Registers")
    close_widget_by_name("Emu Memory")
    EMU_REG_FORM = None
    EMU_MEM_FORM = None
