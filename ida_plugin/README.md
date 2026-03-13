# ARM64 Trace Replay Emulator - IDA Plugin

IDA Pro plugin client for the ARM64 emulator server.

## Installation

Copy `emu_client.py` to IDA plugins directory:
- Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins\`
- Linux: `~/.idapro/plugins/`
- macOS: `~/.idapro/plugins/`

Or load directly: `File -> Script file...`

## Usage

### Launch
- Menu: `Edit -> Plugins -> Trace Replay Emulator`
- Hotkey: `Ctrl+Shift+E`

### Workflow

1. **Start server**:
   ```bash
   cargo run --bin emu-server 127.0.0.1:9999
   ```

2. **Connect**: Enter host/port and click "Connect"

3. **Load SO**: Browse to .so file, set base address, click "Load SO"

4. **Setup Stack**: Set stack base (e.g., `0x7F00000000`) and size, click "Setup Stack"

5. **Set Entry**: Enter function address as entry point, click "Set Entry"

6. **Load Trace** (optional): Browse to `trace_bundle.pb`, click "Load Trace"

7. **Execute**:
   - `Step` or `F7`: Single instruction step
   - `Step N`: Execute N instructions

### Memory View

Enter address (hex) or register name (SP, PC, X0, etc.) to dump memory:
- Use scrollbar to navigate
- Adjust size as needed

## Standalone Testing

Run without IDA:
```bash
python emu_client.py
```

Requires PySide6: `pip install PySide6`

## Notes

- The server now expects a single bundle file produced by rustFrida: `trace_bundle.pb`.
- `Load Trace` loads memory replay, instruction trace validation, and external return replay together.
- Separate instruction-trace / external-return files are obsolete.
