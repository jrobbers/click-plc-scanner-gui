# CLICK PLC Scanner (GUI)

A standalone web GUI for scanning AutomationDirect CLICK PLCs over **Modbus TCP**
and **EtherNet/IP (ENIP/CIP)**. Built for ICS/OT security assessments on Kali.

This is a from-scratch application, not a launcher. Both protocol engines are
implemented natively in Python using only the standard-library `socket` module.
It does **not** call out to `nmap`, `msfconsole`, `pymodbus`, or `pycomm3`. The
only third-party dependency is Flask (to serve the browser UI).

The CLICK address maps, SD-register offsets, ENIP List Identity byte layout, and
CIP object/attribute definitions are derived from the public reference tooling in
[cutaway-security/click-plc-scanner](https://github.com/cutaway-security/click-plc-scanner)
(GPL-3.0, Don C. Weber) and the CLICK PLC user documentation.

## What it does

EtherNet/IP (TCP/UDP 44818)
- **Identity** — List Identity (encapsulation command `0x63`): vendor, device type,
  product name/code, revision, serial, status, state, advertised IP.
- **Network config** — CIP `Get_Attribute_Single` against the TCP/IP Interface
  object (class `0xF5`: IP, subnet, gateway, hostname) and Ethernet Link object
  (class `0xF6`: link speed, flags, MAC).
- **Assembly data** — CIP read of assembly instances 101/103 (connections 1/2),
  decoded as hex / INT16 / INT32 / FLOAT.

Modbus TCP (502)
- **Device info** — firmware, IP, subnet, gateway, MAC, and EtherNet/IP status
  read from CLICK SD registers.
- **I/O snapshot** — X inputs (FC02), Y outputs (FC01), DS (INT16) and DD (INT32)
  registers.
- **Register scan** — scan any CLICK address type (X, Y, C, T, CT, SC, DS, DD, DH,
  DF, TD, CTD, SD, XD, YD, TXT) with a per-type address limit and rate throttle.

Plus: **Run All** (identity + network + device info + I/O in sequence) and a
**Markdown report** export of the last results.

## Requirements

- Python 3.8+ (preinstalled on Kali)
- Flask: `pip install flask`

## Run it on Kali

```bash
# from the folder containing the script
pip install flask                       # or: pip install --break-system-packages flask
python3 click_plc_scanner_gui.py
```

Then open **http://127.0.0.1:5000** in a browser. Set the target host
(e.g. `192.168.0.10`), and click the scans you want.

Options:

```bash
python3 click_plc_scanner_gui.py --port 8080          # change GUI port
python3 click_plc_scanner_gui.py --host 0.0.0.0       # bind all interfaces
python3 click_plc_scanner_gui.py --selftest           # offline parser tests, no PLC needed
```

Accessing remotely over SSH without exposing the port is easy with a tunnel:

```bash
ssh -L 5000:127.0.0.1:5000 kali@<kali-host>
# then browse to http://127.0.0.1:5000 on your local machine
```

## Verifying it works without a PLC

`--selftest` builds synthetic Modbus and ENIP responses and asserts every parser
and conversion decodes them correctly (identity fields, CIP reply status, signed
INT16/INT32, CLICK low-word-first FLOAT, coil bit order, address map, report
builder). Useful as a smoke test after any edit.

## Notes and safety

- **Authorized testing only.** Reads are non-destructive, but any traffic to a
  live PLC carries operational risk. Confirm the target is in scope first.
- The CLICK CPU's default Modbus **Unit ID is 0**; some gateways expect 1. If
  device info comes back empty, try changing the Unit ID.
- Use the **rate** setting (normal / moderate / slow) to throttle register scans
  in sensitive environments.
- Markdown reports are written to the working directory the app was launched from.

## File

- `click_plc_scanner_gui.py` — the entire application (protocol engine + GUI).
