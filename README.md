# bpflint

A command-line tool and importable Python module for validating
[Berkeley Packet Filter (BPF)](https://www.tcpdump.org/manpages/pcap-filter.7.html)
filter strings.  Validation is performed by passing the expression through
**libpcap's own compiler** via `ctypes` — the same engine used by Wireshark,
tcpdump, and every other major packet-capture tool.  No external Python
packages are required.

---

## Features

- Authoritative validation — uses `pcap_compile()` directly, so any filter
  accepted by bpflint will work in tcpdump, Wireshark, Scapy, and similar tools.
- Three input modes: command-line argument, interactive prompt, and
  stdin/pipe — each with appropriate output behaviour.
- Arrow-key history in interactive mode (↑ / ↓ to recall previous filters).
- Coloured `✓ VALID` / `✗ INVALID` output.
- Shell-script friendly exit codes.
- No third-party Python dependencies.

---

## Requirements

| Platform | Requirement |
|---|---|
| Linux | `libpcap` — install with `sudo apt install libpcap-dev` (Debian/Ubuntu) or `sudo dnf install libpcap-devel` (Fedora/RHEL) |
| macOS | libpcap is bundled with the OS — no installation needed |
| Windows | [Npcap](https://npcap.com) — see [Windows support](#windows-support) |

Python 3.10 or later is required (uses the `X | Y` union type hint syntax).

---

## Installation

Clone the repository and place `bpflint.py` somewhere on your `PATH` or in
your project directory.  No `pip install` step is needed.

```bash
git clone https://github.com/youruser/bpflint.git
cd bpflint
```

---

## Usage

### Command-line argument

Pass the filter string directly as an argument.  The exit code is `0` for a
valid filter and `1` for an invalid one, making it straightforward to use in
shell scripts and CI pipelines.

```bash
python bpflint.py 'tcp port 80'
# ✓ VALID: Valid BPF filter

python bpflint.py 'garbage $$$'
# ✗ INVALID: Invalid BPF filter: can't parse filter expression: syntax error

python bpflint.py 'not port 22 and (tcp or udp)'
# ✓ VALID: Valid BPF filter
```

### Interactive mode

Run with no arguments when stdin is a terminal.  A prompt is displayed and
each filter is validated as it is entered.  Use the **↑** and **↓** arrow
keys to navigate through filters entered earlier in the same session, which
is useful for iterating on a filter without retyping it from scratch.  Type
`quit` (or `exit` or `q`), or press **Ctrl-C**, to exit.

```
$ python bpflint.py
BPF Filter Validator  (Ctrl-C or 'quit' to exit)

filter> tcp port 80
✓ VALID: Valid BPF filter
filter> tcp port 99999
✗ INVALID: Invalid BPF filter: illegal port number 99999 > 65535
filter> udp and dst host 192.168.1.1
✓ VALID: Valid BPF filter
filter> quit
```

### Stdin / pipe mode

When stdin is not a terminal (i.e. input is piped or redirected), bpflint
reads one filter per line and prints only the results — no banner and no
prompt.  This is suitable for batch validation and scripted pipelines.

```bash
# Validate a list of filters from a file
python bpflint.py < filters.txt

# Pipe filters from another command
echo 'tcp port 443' | python bpflint.py

# Batch validate and capture only the failures
python bpflint.py < filters.txt | grep INVALID
```

The exit code is `0` if every filter was valid, `1` if any filter was
invalid.

### Use as a Python module

`validate_bpf()` can be imported and called directly from other Python code.

```python
from bpflint import validate_bpf

is_valid, message = validate_bpf("tcp port 80 and src host 10.0.0.1")
# (True, 'Valid BPF filter')

is_valid, message = validate_bpf("port xyz")
# (False, "Invalid BPF filter: unknown port 'xyz'")
```

`validate_bpf()` returns a `(bool, str)` tuple and raises `RuntimeError` if
libpcap cannot be found or loaded.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Filter is valid (argument mode) / all filters valid (stdin mode) |
| `1` | Filter is invalid (argument mode) / one or more filters invalid (stdin mode) |
| `2` | Fatal error — libpcap could not be found or loaded |

---

## Windows support

Windows is not supported out of the box but can be made to work with the
following changes:

**1. Npcap** — libpcap does not exist on Windows.  Install
[Npcap](https://npcap.com), which provides `wpcap.dll` with an identical API.
`ctypes.util.find_library("pcap")` returns `None` on Windows, so the library
loader must be updated to fall back to `ctypes.CDLL("wpcap")`.

**2. pyreadline3** — The standard library's `readline` module is Unix-only
and absent on Windows.  Install
[pyreadline3](https://pypi.org/project/pyreadline3/) (`pip install
pyreadline3`) to restore arrow-key history in interactive mode.

**3. ANSI colour codes** — Windows consoles do not process ANSI escape
sequences by default on older Windows 10 versions.  Install
[colorama](https://pypi.org/project/colorama/) (`pip install colorama`) and
call `colorama.init()` at startup to enable coloured output across all
Windows versions.

---

## How it works

bpflint calls three libpcap functions via `ctypes`:

1. `pcap_open_dead(DLT_EN10MB, 65535)` — creates a dummy capture handle
   using Ethernet as the link-layer type.  No network interface or elevated
   privileges are needed.
2. `pcap_compile()` — compiles the filter string into BPF bytecode.  Returns
   `0` on success or `-1` on failure.
3. `pcap_geterr()` — retrieves the human-readable error message on failure.

Because the same `pcap_compile()` function is used internally by tcpdump and
Wireshark, a filter accepted by bpflint is guaranteed to be accepted by those
tools as well.

---

## License

MIT
