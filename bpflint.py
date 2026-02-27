#!/usr/bin/env python3
"""
BPF Filter Validator
Validates Berkeley Packet Filter (BPF) filter strings using libpcap via ctypes.

Requirements:
  Linux : sudo apt install libpcap-dev
  macOS : libpcap is bundled with the OS (no install needed)
"""

import ctypes
import ctypes.util
import sys


# ---------------------------------------------------------------------------
# libpcap bindings
# ---------------------------------------------------------------------------

def _load_libpcap() -> ctypes.CDLL:
    name = ctypes.util.find_library("pcap")
    if not name:
        raise RuntimeError(
            "libpcap not found. "
            "Install it with: sudo apt install libpcap-dev  (Debian/Ubuntu) "
            "or: brew install libpcap  (macOS)"
        )
    return ctypes.CDLL(name)


def _configure(lib: ctypes.CDLL) -> None:
    """Set argtypes/restype for every libpcap function we use."""
    lib.pcap_open_dead.restype  = ctypes.c_void_p
    lib.pcap_open_dead.argtypes = [ctypes.c_int, ctypes.c_int]

    lib.pcap_compile.restype  = ctypes.c_int
    lib.pcap_compile.argtypes = [
        ctypes.c_void_p,   # pcap_t *
        ctypes.c_void_p,   # struct bpf_program *
        ctypes.c_char_p,   # filter string
        ctypes.c_int,      # optimize
        ctypes.c_uint32,   # netmask  (PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF)
    ]

    lib.pcap_geterr.restype  = ctypes.c_char_p
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]

    lib.pcap_freecode.restype  = None
    lib.pcap_freecode.argtypes = [ctypes.c_void_p]

    lib.pcap_close.restype  = None
    lib.pcap_close.argtypes = [ctypes.c_void_p]


# Module-level singleton so we only dlopen once.
_lib: ctypes.CDLL | None = None

def _get_lib() -> ctypes.CDLL:
    global _lib
    if _lib is None:
        _lib = _load_libpcap()
        _configure(_lib)
    return _lib


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def validate_bpf(filter_string: str) -> tuple[bool, str]:
    """
    Validate a BPF filter string with libpcap's compiler.

    Parameters
    ----------
    filter_string : str
        The BPF expression to validate (e.g. ``"tcp port 80"``).

    Returns
    -------
    (is_valid, message) : tuple[bool, str]
        ``is_valid`` is ``True`` when the filter compiles successfully.
        ``message`` is a human-readable explanation.

    Raises
    ------
    RuntimeError
        If libpcap cannot be found or loaded.
    """
    if not filter_string or not filter_string.strip():
        return False, "Filter string must not be empty"

    lib = _get_lib()

    # DLT_EN10MB (Ethernet) is the most common link-layer type.
    handle = lib.pcap_open_dead(1, 65535)
    if not handle:
        raise RuntimeError("pcap_open_dead() returned NULL")

    # bpf_program is an opaque struct; 512 bytes is safely larger than any
    # real implementation (the struct contains only two fields: an int and
    # a pointer).
    bpf_program = ctypes.create_string_buffer(512)

    try:
        rc = lib.pcap_compile(
            handle,
            bpf_program,
            filter_string.encode(),
            1,           # optimize = yes
            0xFFFFFFFF,  # PCAP_NETMASK_UNKNOWN
        )
        if rc == 0:
            lib.pcap_freecode(bpf_program)
            return True, "Valid BPF filter"

        raw = lib.pcap_geterr(handle)
        error = raw.decode() if raw else "unknown error"
        return False, f"Invalid BPF filter: {error}"
    finally:
        lib.pcap_close(handle)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _run(filter_string: str) -> bool:
    is_valid, message = validate_bpf(filter_string)
    tag = "\033[32m✓ VALID\033[0m" if is_valid else "\033[31m✗ INVALID\033[0m"
    print(f"{tag}: {message}")
    return is_valid


def _enable_history() -> None:
    """
    Activate readline so that the interactive prompt supports arrow-key
    history navigation.  Silently does nothing if readline is unavailable
    (e.g. on Windows without pyreadline).
    """
    try:
        import readline  # noqa: F401  (import for its side-effects)
    except ImportError:
        pass


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Validate a BPF filter string using libpcap.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  %(prog)s 'tcp port 80'
  %(prog)s 'udp and dst host 192.168.1.1'
  %(prog)s 'not port 22 and (tcp or udp)'
  %(prog)s          # interactive mode
  echo 'tcp port 80' | %(prog)s   # stdin / pipe mode
""",
    )
    parser.add_argument(
        "filter",
        nargs="?",
        metavar="FILTER",
        help="BPF filter string to validate",
    )
    args = parser.parse_args()

    try:
        if args.filter is not None:
            # Filter supplied directly on the command line.
            ok = _run(args.filter)
            sys.exit(0 if ok else 1)

        elif not sys.stdin.isatty():
            # Input is coming from a pipe or file redirection.
            # Process each line silently — no banner, no prompt.
            exit_code = 0
            for line in sys.stdin:
                f = line.rstrip("\n")
                if f:
                    ok = _run(f)
                    if not ok:
                        exit_code = 1
            sys.exit(exit_code)

        else:
            # Full interactive mode: show banner, prompt, and history.
            _enable_history()
            print("BPF Filter Validator  (Ctrl-C or 'quit' to exit)\n")
            while True:
                try:
                    f = input("filter> ").strip()
                except (EOFError, KeyboardInterrupt):
                    print()
                    break
                if f.lower() in {"quit", "exit", "q"}:
                    break
                if f:
                    _run(f)

    except RuntimeError as exc:
        print(f"\033[31mERROR:\033[0m {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
