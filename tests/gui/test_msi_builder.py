"""
Regression for the MSI builder's Unicorn/CFG workaround.
"""

import importlib.util
import struct
from pathlib import Path


def _load_builder():
    path = Path(__file__).resolve().parents[2] / "scripts" / "create_msi_installer.py"
    spec = importlib.util.spec_from_file_location("create_msi_installer", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_disable_guard_cf_clears_bit(tmp_path):
    builder = _load_builder()
    image = bytearray(0x1000)
    image[:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", image, 0x3C, e_lfanew)
    optional = e_lfanew + 24
    struct.pack_into("<H", image, optional, 0x20B)  # PE32+
    dll_characteristics = optional + 0x46
    struct.pack_into("<H", image, dll_characteristics, 0xC160)
    exe = tmp_path / "main.exe"
    exe.write_bytes(image)

    builder.disable_guard_cf(exe)

    result = exe.read_bytes()
    flags = struct.unpack_from("<H", result, dll_characteristics)[0]
    assert flags == 0x8160
    assert not flags & builder.GUARD_CF_FLAG
