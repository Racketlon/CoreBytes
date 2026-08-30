#!/usr/bin/env python3
import argparse
import io

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile
from macholib.MachO import MachO


def disassemble_bytes(code, addr, arch_mode):
    md = Cs(arch_mode[0], arch_mode[1])
    # Set detail to True in order to inspect register access later
    md.detail = True
    output = []
    for i in md.disasm(code, addr):
        output.append(f"0x{i.address:x}:\t{i.mnemonic}\t{i.op_str}")
    return "\n".join(output)


def get_pe_code(data):
    pe = pefile.PE(data=data)
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    # Find the section containing the Entry Point (where malicious stubs usually live)
    for section in pe.sections:
        if section.contains_rva(ep_rva):
            return (
                section.get_data(),
                pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress,
                (CS_ARCH_X86, CS_MODE_64),
            )
    return pe.sections[0].get_data(), 0x140000000, (CS_ARCH_X86, CS_MODE_64)


def get_elf_code(data):
    elffile = ELFFile(io.BytesIO(data))
    # Look at segments (Program Headers), not sections.
    # Stripped malware often removes Section Headers entirely.
    for segment in elffile.iter_segments():
        if segment["p_type"] == "PT_LOAD" and (
            segment["p_flags"] & 1
        ):  # Executable flag
            return (
                segment.data(),
                segment["p_vaddr"],
                (CS_ARCH_X86, CS_MODE_64 if elffile.elfclass == 64 else CS_MODE_32),
            )
    raise ValueError("No executable segment found in ELF")


def get_macho_code(path):
    m = MachO(path)
    with open(path, "rb") as f:
        for header in m.headers:
            for _, segment, _ in header.commands:
                # Target the __TEXT segment (the primary executable area)
                if hasattr(segment, "segname") and b"__TEXT" in segment.segname:
                    f.seek(segment.fileoff)
                    return (
                        f.read(segment.filesize),
                        segment.vmaddr,
                        (CS_ARCH_X86, CS_MODE_64),
                    )
    raise ValueError("No __TEXT segment found in Mach-O")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input")
    parser.add_argument("-o", "--output", default="out.asm")
    args = parser.parse_args()

    try:
        with open(args.input, "rb") as f:
            file_data = f.read()

        if file_data.startswith(b"MZ"):
            code, base, arch = get_pe_code(file_data)
        elif file_data.startswith(b"\x7fELF"):
            code, base, arch = get_elf_code(file_data)
        elif file_data.startswith((b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe")):
            code, base, arch = get_macho_code(args.input)
        else:
            print("[-] Unknown format. Trying raw disassembly at offset 0...")
            code, base, arch = file_data, 0x0, (CS_ARCH_X86, CS_MODE_64)

        print(f"[+] Found executable code ({len(code)} bytes)")
        result = disassemble_bytes(code, base, arch)

        with open(args.output, "w") as out:
            out.write(result)
        print(f"[+] Saved to {args.output}")

    except Exception as e:
        print(f"[-] Error: {e}")


if __name__ == "__main__":
    main()
