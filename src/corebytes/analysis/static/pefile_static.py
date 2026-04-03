"""
PE File Module
"""

import pefile


def get_sections(file_path: str):
    pe = pefile.PE(file_path)
    results = {}
    for section in pe.sections:
        name = section.Name.decode().strip("\x00")
        results[name] = section.get_data()
    return results
