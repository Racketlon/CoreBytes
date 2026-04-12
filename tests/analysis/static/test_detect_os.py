from corebytes.analysis.static.detect_os import DetectOS

detect_os = DetectOS()

test_files = [
    "/tmp/Windows.exe",  # Windows file
    "/tmp/Linux.elf",  # Linux file
    "/tmp/MacOS.macho",  # MacOS file
    "/tmp/Linux.exe",  # Is a Linux file but has the file ending of a Windows file
]

for file in test_files:
    print(f"TESTING {file}")
    detected = detect_os.get_os_by_file(file, ai=True)
    print(detected)
