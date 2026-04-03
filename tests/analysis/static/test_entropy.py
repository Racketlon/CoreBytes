from corebytes.analysis.static.entropy import get_pe_section_entropy

# Real malware
test_file_1 = "/tmp/test.exe"

# Normal app
test_file_2 = "/tmp/test_2.exe"

# Calculate the entropy of the files
entropy_1 = get_pe_section_entropy(test_file_1)
entropy_2 = get_pe_section_entropy(test_file_2)

print(f"\nEntropy 1\n{entropy_1}\n\nEntropy 2\n{entropy_2}")
