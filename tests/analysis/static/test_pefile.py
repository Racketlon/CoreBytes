from corebytes.analysis.static.pefile_static import get_sections

# Random file to test
file = "/tmp/test.exe"


print(f"\n{'Section':<10} | {'Size':<10}")
print("-" * 18)

sections = get_sections(file)
for section, size in sections.items():
    print(f"{section:<10} | {len(size):<10}")
