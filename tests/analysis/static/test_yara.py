from corebytes.analysis.static.yara_analyzer import match_rule

matches = match_rule("shikata_ga_nai", "/tmp/test.exe")
if matches is not None:
    for match in matches:
        print(f"\nDetected a match: {match}")
else:
    print("No matches found!")
