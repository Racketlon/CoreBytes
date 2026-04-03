"""
YARA Analyzer Module
"""

from pathlib import Path
import yara


def get_yara_rules_map() -> dict:
    """
    Scans the 'yara' directory and creates a mapping of rule names to file paths.
    This ensures the project is universal and handles any new rules added to the folder.

    Returns:
        dict: A dictionary where keys are filenames (without extension) and values are Paths.
    """
    yara_dir = Path(__file__).resolve().parent / "yara"
    # Create directory if it doesn't exist to prevent errors
    if not yara_dir.exists():
        yara_dir.mkdir(parents=True)

    # Automatically map all .yara or .yar files in the folder
    return {p.stem: p for p in yara_dir.glob("*.yar*")}


def match_rule(rule_name: str, file_path: str) -> list[str] | None:
    """
    Matches a specific compiled YARA rule against a target executable

    Args:
        rule_name (str): The name of the rule to use (e.g., 'shikata_ga_nai')
        file_path (str): The absolute path to the executable file to scan

    Returns:
        list[str] | None: A list of rule names that matched, or None if no matches
    """
    rules_map = get_yara_rules_map()

    if rule_name not in rules_map:
        print(f"[-] Rule '{rule_name}' not found in yara folder.")
        return None

    try:
        rule_path = str(rules_map[rule_name])
        compiled_rule = yara.compile(filepath=rule_path)

        matches = compiled_rule.match(file_path)

        if not matches:
            return None

        # Return a list of the names of the rules that triggered
        return [match.rule for match in matches]

    except yara.SyntaxError as e:
        print(f"[-] Syntax error in YARA rule '{rule_name}': {e}")
        return None
    except Exception as e:
        print(f"[-] Error during YARA matching: {e}")
        return None
