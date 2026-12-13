"""
YARA Analyzer Module

Universal YARA rule matching that auto-discovers every ``.yar``/``.yara`` file
under the ``yara/`` directory (recursively, so vendored rule packs under
``yara/vendor/<source>/`` are picked up) and compiles them into one rule set.
Drop new rule files in to extend detection without code changes.

Robustness (CLAUDE.md §2.8, fail closed *per rule*): one malformed or
module-missing rule file must never disable the whole scanner. The compile is
tried as a single fast pass; if that fails, each file is compiled in isolation
and the ones that do not build are skipped and recorded, so the good rules keep
protecting. Compilation is also lazy and memoised per process: the rule set is
built on first use and reused across analyzer instances, so constructing an
Engine (which the test-suite does repeatedly) stays cheap.

Usage:
    analyzer = YaraAnalyzer()
    result = analyzer.scan("malware.exe")
"""

from pathlib import Path

import yara

from corebytes.config.configs import (
    YARA_THREAT_HIGH_MATCHES,
    YARA_THREAT_SUSPICIOUS_MATCHES,
)

# Process-level cache of compiled rule sets, keyed by the rules directory and a
# cheap signature of its files (path, mtime, size). Compiling ~1k rules takes a
# fraction of a second, but an Engine is built many times in one test run, so
# the first build is shared by every later analyzer in the same process.
_COMPILED_CACHE: dict[tuple, "yara.Rules"] = {}


class YaraAnalyzer:
    """
    Universal YARA scanner that auto-discovers rules from the yara/ folder.

    Every ``.yar``/``.yara`` file under the folder (recursively) becomes a
    namespace in one compiled rule set. A file that fails to compile is
    skipped, never fatal, so a third-party rule pack cannot take the scanner
    down with it.

    """

    def __init__(self) -> None:
        """
        Initialise the scanner over the ``yara/`` folder beside this module.

        Compilation is deferred to first use (see :attr:`rules`); the folder
        is created if missing so a fresh checkout without a vendored pack still
        has a valid, if minimal, rules directory.

        """
        self.rules_dir = Path(__file__).resolve().parent / "yara"
        self._ensure_rules_dir()
        # Files skipped because they would not compile; populated lazily.
        self.skipped: list[tuple[Path, str]] = []
        self._rules: yara.Rules | None = None

    def _ensure_rules_dir(self) -> None:
        """
        Create the ``yara/`` folder if it does not exist.
        """
        if not self.rules_dir.exists():
            self.rules_dir.mkdir(parents=True)

    def _get_rules_map(self) -> dict[str, Path]:
        """
        Map a unique namespace to every rule file under ``yara/`` (recursive).

        The namespace is the file's path relative to ``yara/`` without its
        suffix, so two files that share a stem in different packs (e.g.
        ``vendor/a/apt.yar`` and ``vendor/b/apt.yar``) do not collide and
        silently drop one another.

        Returns:
            dict[str, Path]: Namespace -> rule file path.

        """
        files = sorted(self.rules_dir.rglob("*.yar")) + sorted(
            self.rules_dir.rglob("*.yara")
        )
        rules_map: dict[str, Path] = {}
        for path in files:
            namespace = path.relative_to(self.rules_dir).with_suffix("").as_posix()
            rules_map[namespace] = path
        return rules_map

    def _signature(self, rules_map: dict[str, Path]) -> tuple:
        """
        Build a cheap cache key from the rule files' paths, mtimes and sizes.

        Args:
            rules_map (dict[str, Path]): Namespace -> path map.

        Returns:
            tuple: A hashable signature; a changed/added/removed rule file
                yields a different key, so the cache never serves stale rules.

        """
        entries = []
        for namespace, path in sorted(rules_map.items()):
            try:
                stat = path.stat()
                entries.append((namespace, int(stat.st_mtime), stat.st_size))
            except OSError:
                entries.append((namespace, 0, 0))
        return (str(self.rules_dir), tuple(entries))

    def _compile_rules(self) -> yara.Rules:
        """
        Compile every discovered rule file, tolerating files that will not build.

        A single combined compile is tried first (fast, and the normal path for
        a pre-validated pack). If it fails — a malformed rule, or one that needs
        a YARA module this build lacks — each file is compiled in isolation and
        only the ones that build are combined, with the rest recorded in
        :attr:`skipped`. The scanner thus degrades to "fewer rules", never to
        "no scanner".

        Returns:
            yara.Rules: The compiled rule set.

        Raises:
            ValueError: No rule files were found at all.

        """
        rules_map = self._get_rules_map()
        if not rules_map:
            raise ValueError("No YARA rules found in yara/ directory")

        try:
            return yara.compile(
                filepaths={name: str(path) for name, path in rules_map.items()}
            )
        except yara.Error:
            # Fall back to per-file filtering so one bad rule cannot disable
            # the whole scanner. Each survivor compiled alone; the good ones
            # are then combined (a pre-validated pack reaches this branch only
            # on drift, so the second combined compile is expected to succeed).
            good: dict[str, str] = {}
            for namespace, path in rules_map.items():
                try:
                    yara.compile(filepath=str(path))
                    good[namespace] = str(path)
                except yara.Error as exc:
                    self.skipped.append((path, str(exc).splitlines()[0]))
            if not good:
                raise
            return yara.compile(filepaths=good)

    @property
    def rules(self) -> yara.Rules:
        """
        The compiled rule set, built on first use and memoised per process.

        Returns:
            yara.Rules: The compiled rules.

        """
        if self._rules is None:
            rules_map = self._get_rules_map()
            key = self._signature(rules_map)
            cached = _COMPILED_CACHE.get(key)
            if cached is None:
                cached = self._compile_rules()
                _COMPILED_CACHE[key] = cached
            self._rules = cached
        return self._rules

    def list_rules(self) -> list[str]:
        """
        List the namespaces of all discovered rule files.
        """
        return list(self._get_rules_map().keys())

    def scan(self, file_path: Path) -> dict[str, list[str]]:
        """
        Scan a file against all YARA rules.

        Args:
            file_path (Path): Path to the file to scan.

        Returns:
            dict[str, list[str]]: Matched rule name -> matched string patterns.

        """
        matches = self.rules.match(str(file_path))
        if not matches:
            return {}
        return {match.rule: [str(s) for s in match.strings] for match in matches}

    def get_matched_rules(self, file_path: Path) -> list[str]:
        """
        Get the names of the rules that matched a file.
        """
        return list(self.scan(file_path).keys())

    def analyze(self, file_path: Path) -> dict:
        """
        Comprehensive detection analysis.

        Args:
            file_path (Path): Path to the file to analyse.

        Returns:
            dict: ``threat_level``, ``matched_rules``, ``matched_patterns``,
                ``total_matches`` and ``is_malicious`` for the file.

        """
        matches = self.scan(file_path)
        matched_count = sum(len(strs) for strs in matches.values())

        if len(matches) >= YARA_THREAT_HIGH_MATCHES:
            threat_level = "HIGH"
        elif len(matches) >= YARA_THREAT_SUSPICIOUS_MATCHES:
            threat_level = "SUSPICIOUS"
        else:
            threat_level = "CLEAN"

        return {
            "file": file_path,
            "threat_level": threat_level,
            "matched_rules": list(matches.keys()),
            "matched_patterns": matches,
            "total_matches": matched_count,
            "is_malicious": len(matches) > 0,
        }
