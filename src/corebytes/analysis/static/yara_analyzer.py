"""
YARA Analyzer Module

Universal YARA rule matching that auto-discovers every ``.yar``/``.yara`` file
under the ``yara/`` directory (recursively, so vendored rule packs under
``yara/vendor/<source>/`` are picked up) and compiles them into one rule set.
Drop new rule files in to extend detection without code changes.

Matching dispatches to the native ``corebytes_engine`` (YARA-X) when it is
available; the ``yara`` (yara-python) path is kept as the parity reference and
the fail-closed fallback (CLAUDE.md §3.2, invariant 8). Both produce the same
matches on the parity corpus. The engine only *reports* matches: the
``__yara_verdict__`` marker and the threat level are still decided in Python
(invariants 5, 9).

Robustness (CLAUDE.md §2.8, fail closed *per rule*): one malformed or
module-missing rule file must never disable the whole scanner. A file that does
not build is skipped and recorded, so the good rules keep protecting.
Compilation is lazy and memoised per process: the rule set is built on first use
and reused across analyzer instances, so constructing an Engine (which the
test-suite does repeatedly) stays cheap.

Usage:
    analyzer = YaraAnalyzer()
    result = analyzer.scan("malware.exe")
"""

from pathlib import Path

import yara

from corebytes.analysis.rust_engine import (
    RustEngineUnavailable,
    load_engine,
    run_with_engine_fallback,
)
from corebytes.config.configs import (
    YARA_THREAT_HIGH_MATCHES,
    YARA_THREAT_SUSPICIOUS_MATCHES,
)

# Process-level cache of compiled rule sets, keyed by the rules directory and a
# cheap signature of its files (path, mtime, size). Compiling ~1k rules is not
# free, but an Engine is built many times in one test run, so the first build is
# shared by every later analyzer in the same process. One cache per backend.
_COMPILED_CACHE: dict[tuple, "yara.Rules"] = {}
_RUST_SCANNER_CACHE: dict[tuple, object] = {}


class YaraAnalyzer:
    """
    Universal YARA scanner that auto-discovers rules from the yara/ folder.

    Every ``.yar``/``.yara`` file under the folder (recursively) becomes a
    namespace in one compiled rule set. A file that fails to compile is
    skipped, never fatal, so a third-party rule pack cannot take the scanner
    down with it. Matching runs on the native YARA-X engine when present, else
    on yara-python; both yield the same matches on the parity corpus.

    """

    def __init__(self, rules_dir: Path | None = None) -> None:
        """
        Initialise the scanner over the ``yara/`` folder beside this module.

        Compilation is deferred to first use; the folder is created if missing
        so a fresh checkout without a vendored pack still has a valid, if
        minimal, rules directory.

        Args:
            rules_dir (Path | None): Override the rules directory (used by the
                parity tests). Defaults to ``yara/`` beside this module.

        """
        self.rules_dir = (
            rules_dir
            if rules_dir is not None
            else Path(__file__).resolve().parent / "yara"
        )
        self._ensure_rules_dir()
        # Files skipped because they would not compile; populated lazily.
        self.skipped: list[tuple[Path, str]] = []
        self._rules: yara.Rules | None = None
        self._rust_scanner: object | None = None
        # Native scanner (YARA-X) when available; the yara-python path is the
        # parity reference and the fallback (fail closed, CLAUDE.md invariant 8).
        try:
            self._engine = load_engine()
        except RustEngineUnavailable:
            self._engine = None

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
        "no scanner". This is the yara-python reference path.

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

    def _compile_rust_scanner(self) -> object:
        """
        Compile every discovered rule file into a native YARA-X scanner.

        Reads each file's source and hands the ``(namespace, source)`` pairs to
        the engine, which skips any source that will not build (recorded in
        :attr:`skipped`) and keeps the rest — the same fail-closed-per-rule
        behaviour as the yara-python path.

        Returns:
            object: The compiled ``corebytes_engine.YaraScanner``.

        Raises:
            ValueError: No rule files were found at all.

        """
        rules_map = self._get_rules_map()
        if not rules_map:
            raise ValueError("No YARA rules found in yara/ directory")

        sources: list[tuple[str, str]] = []
        for namespace, path in rules_map.items():
            sources.append(
                (namespace, path.read_text(encoding="utf-8", errors="replace"))
            )
        scanner = self._engine.YaraScanner(sources)
        # Record skipped sources so callers see the same contract as yara-python.
        for namespace, error in scanner.skipped():
            self.skipped.append((rules_map[namespace], error))
        return scanner

    @property
    def rules(self) -> yara.Rules:
        """
        The compiled yara-python rule set, built on first use and memoised.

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

    @property
    def _scanner(self) -> object:
        """
        The compiled native YARA-X scanner, built on first use and memoised.

        Returns:
            object: The cached ``corebytes_engine.YaraScanner``.

        """
        if self._rust_scanner is None:
            rules_map = self._get_rules_map()
            key = self._signature(rules_map)
            cached = _RUST_SCANNER_CACHE.get(key)
            if cached is None:
                cached = self._compile_rust_scanner()
                _RUST_SCANNER_CACHE[key] = cached
            self._rust_scanner = cached
        return self._rust_scanner

    def list_rules(self) -> list[str]:
        """
        List the namespaces of all discovered rule files.
        """
        return list(self._get_rules_map().keys())

    def scan(self, file_path: Path) -> dict[str, list[str]]:
        """
        Scan a file against all YARA rules.

        Dispatches to the native engine when available, falling back to
        yara-python otherwise; both return the same matches on the parity corpus.

        Args:
            file_path (Path): Path to the file to scan.

        Returns:
            dict[str, list[str]]: Matched rule name -> matched string patterns.

        """
        if self._engine is not None:
            # On any engine error, fall back to yara-python so a scan result
            # still comes back (CLAUDE.md invariant 9: never "clean" on a Rust
            # failure; both backends return the same matches).
            return run_with_engine_fallback(
                lambda: self._scan_rust(file_path),
                lambda: self._scan_python(file_path),
                context="yara_scan",
            )
        return self._scan_python(file_path)

    def _scan_python(self, file_path: Path) -> dict[str, list[str]]:
        """
        Scan a file with yara-python (the parity reference).

        Args:
            file_path (Path): Path to the file to scan.

        Returns:
            dict[str, list[str]]: Matched rule name -> matched string identifiers.
        """
        matches = self.rules.match(str(file_path))
        if not matches:
            return {}
        return {match.rule: [str(s) for s in match.strings] for match in matches}

    def _scan_rust(self, file_path: Path) -> dict[str, list[str]]:
        """
        Scan a file with the native YARA-X engine.

        Args:
            file_path (Path): Path to the file to scan.

        Returns:
            dict[str, list[str]]: Matched rule name -> matched string identifiers.
        """
        data = Path(file_path).read_bytes()
        return self._scanner.scan(data)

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
