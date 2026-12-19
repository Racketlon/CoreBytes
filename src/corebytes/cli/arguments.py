"""
CLI Arguments Module

Defines every command line option CoreBytes understands and turns the
process arguments into a Namespace. Keeping the definitions here leaves
the pipeline free of argument parsing.
"""

import argparse
import sys

# CoreBytes-owned options. If one lands in the sample-argument tail (because
# it was placed after the file path) it is dropped rather than passed to the
# sample.
CLI_FLAGS = {
    "--no-vt",
    "--skip-osint",
    "--no-ha",
    "--skip-dynamic",
    "--no-cache",
    "--long-ai",
    "--verbose-ai",
    "--policy",
    "--profile",
    "--profiles",
    "--policies",
    "--cached",
    "--delete-profile",
    "--delete-policy",
    "--show-policy",
    "--debug",
    "--log",
    "--background",
    "-b",
    "--ps",
    "--kill",
    "--cleanup",
    "--check",
    "--setup",
    "--version",
    "-v",
    "--engine-info",
    "-h",
    "--help",
}

# The boolean CoreBytes options that a user naturally types *after* the file
# path (e.g. ``corebytes sample.elf --no-cache``). The ``file`` positional is
# followed by ``argparse.REMAINDER`` so the sample can receive arbitrary
# arguments, but REMAINDER also swallows any CoreBytes flag placed after the
# file - it would land in ``sample_args`` and be silently dropped, so the
# option never took effect. These store-true flags take no value, so lifting
# them ahead of the file path before parsing is unambiguous and makes them
# work in either position. Value-taking and management options (``--profile``,
# ``--kill`` ...) are standalone commands that do not combine with a sample,
# so they are intentionally not lifted. To pass one of these tokens to the
# sample itself, place it after an explicit ``--`` separator.
_LIFTABLE_FLAGS = {
    "--no-vt",
    "--skip-osint",
    "--no-ha",
    "--skip-dynamic",
    "--no-cache",
    "--long-ai",
    "--verbose-ai",
    "--policy",
    "--profiles",
    "--policies",
    "--cached",
    "--show-policy",
    "--debug",
    "--log",
    "--background",
    "-b",
    "--cleanup",
    "--setup",
    "--version",
    "-v",
    "--engine-info",
}


def _lift_corebytes_flags(argv: list[str]) -> list[str]:
    """
    Move boolean CoreBytes flags ahead of the file path before parsing.

    ``argparse.REMAINDER`` on the sample arguments would otherwise capture any
    CoreBytes flag typed after the file path and hand it to the sample (where
    it is dropped), so the flag silently did nothing. Everything after an
    explicit ``--`` separator belongs to the sample verbatim and is left
    untouched; only recognised store-true flags in the head are reordered,
    which cannot change the meaning of a value-taking option.

    Args:
        argv (list[str]): The raw argument vector (without the program name).

    Returns:
        list[str]: The vector with liftable flags moved to the front, the
        file path and sample positionals preserved in order, and the
        post-``--`` tail unchanged.

    """
    if "--" in argv:
        cut = argv.index("--")
        head, tail = argv[:cut], argv[cut:]
    else:
        head, tail = argv, []
    lifted: list[str] = []
    rest: list[str] = []
    for token in head:
        (lifted if token in _LIFTABLE_FLAGS else rest).append(token)
    return lifted + rest + tail


def build_parser() -> argparse.ArgumentParser:
    """
    Build the CoreBytes argument parser.

    Returns:
        argparse.ArgumentParser: The parser with every CoreBytes option.

    """
    parser = argparse.ArgumentParser(
        prog="corebytes",
        description="CoreBytes - interactive malware analysis.",
    )
    parser.add_argument(
        "--version",
        "-v",
        dest="version",
        action="store_true",
        help="print the CoreBytes version and exit",
    )
    parser.add_argument(
        "--engine-info",
        dest="engine_info",
        action="store_true",
        help="print whether the native Rust engine is available, then exit",
    )
    parser.add_argument("file", nargs="?", help="path of the file to analyse")
    parser.add_argument(
        "--no-vt",
        "--skip-osint",
        dest="no_vt",
        action="store_true",
        help="skip the VirusTotal OSINT lookup",
    )
    parser.add_argument(
        "--no-ha",
        "--skip-dynamic",
        dest="no_ha",
        action="store_true",
        help="skip the Hybrid Analysis dynamic submission",
    )
    parser.add_argument(
        "--no-cache",
        dest="no_cache",
        action="store_true",
        help="ignore previous results and analyse the file again",
    )
    parser.add_argument(
        "--long-ai",
        "--verbose-ai",
        dest="long_ai",
        action="store_true",
        help="full AI report instead of the short 2-3 sentence verdict",
    )
    parser.add_argument(
        "--policy",
        dest="policy",
        action="store_true",
        help="edit the sandbox policy file for this file instead of analysing it",
    )
    parser.add_argument(
        "--profiles",
        dest="profiles",
        action="store_true",
        help="list built-in and custom sandbox profiles",
    )
    parser.add_argument(
        "--profile",
        dest="profile",
        metavar="NAME",
        help="create or edit a custom sandbox profile (built-in names are reserved)",
    )
    parser.add_argument(
        "--policies",
        dest="policies",
        action="store_true",
        help="list all per-app companion policies and their trusted markers",
    )
    parser.add_argument(
        "--cached",
        dest="cached",
        action="store_true",
        help="list cached analysis results (file, SHA-256, stages, blocked)",
    )
    parser.add_argument(
        "--delete-profile",
        dest="delete_profile",
        metavar="NAME",
        help="delete a custom sandbox profile (built-ins cannot be removed)",
    )
    parser.add_argument(
        "--delete-policy",
        dest="delete_policy",
        metavar="NAME",
        help="delete a per-app companion policy and its trusted marker",
    )
    parser.add_argument(
        "--show-policy",
        dest="show_policy",
        action="store_true",
        help="only show the sandbox policy that applies to this file",
    )
    parser.add_argument(
        "--debug",
        dest="debug",
        action="store_true",
        help="show the syscall trace stream live in the terminal while "
        "the sandbox runs (short-lived runs)",
    )
    parser.add_argument(
        "--log",
        dest="log",
        action="store_true",
        help="record the syscall trace stream live in the app folder's "
        "run.log without printing it; long-lived runs",
    )
    parser.add_argument(
        "--background",
        "-b",
        dest="background",
        action="store_true",
        help="detonate detached in the background and return immediately; "
        "the syscall trace and output stream into the app folder's "
        "background.log - check corebytes --ps, read background.log",
    )
    parser.add_argument(
        "--ps",
        dest="ps",
        nargs="?",
        const=True,
        default=False,
        help="list background instances; optional app name to filter",
    )
    parser.add_argument(
        "--kill",
        dest="kill",
        nargs="?",
        const=None,
        help="kill a background instance; provide app name or PID",
    )
    parser.add_argument(
        "--cleanup",
        dest="cleanup",
        action="store_true",
        help="remove finished background instance folders",
    )
    parser.add_argument(
        "--check",
        dest="check",
        nargs="?",
        const=True,
        default=False,
        help="report a background instance's status, stop reason and last "
        "syscall lines from its evidence log; optional app name, the "
        "most recently started instance otherwise",
    )

    parser.add_argument(
        "--setup",
        dest="setup",
        action="store_true",
        help="prompt for VirusTotal and Hybrid Analysis API keys and save them",
    )

    parser.add_argument(
        "sample_args",
        nargs=argparse.REMAINDER,
        help="arguments for the sample itself; put them after the file path "
        "(e.g. corebytes calculator 7 x 6)",
    )
    return parser


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """
    Parse the CoreBytes CLI arguments.

    Args:
        argv (list[str] | None): Arguments to parse (default: sys.argv).

    Returns:
        argparse.Namespace: Parsed arguments.

    """
    tokens = list(sys.argv[1:] if argv is None else argv)
    return build_parser().parse_args(_lift_corebytes_flags(tokens))


def sample_arguments(tokens: list[str] | None) -> list[str]:
    """
    Return the arguments that belong to the sample itself.

    Two cases, matching the standard ``--`` convention:

      - With a leading ``--`` separator the user has explicitly said the rest
        is the sample's, so every following token is passed through verbatim,
        even one that shares a CoreBytes flag name.
      - Without the separator, a token that is one of CoreBytes' own flags only
        reached this tail by being misplaced after the file path (a boolean one
        is lifted and applied before parsing); any that remain are dropped
        rather than handed to the sample.

    Args:
        tokens (list[str] | None): Everything after the file path.

    Returns:
        list[str]: The cleaned sample arguments.

    """
    tokens = tokens or []
    if tokens and tokens[0] == "--":
        return list(tokens[1:])
    return [token for token in tokens if token not in CLI_FLAGS]
