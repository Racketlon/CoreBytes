"""
Tests for the CLI arguments module.
The parser is the contract for every flag the CLI accepts, and
``sample_arguments`` is the boundary that keeps CoreBytes flags from being
handed to the analysed sample. Both are pure and tested without a run.
"""

from corebytes.cli.arguments import (
    CLI_FLAGS,
    build_parser,
    parse_args,
    sample_arguments,
)


class TestParseArgs:
    """
    Tests for parse_args / build_parser.
    """

    def test_defaults(self):
        """
        A bare invocation leaves every flag off and sample_args empty.
        """
        args = parse_args(["sample.exe"])
        assert args.file == "sample.exe"
        assert args.no_vt is False
        assert args.no_ha is False
        assert args.no_cache is False
        assert args.long_ai is False
        assert args.sample_args == []

    def test_all_flags(self):
        """
        Every long and short flag is recognised and stored.
        """
        args = parse_args(
            ["--no-vt", "--no-ha", "--no-cache", "--long-ai", "sample.exe"]
        )
        assert args.no_vt is True
        assert args.no_ha is True
        assert args.no_cache is True
        assert args.long_ai is True

    def test_flag_aliases(self):
        """
        The documented aliases map onto the same destinations.
        """
        args = parse_args(["--skip-osint", "--skip-dynamic", "--verbose-ai", "x"])
        assert args.no_vt is True
        assert args.no_ha is True
        assert args.long_ai is True

    def test_sample_args_remainder(self):
        """
        Tokens after the file path are kept as the sample arguments.
        """
        args = parse_args(["calculator", "7", "x", "6"])
        assert args.file == "calculator"
        assert args.sample_args == ["7", "x", "6"]

    def test_file_is_optional(self):
        """
        The file argument may be omitted (interactive prompt later).
        """
        args = parse_args([])
        assert args.file is None

    def test_build_parser_prog_name(self):
        """
        The parser reports itself as ``corebytes``.
        """
        assert build_parser().prog == "corebytes"


class TestSampleArguments:
    """
    Tests for sample_arguments.
    """

    def test_none_is_empty(self):
        """
        No tokens yields no sample arguments.
        """
        assert sample_arguments(None) == []

    def test_leading_separator_dropped(self):
        """
        A leading ``--`` separator is not part of the sample arguments.
        """
        assert sample_arguments(["--", "7", "x", "6"]) == ["7", "x", "6"]

    def test_corebytes_flags_are_dropped(self):
        """
        Flags placed after the file path never reach the sample.
        """
        assert sample_arguments(["7", "--no-vt", "x"]) == ["7", "x"]

    def test_sample_flags_are_kept(self):
        """
        Flags that are not CoreBytes' own belong to the sample.
        """
        assert sample_arguments(["--help-me", "-n"]) == ["--help-me", "-n"]

    def test_none_tokens(self):
        """
        A None tail is treated as empty, not an error.
        """
        assert sample_arguments(None) == []


class TestFlagSet:
    """
    Tests for the CLI_FLAGS constant.
    """

    def test_flags_match_parser(self):
        """
        Every owned flag in the set is accepted by the parser.
        """
        parser = build_parser()
        for flag in CLI_FLAGS:
            if flag in ("-h", "--help"):
                continue
            assert flag in parser.format_help()

    def test_does_not_contain_sample_dashes(self):
        """
        The separator is handled separately, not listed as a flag.
        """
        assert "--" not in CLI_FLAGS


def test_cached_flag():
    """
    The --cached flag is recognised and kept out of sample arguments.
    """
    args = parse_args(["--cached"])
    assert args.cached is True
    assert "--cached" in CLI_FLAGS


def test_policy_management_flags():
    """
    Profile/policy management flags land in their own destinations.
    """
    args = parse_args(
        [
            "--policies",
            "--delete-profile",
            "MyProfile",
            "--delete-policy",
            "firefox-esr",
        ]
    )
    assert args.policies is True
    assert args.delete_profile == "MyProfile"
    assert args.delete_policy == "firefox-esr"
    for flag in ("--policies", "--delete-profile", "--delete-policy"):
        assert flag in CLI_FLAGS
