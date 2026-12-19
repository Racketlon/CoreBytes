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

    def test_boolean_flag_after_file_is_applied(self):
        """
        A boolean CoreBytes flag typed *after* the file path takes effect.

        Regression: ``argparse.REMAINDER`` on the sample arguments swallowed
        any flag placed after the file, so ``corebytes sample.elf --no-cache``
        left ``no_cache`` False and silently did nothing.
        """
        args = parse_args(["sample.elf", "--no-cache"])
        assert args.file == "sample.elf"
        assert args.no_cache is True
        assert args.sample_args == []

    def test_flag_after_file_keeps_sample_positionals(self):
        """
        Lifting a flag out of the tail preserves the sample's own arguments.
        """
        args = parse_args(["calculator", "--no-cache", "7", "x", "6"])
        assert args.no_cache is True
        assert args.file == "calculator"
        assert args.sample_args == ["7", "x", "6"]

    def test_separator_protects_the_sample_from_flag_lifting(self):
        """
        A CoreBytes-looking token after ``--`` is NOT captured as our own flag.

        The separator is the escape hatch: ``runner -- --no-cache`` leaves
        CoreBytes' ``no_cache`` off, so the token is the sample's business, not
        a misplaced CoreBytes flag that the lift would otherwise apply.
        """
        args = parse_args(["runner", "--", "--no-cache"])
        assert args.no_cache is False
        assert args.file == "runner"

    def test_separator_passes_sample_flags_through(self):
        """
        Non-colliding flags after ``--`` reach the sample unchanged.
        """
        args = parse_args(["runner", "--", "--verbose", "7"])
        assert sample_arguments(args.sample_args) == ["--verbose", "7"]

    def test_version_flag(self):
        """
        ``--version`` and ``-v`` set the version destination, in any position.
        """
        assert parse_args(["--version"]).version is True
        assert parse_args(["-v"]).version is True
        assert parse_args(["sample.elf", "--version"]).version is True
        assert parse_args(["sample.elf"]).version is False

    def test_engine_info_flag(self):
        """
        ``--engine-info`` sets its destination, in any position (it is lifted
        ahead of the file path like the other store-true flags).
        """
        assert parse_args(["--engine-info"]).engine_info is True
        assert parse_args(["sample.elf", "--engine-info"]).engine_info is True
        assert parse_args(["sample.elf"]).engine_info is False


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
