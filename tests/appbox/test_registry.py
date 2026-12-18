"""Tests for the app-box status registry.

The point of the registry is that "launched" and "isolation tested" are two
independent facts (CLAUDE.md §9): the tests pin that one is never inferred from
the other, and that a corrupt file never reads as verified.
"""

from pathlib import Path

from corebytes.appbox import BoxRegistry, BoxStatus


def _registry(tmp_path: Path) -> BoxRegistry:
    return BoxRegistry(root=tmp_path)


def test_unknown_box_is_blank(tmp_path: Path) -> None:
    status = _registry(tmp_path).status("ghost")
    assert status == BoxStatus(name="ghost")
    assert status.launched is False
    assert status.isolation_tested is False


def test_launch_does_not_imply_isolation(tmp_path: Path) -> None:
    reg = _registry(tmp_path)
    status = reg.record_launch("demo", when=123.0)
    assert status.launched is True
    assert status.last_launched == 123.0
    # Launching must never flip the isolation flag on.
    assert status.isolation_tested is False
    assert reg.status("demo").isolation_tested is False


def test_isolation_result_preserves_launch_state(tmp_path: Path) -> None:
    reg = _registry(tmp_path)
    reg.record_launch("demo", when=10.0)
    status = reg.record_isolation("demo", tested=True, note="bwrap checks passed")
    assert status.isolation_tested is True
    assert status.isolation_note == "bwrap checks passed"
    # The earlier launch state is carried through, not reset.
    assert status.launched is True
    assert status.last_launched == 10.0


def test_isolation_can_be_recorded_as_failed(tmp_path: Path) -> None:
    reg = _registry(tmp_path)
    status = reg.record_isolation("demo", tested=False, note="network leak")
    assert status.isolation_tested is False
    assert status.isolation_note == "network leak"


def test_status_persists_across_instances(tmp_path: Path) -> None:
    _registry(tmp_path).record_isolation("demo", tested=True)
    # A fresh registry over the same root reads the persisted state.
    assert _registry(tmp_path).status("demo").isolation_tested is True


def test_corrupt_file_reads_as_unverified(tmp_path: Path) -> None:
    box_dir = tmp_path / "demo"
    box_dir.mkdir()
    (box_dir / "status.json").write_text("{ this is not json")
    status = _registry(tmp_path).status("demo")
    # Fail closed: garbage never reads as launched or isolation-tested.
    assert status.launched is False
    assert status.isolation_tested is False


def test_all_lists_every_box_sorted(tmp_path: Path) -> None:
    reg = _registry(tmp_path)
    reg.record_launch("b-box")
    reg.record_launch("a-box")
    names = [s.name for s in reg.all()]
    assert names == ["a-box", "b-box"]


def test_all_tolerates_missing_root(tmp_path: Path) -> None:
    assert BoxRegistry(root=tmp_path / "does-not-exist").all() == []
