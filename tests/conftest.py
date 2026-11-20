"""
Shared test safety net.

The suite exercises Windows path helpers on Linux, where a path like
``C:\\Sandbox`` is just a relative directory name. Tests must not leave those
artifacts in the checkout, so the decoy planter's roots are redirected to the
per-test temporary directory and any older artifacts are swept after the
session. Only the two known literal names are removed - never a real home
folder or anything the analyst owns.
"""

import shutil
from pathlib import Path

import pytest

from corebytes.sandbox.windows import box


@pytest.fixture(autouse=True)
def _no_real_windows_copy_roots(monkeypatch, tmp_path):
    """
    Keep the Windows decoy planter inside the per-test temporary folder.

    Args:
        monkeypatch (pytest.MonkeyPatch): Pytest's patching helper.
        tmp_path (Path): Temporary directory for this test.

    Returns:
        None.
    """
    monkeypatch.setattr(box, "SANDBOXIE_COPY_ROOT_CANDIDATES", (tmp_path / "Sandbox",))


def pytest_sessionfinish(session, exitstatus):
    """
    Remove test-created path artifacts from the checkout, if any.

    Args:
        session (pytest.Session): The pytest session.
        exitstatus (int): Pytest's exit status.

    Returns:
        None.
    """
    root = Path.cwd()
    for name in ("C:\\Sandbox", "~"):
        artifact = root / name
        if artifact.is_dir():
            shutil.rmtree(artifact, ignore_errors=True)
