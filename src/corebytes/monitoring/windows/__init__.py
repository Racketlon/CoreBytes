"""Windows-specific detectors of the runtime monitoring package.

Platform folder contract (discovered by monitoring.registry):

- the folder must expose ``detectors() -> list[Monitor]``;
- detector classes that are platform-neutral belong in the shared files
  next to ``signals.py``; only Windows-only capture sources (ETW, event
  logs, PowerShell transcript hooks, ...) go here;
- a detector reports ``MonitorFinding`` in plain user language; it never
  kills anything - the kill decision stays with the future Windows
  runner (task termination / job objects instead of process groups).

Contributors can add a new OS the same way: create the folder, expose
``detectors()``, done - registry and handler pick it up without a change
in shared code.
"""


def detectors(intent: str = "detonate"):
    """
    Build the Windows-specific runtime detectors.

    Args:
        intent (str): Unused until the Windows signal table lands; the
            Linux signature (detectors(intent)) filters rows per policy
            intent the same way.

    Returns:
        list[Monitor]: Empty until the Windows capture integration
            lands. A Windows sample is not traced: its recorded event
            streams (ETW events, event logs, PowerShell transcripts)
            arrive as detector classes here, scanning rows of the
            configs.WINDOWS_SANDBOX_SYSCALLS table the same way the
            Linux monitors scan their strace table. The table already
            exists as an empty placeholder, so filling it needs no
            naming decisions later.
    """
    return []
