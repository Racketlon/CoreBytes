# gui: the PySide6 shell (`gui/main.py`)

Status: **explicitly not wired** — the desktop shell ships as an optional
extra (`pyproject`'s `[project.optional-dependencies] gui = ["PySide6"]`)
and is only reachable as `corebytes-gui` after a GUI install; none of the
pipeline's stages require or launch it.

Current content and the boundary it establishes:

- `app.py`: a window shell with a file picker, a start button, and a
  results pane — the *stage outputs* are plain strings passed to it by the
  CLI code path (`cli/display.py` collects panels as dataclasses), so once
  the shell is wired the display layer is the only thing that changes;
- no stage, engine, or sandbox code imports from `gui/` on its own (the
  reverse dependency direction *does* occur on purpose — the GUI may
  forward flags and log tails to the CLI entry functions but never wraps
  the sandbox or other security-critical places itself).

This file exists to make that dependency rule explicit: the GUI is a
*viewer* of stages, never an alternative owner of them.
