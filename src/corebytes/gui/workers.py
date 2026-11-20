"""
Qt workers: run slow services off the UI thread.
"""

from collections.abc import Callable

from PySide6.QtCore import QObject, QRunnable, Signal


class WorkerSignals(QObject):
    """
    Signals a worker emits back to the main thread.
    """

    started = Signal(str)
    finished = Signal(object)
    error = Signal(str)
    chunk = Signal(str)
    trace = Signal(str)
    pid = Signal(int)


class FunctionWorker(QRunnable):
    """
    Run one service function in the global thread pool.
    """

    def __init__(self, function: Callable, *args, label: str = "", **kwargs):
        """
        Args:
            function (Callable): The service function to run off-thread.
            *args: Positional arguments for the function.
            label (str): Status text emitted when the work starts.
            **kwargs: Keyword arguments, e.g. the stream/trace callbacks.
        """
        super().__init__()
        self.function = function
        self.args = args
        self.kwargs = kwargs
        self.label = label
        self.signals = WorkerSignals()

    def run(self) -> None:
        """ """
        self.signals.started.emit(self.label)
        try:
            result = self.function(*self.args, **self.kwargs)
        except Exception as exc:  # surfaced in the UI, never lost in a thread
            self.signals.error.emit(str(exc))
            return
        self.signals.finished.emit(result)
