"""
Windows Sysmon Trace Module

Turns the Sysmon event log into the same live evidence stream the Linux
sandbox gets from strace.

Windows has no syscall tracer that is usable from an unprivileged
Python process. What Windows *does* have, once Sysmon is installed, is
a kernel-level event log: every process start, file create/delete,
registry write, network connect and cross-process access of the whole
machine lands in the "Microsoft-Windows-Sysmon/Operational" channel
within fractions of a second.

This module tails that channel from a bookmark taken immediately
before the sample starts, so the stream contains exactly what the
sample tree did during the run. Every relevant event is normalized
into one pseudo-syscall line of the shape

    sysmon_file_create(path="C:\\Users\\vb\\Documents\\Ransom.java")

so the platform-neutral signal tables (configs.WINDOWS_SANDBOX_SYSCALLS)
and the trace consumer of --debug/--log can treat Windows exactly like
a Linux strace line.
"""

import queue
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ElementTree

from corebytes.config.configs import SYSMON_POLL_SECONDS
from corebytes.config.constants import (
    SYSMON_CHANNEL,
    SYSMON_DROPPED_FIELDS,
    SYSMON_EVENT_NAMES,
    SYSMON_IMAGE_FIELDS,
    SYSMON_RENDER_DROPPED_FIELDS,
    SYSMON_RENDER_FIELD_PRIORITY,
)
from corebytes.sandbox.windows.hidden import hidden_kwargs


class SysmonChannelMissing(RuntimeError):
    """
    Sysmon is not installed; the trace channel does not exist.
    """


class SysmonTrace:
    """
    A live Sysmon event tail reporting only the sample process tree.

    The channel exists only once Sysmon is installed. wevtutil is a stock
    Windows tool, so querying it through the stdlib keeps the dependency
    list short; SYSMON_POLL_SECONDS keeps polling far below the monitor's
    own 0.2 s cadence.

    The tail runs as a background poller thread. It keeps a bookmark
    (the last seen event record id), asks wevtutil for everything newer
    and hands the normalized lines to the sandbox through a queue. The
    focus stays narrow by construction: an event belongs to the run
    when its acting image matches the sample path or a process the
    sample created, judged on the stream itself (see _focus).

    """

    def __init__(
        self,
        sample_path: str,
        poll_seconds: float = SYSMON_POLL_SECONDS,
        channel: str = SYSMON_CHANNEL,
        extra_seeds: tuple[str, ...] = (),
    ) -> None:
        """
        Prepare the tail; call start() before spawning the sample.

        Args:
            sample_path (str): Absolute path of the binary about to run.
                It anchors the ancestry filter: the first event of the
                tree carries this Image, every child is admitted by its
                parent chain (see _focus).
            poll_seconds (float): How long to wait between polls.
            channel (str): The Sysmon channel to tail; tests inject a
                stubbed query instead of a real channel.
            extra_seeds (tuple[str, ...]): Additional image path
                spellings admitted as ancestry roots - on Windows the
                Sandboxie copy path under which the sample's image
                actually appears (see box.boxed_image_paths).

        """
        self.sample_path = sample_path
        self.poll_seconds = poll_seconds
        self.channel = channel
        # The poller pushes normalized lines in, the sandbox loop drains
        # them - the same handoff the Linux box gets from its trace pipe
        # read end, just queue-based because Windows has no fd polling.
        self.lines: queue.SimpleQueue[str] = queue.SimpleQueue()
        self._bookmark = 0
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._lock = threading.Lock()
        # Ancestry roots: the sample path and, as the run proceeds, the
        # image paths of processes the tree created. Seeded here (not
        # only in start()) so a tail that is used without its poller
        # still focuses on the sample.
        self._tree: set[str] = {sample_path.lower(), *extra_seeds}

    def start(self) -> int:
        """
        Take the bookmark and start the poller thread.

        Returns:
            int: The event record id the tail starts after, so tests
                and callers know where "before the sample" ended.

        Raises:
            SysmonChannelMissing: If wevtutil cannot read the channel,
                which on Windows means Sysmon is not installed.

        """
        self._bookmark = self._latest_record_id()
        self._tree = {self.sample_path.lower()}
        self._stop.clear()
        self._worker = threading.Thread(
            target=self._poll_loop, name="corebytes-sysmon-tail", daemon=True
        )
        self._worker.start()
        return self._bookmark

    def poll_lines(self) -> list[str]:
        """
        Drain every normalized trace line that arrived since the last call.

        Returns:
            list[str]: Complete pseudo-syscall events, arrival order.

        """
        drained: list[str] = []
        while True:
            try:
                drained.append(self.lines.get_nowait())
            except queue.Empty:
                return drained

    def stop(self) -> None:
        """
        End the poller thread; already-fetched lines stay in the queue.

        """
        self._stop.set()
        if self._worker is not None:
            self._worker.join(timeout=2)
            self._worker = None

    def _poll_loop(self) -> None:
        """
        Poll the channel until stop(), pushing every new event line.

        """
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                # A failed poll must not end the run: Sysmon stays the
                # evidence source of record, the next poll tries again.
                for line in self._query():
                    self.lines.put(line)
            except SysmonChannelMissing:
                pass
            self._stop.wait(max(0.0, self.poll_seconds - (time.monotonic() - started)))

    def _query(self) -> list[str]:
        """
        Fetch events newer than the bookmark and normalize them.

        Returns:
            list[str]: One normalized pseudo-syscall line per event of
                the sample tree, arrival order.

        Raises:
            SysmonChannelMissing: If the channel query fails outright.

        """
        with self._lock:
            query = f"*[System[(EventRecordID>{self._bookmark})]]"
        try:
            completed = subprocess.run(
                ["wevtutil", "qe", self.channel, f"/q:{query}", "/f:RenderedXml"],
                capture_output=True,
                timeout=10,
                check=False,
                **hidden_kwargs(),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SysmonChannelMissing(f"wevtutil query failed: {error}") from error
        if completed.returncode != 0:
            raise SysmonChannelMissing(
                f"wevtutil exit {completed.returncode}: "
                f"{completed.stderr.decode(errors='replace').strip()}"
            )
        return self._normalize(completed.stdout.decode(errors="replace"))

    def _latest_record_id(self) -> int:
        """
        Read the event log's newest record id as the run's bookmark.

        Returns:
            int: The newest EventRecordID, or 0 when the channel is empty.

        Raises:
            SysmonChannelMissing: If the channel does not exist - on a
                normal Windows host this is the "Sysmon not installed"
                case.

        """
        try:
            completed = subprocess.run(
                ["wevtutil", "qe", self.channel, "/c:1", "/rd:true", "/f:RenderedXml"],
                capture_output=True,
                timeout=10,
                check=False,
                **hidden_kwargs(),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SysmonChannelMissing(f"wevtutil query failed: {error}") from error
        if completed.returncode != 0:
            raise SysmonChannelMissing(
                "Sysmon event channel not found "
                f"(wevtutil exit {completed.returncode}): "
                f"{completed.stderr.decode(errors='replace').strip()}"
            )
        text = completed.stdout.decode(errors="replace")
        match = re.search(r"<EventRecordID>(\d+)</EventRecordID>", text)
        return int(match.group(1)) if match else 0

    def _normalize(self, xml_text: str) -> list[str]:
        """
        Parse rendered XML events into focused pseudo-syscall lines.

        Args:
            xml_text (str): RenderedXml text of one wevtutil query.

        Returns:
            list[str]: Normalized lines for the events worth keeping,
                in log order. Events outside the sample tree are not
                returned at all, so host background noise (a random
                svchost network connect) can never fake a finding.

        """
        lines: list[str] = []
        if not xml_text.strip():
            return lines
        # XML 1.0 forbids most C0 control characters, but wevtutil can render
        # a sample's command line (a child spawned with e.g. \x01 in its
        # argv) straight into the event XML. That used to make the whole
        # batch unparseable, and the swallowed ParseError dropped every event
        # in the poll - the malicious ones included - for a falsely clean
        # verdict (finding #15). Strip the illegal characters first so the
        # events still parse.
        cleaned = _strip_illegal_xml_chars(xml_text.strip())
        # wevtutil glues the <Event> elements together without a root
        # element; wrapping keeps one parse for the whole batch.
        try:
            rendered = ElementTree.fromstring("<events>" + cleaned + "</events>")
        except ElementTree.ParseError:
            # Fail closed on evidence loss: parse each event on its own so a
            # single malformed event can never hide the rest of the batch.
            for block in _EVENT_BLOCK.findall(cleaned):
                try:
                    element = ElementTree.fromstring(block)
                except ElementTree.ParseError:
                    continue
                self._process_event(element, lines)
            return lines
        for event_element in _iter_any(rendered, "Event"):
            self._process_event(event_element, lines)
        return lines

    def _process_event(self, event_element: "ElementTree.Element", lines: list) -> None:
        """
        Normalize one parsed <Event> element and append its line, if kept.

        Advances the bookmark and, for an in-tree event, appends the
        rendered pseudo-syscall line to ``lines``. Out-of-tree events and
        unknown ids are dropped (no return value).

        Args:
            event_element (ElementTree.Element): One parsed <Event>.
            lines (list): The accumulator the rendered line is added to.

        """
        event = _event_data(event_element)
        try:
            event_id = int(event.system.get("EventID") or 0)
            record_id = int(event.system.get("EventRecordID") or 0)
        except ValueError:
            return
        name = SYSMON_EVENT_NAMES.get(event_id)
        if record_id > self._bookmark:
            with self._lock:
                self._bookmark = record_id
        if name is None:
            return
        image = event.data.get("Image") or event.data.get("SourceImage") or ""
        if self._focus(event_id, image, event.data):
            # Cross-process events carry the opened target; the verdict layer
            # needs what the kernel row cannot see: whether the target is the
            # sample's own descendant (a parent opening the shell it just
            # spawned is child management, not a dump) or a foreign process
            # (the dump/inject tell). The membership annotation rides on the
            # line so the tables can anchor on it.
            if "TargetImage" in event.data:
                # The annotation leads the line so the signal rows can anchor
                # with one plain pass (target_in_tree="n" before
                # granted_access="...").
                target = (event.data.get("TargetImage") or "").lower()
                annotated = {"TargetInTree": "y" if target in self._tree else "n"}
                annotated.update(event.data)
                lines.append(_render_line(name, image, annotated))
            else:
                lines.append(_render_line(name, image, event.data))

    def _focus(self, event_id: int, image: str, data: dict[str, str]) -> bool:
        """
        Decide whether one event belongs to the sample tree.

        Args:
            event_id (int): The Sysmon event id.
            image (str): The acting process image path (if any).
            data (dict[str, str]): The event's full data.

        Returns:
            bool: True when the event must reach the signal tables.

        """
        in_tree = image.lower() in self._tree
        # A process start in the tree grows the tree: its children are
        # the sample's children, so their events are evidence too.
        if event_id == 1:
            parent = (data.get("ParentImage") or "").lower()
            if in_tree or parent in self._tree:
                if image.lower():
                    self._tree.add(image.lower())
                return True
            return False
        # Every other event type must be reported by a process that is
        # already part of the tree.
        return in_tree


class _Event:
    """
    Rendered Sysmon event: system attributes plus a flat data map.
    """

    def __init__(self, system: dict[str, str], data: dict[str, str]) -> None:
        """
        Store the two views of one event.

        Args:
            system (dict[str, str]): System child tag to text (EventID,
                EventRecordID, Computer, ...).
            data (dict[str, str]): EventData Name attribute to value.

        """
        self.system = system
        self.data = data


def _iter_any(root: ElementTree.Element, tag: str):
    """
    Yield elements with a trailing tag name, ignoring any namespace.

    Windows event XML varies (namespaced under RenderedXml, plain in
    hand-built documents); matching on the local name keeps both
    shapes working with one code path.

    Args:
        root (ElementTree.Element): Parsed XML root to search.
        tag (str): Local element name ("Event", "System", ...).

    Yields:
        ElementTree.Element: Every matching element, document order.

    """
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == tag:
            yield element


def _event_data(event_element: ElementTree.Element) -> _Event:
    """
    Pull the system attributes and data fields out of one rendered event.

    Args:
        event_element (ElementTree.Element): One <Event> element in
            RenderedXml shape (namespaced or not).

    Returns:
        _Event: System map plus the data map without bookkeeping.

    """
    system: dict[str, str] = {}
    for section in _iter_any(event_element, "System"):
        for child in section:
            system[child.tag.rsplit("}", 1)[-1]] = (child.text or "").strip()
    data: dict[str, str] = {}
    for section in _iter_any(event_element, "EventData"):
        for entry in section:
            field = entry.get("Name") or ""
            if field and field not in SYSMON_DROPPED_FIELDS:
                data[field] = entry.text or ""
    return _Event(system, data)


def _render_line(name: str, image: str, data: dict[str, str]) -> str:
    """
    Render one normalized event as a pseudo-line the tables can anchor.

    Args:
        name (str): The pseudo-syscall name (SYSMON_EVENT_NAMES values).
        image (str): The acting process image path, may be empty.
        data (dict[str, str]): The remaining event data.

    Returns:
        str: 'sysmon_<name>(...)' - the cross-process tree annotation
            (TargetInTree, when present) leads the line so the signal
            rows can anchor it with one plain pass right behind the
            opening parenthesis; the image follows (signal rows anchor
            on the acting process), priority fields
            (SYSMON_RENDER_FIELD_PRIORITY) next so row scans cannot be
            fenced in by parentheses in version-string fields, the
            rest in log order.

    """
    annotation = data.get("TargetInTree")
    head: list[str] = []
    if annotation is not None:
        head.append(f'target_in_tree="{annotation}"')
    if image:
        head.append(f'image="{_sanitize_value(image)}"')
    lifted: list[str] = []
    rest: list[str] = []
    for field, value in data.items():
        if field in SYSMON_IMAGE_FIELDS or field in SYSMON_RENDER_DROPPED_FIELDS:
            continue
        if field == "TargetInTree":
            continue
        rendered = f'{_snake(field)}="{_sanitize_value(value)}"'
        if field in SYSMON_RENDER_FIELD_PRIORITY:
            lifted.append(rendered)
        else:
            rest.append(rendered)
    # The annotation leads, the image anchors the acting process, and
    # the priority fields splice in behind it so a row anchored on
    # them scans only the image path to reach them.
    return f"sysmon_{name}({', '.join(head + lifted + rest)})"


# Characters that are structural to the pseudo-line and the signal rules:
# the line is sysmon_<name>(field="value", ...) and the rules scan fields
# with [^)]*, so a ) inside a value truncates a rule's reach and a " lets a
# value inject a fake field. They are dropped from every attacker-controlled
# value (finding #14). Windows auto-names a re-downloaded "t.exe" as
# "t (1).exe", so a ) in an image path is a realistic evasion, not a corner
# case.
_UNSAFE_RENDER_CHARS = {ord(c): None for c in '()"'}

# Characters that are not legal in an XML 1.0 document: everything outside
# tab, newline, carriage return and the valid Unicode ranges. wevtutil may
# render a sample-controlled command line containing such a byte straight
# into the event XML, so they are stripped before parsing (finding #15).
_ILLEGAL_XML_CHARS = re.compile("[^\x09\x0a\x0d\x20-퟿-�\U00010000-\U0010ffff]")

# One <Event ...>...</Event> block, for parsing a batch event-by-event when
# the whole-batch parse fails, so one bad event cannot drop the rest.
_EVENT_BLOCK = re.compile(r"<Event\b.*?</Event>", re.DOTALL)


def _strip_illegal_xml_chars(text: str) -> str:
    """
    Remove characters that would make an XML 1.0 parse fail.

    Args:
        text (str): The rendered event XML.

    Returns:
        str: The text with XML-illegal control characters removed.

    """
    return _ILLEGAL_XML_CHARS.sub("", text)


def _sanitize_value(value: str) -> str:
    """
    Make one attacker-controlled field value safe to splice into a line.

    Drops the pseudo-line's structural delimiters ( ) " and collapses
    control characters to a space, so a path or command line can never
    truncate a signal rule's ``[^)]*`` scan, close the quoted attribute,
    or inject a newline (finding #14). The readable remainder (folder
    names, extensions) is preserved so the rules still match on it.

    Args:
        value (str): The raw Sysmon field value.

    Returns:
        str: The value with structural characters neutralised.

    """
    cleaned = str(value).translate(_UNSAFE_RENDER_CHARS)
    return re.sub(r"[\x00-\x1f]+", " ", cleaned)


def _snake(name: str) -> str:
    """
    Convert a CamelCase Sysmon field name to the snake_case trace name.

    Args:
        name (str): Sysmon's field name ("TargetFilename").

    Returns:
        str: The snake_case form ("target_filename"), punctuation-free
            so the normalized lines stay regex-friendly.

    """
    plain = re.sub(r"[^A-Za-z0-9]+", "", name)
    snake = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", plain)
    return snake.lower()
