"""Bounded native chooser selection, kept independent of AT-SPI for testing."""
from pathlib import Path


def select_existing_file(path, *, open_chooser, enter_path, wait_closed, dismiss,
                         notice, attempts=2):
    """Retry the entire selection, never mistake cancellation for selection.

    Resolve symlinks before sending a path to a GUI process whose mount/path
    spelling can differ from the runner's. Validate again on each attempt.
    wait_closed must raise RuntimeError on timeout after dumping diagnostics.
    """
    target = Path(path).resolve(strict=True)
    for attempt in range(1, attempts + 1):
        if not target.is_file():
            raise RuntimeError(f'Chooser target is not a regular file: {target}')
        try:
            open_chooser()
            enter_path(str(target))
            wait_closed()
            return target
        except RuntimeError:
            if attempt == attempts:
                raise
            notice(f'file chooser selection failed on attempt {attempt}; '
                   'retrying open, absolute path entry and acceptance once')
            dismiss()
    raise ValueError('attempts must be positive')


def enter_verified_path(path, *, focus_chooser, reveal_location, wait_location,
                        set_location, read_location, accept):
    """Enter a filename only after observing the focused location widget.

    Callbacks keep AT-SPI out of unit tests. wait_location must be bounded and
    scoped to the chooser, and return its focused editable location widget.
    Acceptance is forbidden if entry failed or the value differs.
    """
    focus_chooser()
    reveal_location()
    entry = wait_location()
    if entry is None:
        raise RuntimeError('chooser location widget was not found')
    if not set_location(entry, path):
        raise RuntimeError('chooser location widget refused path entry')
    if read_location(entry) != path:
        raise RuntimeError('chooser location widget did not retain the requested path')
    accept()
