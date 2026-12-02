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
