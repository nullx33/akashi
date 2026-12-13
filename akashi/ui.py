"""Terminal styling for AKASHI: the banner."""

import shutil

from monomi.ui import paint, GREY, WHITE, BOLD
from akashi import __version__

# "akashi" in the BlurVision ASCII font (figlet), lightest shade removed and
# letters spaced out, like MONOMI's big logo. Narrow terminals get the
# one-line AKASHI below instead.
LOGO = [
    " ▒▓██████▓▒   ▒▓█▓▒  ▒▓█▓▒   ▒▓██████▓▒    ▒▓███████▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒",
    "▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒         ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒",
    "▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒         ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒",
    "▒▓████████▓▒  ▒▓███████▓▒   ▒▓████████▓▒   ▒▓██████▓▒   ▒▓████████▓▒  ▒▓█▓▒",
    "▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒         ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒",
    "▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒         ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒",
    "▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒  ▒▓███████▓▒   ▒▓█▓▒  ▒▓█▓▒  ▒▓█▓▒",
]
LOGO_WIDTH = max(len(row) for row in LOGO)


def banner() -> str:
    """The "akashi" wordmark with "by Nullx33 · version" under its right edge.

    Narrow terminals get a one-line version so the big one never wraps.
    """
    tag_text = f"by Nullx33 · v{__version__}"
    tag = (paint("by ", GREY) + paint("Nullx33", BOLD, WHITE)
           + paint(f" · v{__version__}", GREY))

    cols = shutil.get_terminal_size((110, 24)).columns
    if cols <= LOGO_WIDTH:
        return f"\n{paint('AKASHI', BOLD, WHITE)}  {tag}\n"

    logo = "\n".join(paint(row, WHITE) for row in LOGO)
    pad = " " * (LOGO_WIDTH - len(tag_text))
    return f"\n{logo}\n{pad}{tag}\n"
