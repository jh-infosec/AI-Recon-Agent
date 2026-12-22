"""
theme.py
========
One colour palette for the terminal and the HTML reports, taken from
ShadowSnip (v0.28.0) so the two projects look like they belong together.

The ShadowSnip values were sampled from its window, not guessed. ShadowSnip
has no amber or orange, and its green is too dark to read as text on a dark
background, so those are derived in its style: a bright colour on a dark
tint of itself, the way its red Remove button and blue selected row work.
Every text pair here clears WCAG AA (4.5:1) against what it sits on.
"""

# Sampled from ShadowSnip.
BG = "#040910"          # canvas and window background
BG_DEEP = "#03060c"     # code blocks, inset areas
PANEL = "#0a111e"       # panels and cards
RAISED = "#121929"      # buttons, pills
SELECTED = "#112039"    # selected row
BORDER = "#1c3662"      # panel borders
BORDER_HI = "#3664b5"   # selected and focused borders
ACCENT = "#4d8dff"      # primary button
SOFT = "#9dc0ff"        # button text, links
TEXT = "#d5e1f4"        # body text
MUTED = "#7e899a"       # labels, secondary text
DANGER = "#ea6d71"      # Remove button text
DANGER_TINT = "#2b1926"  # Remove button background
GREEN_SNIP = "#0e8a3a"  # tool underline green
CYAN = "#00b7d4"

# Derived, in the same style.
GOOD = "#34c26b"        # GREEN_SNIP lightened to read as text (8.6:1 on BG)
GOOD_TINT = "#0d2418"
WARN = "#e8b45a"        # amber: ran but came back empty or turned away
WARN_TINT = "#2b2414"
HIGH = "#f08a5d"        # orange, for high severity
HIGH_TINT = "#2b1d16"


def rgb(hex_colour: str) -> tuple:
    h = hex_colour.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def fg(hex_colour: str) -> str:
    """24-bit foreground escape."""
    return "\033[38;2;{};{};{}m".format(*rgb(hex_colour))


def bg(hex_colour: str) -> str:
    """24-bit background escape."""
    return "\033[48;2;{};{};{}m".format(*rgb(hex_colour))
