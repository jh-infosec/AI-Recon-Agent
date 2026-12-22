"""
tests/test_v152.py
==================
v1.5.2: the terminal and the HTML reports use the ShadowSnip palette.

conftest.py pins the classic palette for the rest of the suite, so these
tests reload console.py with the theme switched on and put it back after.
"""

import importlib
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import console  # noqa: E402
import report  # noqa: E402
import theme  # noqa: E402


@pytest.fixture
def snip(monkeypatch):
    monkeypatch.setenv("AI_RECON_THEME", "shadowsnip")
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    mod = importlib.reload(console)
    yield mod
    monkeypatch.setenv("AI_RECON_THEME", "classic")
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    importlib.reload(console)


def _luminance(hex_colour):
    def ch(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = theme.rgb(hex_colour)
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def contrast(a, b):
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


# --------------------------------------------------------------------------- #
# palette
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("fg,bg", [
    (theme.TEXT, theme.BG), (theme.MUTED, theme.BG), (theme.MUTED, theme.PANEL),
    (theme.SOFT, theme.BG), (theme.ACCENT, theme.BG), (theme.GOOD, theme.BG),
    (theme.GOOD, theme.GOOD_TINT), (theme.DANGER, theme.DANGER_TINT),
    (theme.WARN, theme.WARN_TINT), (theme.HIGH, theme.HIGH_TINT),
    (theme.SOFT, theme.SELECTED), (theme.BG_DEEP, theme.ACCENT), (theme.CYAN, theme.BG),
])
def test_every_text_pair_clears_wcag_aa(fg, bg):
    assert contrast(fg, bg) >= 4.5, (fg, bg)


def test_sampled_values_are_shadowsnips():
    """The point is that they match, so changing one should be deliberate."""
    assert (theme.BG, theme.ACCENT, theme.SOFT, theme.TEXT, theme.DANGER) == (
        "#040910", "#4d8dff", "#9dc0ff", "#d5e1f4", "#ea6d71")


def test_escape_codes():
    assert theme.fg("#4d8dff") == "\033[38;2;77;141;255m"
    assert theme.bg("#040910") == "\033[48;2;4;9;16m"


# --------------------------------------------------------------------------- #
# terminal
# --------------------------------------------------------------------------- #
def test_shadowsnip_badges_are_tinted_not_black(snip):
    ok = snip.check(True, "Port scan", "ran")
    miss = snip.check(False, "Web fingerprint", "never ran")
    assert theme.fg(theme.GOOD) in ok and theme.bg(theme.GOOD_TINT) in ok
    assert theme.fg(theme.DANGER) in miss and theme.bg(theme.DANGER_TINT) in miss
    assert snip.BLACK not in ok and snip.BLACK not in miss


def test_every_state_has_a_distinct_badge(snip):
    rendered = {s: snip.check(False, "x", "y", state=s)
                for s in ("pass", "prior", "miss", "empty", "uncovered")}
    assert len({r.split(" x ")[0] for r in rendered.values()}) == 5


def test_command_dollar_uses_the_accent_blue(snip):
    assert theme.fg(theme.ACCENT) + snip.BOLD + "$" in snip.command("nmap -sV x")


def test_words_survive_without_colour(snip, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    snip.refresh()
    assert snip.check(False, "x", "y", state="uncovered") == "   UNCOVERED  x - y"


@pytest.mark.parametrize("env,expected", [
    ({"COLORTERM": "truecolor"}, True), ({"COLORTERM": "24bit"}, True),
    ({"WT_SESSION": "abc"}, True), ({}, False),
    ({"COLORTERM": "truecolor", "AI_RECON_THEME": "classic"}, False),
    ({"AI_RECON_THEME": "shadowsnip"}, True),
])
def test_when_the_palette_is_chosen(monkeypatch, env, expected):
    for k in ("COLORTERM", "WT_SESSION", "AI_RECON_THEME"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert console.truecolour_enabled() is expected


def test_the_suite_runs_on_the_classic_palette():
    """Guards conftest: a Kali terminal must not change what the tests see."""
    assert console.TRUECOLOUR is False


def test_the_demo_still_builds_its_badges(snip):
    import demo
    importlib.reload(demo)
    assert snip.badge_fg("pass") == theme.fg(theme.GOOD)


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
def test_report_css_comes_from_the_palette():
    css = report._CSS
    for value in (theme.BG, theme.PANEL, theme.TEXT, theme.ACCENT, theme.SOFT,
                  theme.DANGER, theme.WARN, theme.GOOD):
        assert value in css, value


def test_no_colour_in_the_css_is_outside_the_palette():
    palette = {v.lower() for k, v in vars(theme).items()
               if k.isupper() and isinstance(v, str) and v.startswith("#")}
    used = {m.lower() for m in re.findall(r"#[0-9a-fA-F]{6}\b", report._CSS)}
    assert used <= palette, used - palette


def test_report_css_is_well_formed():
    css = report._CSS
    assert css.count("{") == css.count("}")
    assert "{{" not in css and "}}" not in css


def test_a_miss_is_red_in_the_report_as_in_the_terminal():
    import inspect
    src = inspect.getsource(report)
    assert '"miss": ("sev-critical", "miss")' in src
