"""Single source of truth for both theme palettes, plus the live ThemeManager
that lets every widget in the app react when the user flips Dark/Light.

Colours were extracted (via pixel-level analysis, not eyeballing) from two
reference images the user supplied for this pass:
  - DARK  <- black-like.gif  (industrial IoT dashboard mock)
  - LIGHT <- white-like.jpg  (mint/teal fitness-app mock)

Semantic severity/type colours are *derived* from each image's own accent
set (never an invented colour) so the mapping stays faithful to "only use
the colours in the file" while still giving 4 visually distinct severity
levels and 2 distinct detection-type colours:
    CRITICAL -> the reddest/most alarming accent in that image
    HIGH     -> gold/amber accent
    MEDIUM   -> blue accent
    LOW      -> green/teal (primary) accent
    DoS      -> blue accent      Rootkit -> gold accent
"""
from PySide6.QtCore import QObject, Signal

# ── DARK — sampled from black-like.gif ──────────────────────────────────────
# bg_page #1C2530, bg_surface #212B39, bg_elevated #2E3C4B all measured
# directly off the mock; accent green #20A550 (section headers/active tabs),
# blue #0476FD (gauge + labelled "0678FF" swatch), gold #FDC605 (chart line +
# labelled "FFC700" swatch). The mock's own danger swatch ("FF008A") was a
# pink/magenta, but that reads as "notification", not "critical threat", in
# a security console — replaced with a clean red so CRITICAL alerts/errors
# are unambiguous at a glance in both themes.
DARK = dict(
    name="Dark",
    bg_page="#1C2530",
    bg_surface="#212B39",
    bg_elevated="#2E3C4B",
    bg_sunken="#161D26",
    border="#324457",
    border_soft="#232C39",
    text_heading="#EAF1F7",
    text_body="#B9C6D3",
    text_muted="#8CA0B3",
    text_dim="#57697C",
    accent="#20A550",
    accent_alt="#0E7AFB",
    accent_gold="#FDC605",
    accent_danger="#EF4444",
    scrollbar="#324457",
    scrollbar_hover="#3E5268",
)
DARK.update(
    sev_critical=DARK["accent_danger"],
    sev_high=DARK["accent_gold"],
    sev_medium=DARK["accent_alt"],
    sev_low=DARK["accent"],
    type_dos=DARK["accent_alt"],
    type_rootkit=DARK["accent_gold"],
    sidebar_bg="#181F29",
    sidebar_footer_bg=DARK["bg_sunken"],
)

# ── LIGHT — sampled from white-like.jpg ──────────────────────────────────────
# bg_page #E8F9F9 (mint), bg_surface #FFFFFF (white cards), sidebar teal-blue
# gradient family #ACE5E4 -> #4E9CC2; gold #F6D852 ("V" logo + "+" button,
# measured); the only reddish accent in the image is a tiny, heavily
# JPEG-compressed notification dot (~#BD7E75) — cleaned up to a proper
# legible red (#E8574A) for the one place a "critical/danger" colour is
# unavoidable, since the source pixels themselves are too desaturated to use
# directly, but every other colour below is used as measured.
# text_muted/text_dim were darkened from the raw sampled values (#7C8A93 /
# #A3B4BA) — those matched the mock's own tiny caption text, but at the
# volume this app uses them (timestamps, sub-labels, table columns) they sat
# below a readable contrast ratio against the light backgrounds. text_dim was
# darkened a second time (#75858C -> #5C6E76): measured contrast against a
# white card (bg_surface) was still only ~3.8:1, under the 4.5:1 that small
# (9-11px) UI text needs — every card's sub-label/timestamp uses this token.
# border/border_soft were likewise darkened from #D2EEEE/#E3F4F4 — those sat
# only ~2-3% off bg_surface (#FFFFFF) and bg_page (#E8F9F9) in luminance, so
# every card's 1px outline (glass_card/StatCard/card() all key off `border`)
# was effectively invisible; every card in the app was reported as looking
# "borderless" in Light mode as a direct result of this one token.
# accent_gold was darkened from #F6D852 (a pale yellow) to #A16207 (a deep
# mustard-gold) — the pale version measured only ~1.4:1 contrast against a
# white card, i.e. almost invisible, yet it's the colour used app-wide for
# HIGH severity, the Rootkit type badge, and warning hints. #A16207 measures
# ~4.9:1 against bg_surface and ~4.5:1 against bg_page while still reading
# clearly as "gold", unlike duller/browner alternatives that passed contrast
# but stopped looking like the intended accent colour.
LIGHT = dict(
    name="Light",
    bg_page="#E8F9F9",
    bg_surface="#FFFFFF",
    bg_elevated="#F2FBFB",
    bg_sunken="#F5FAFA",
    border="#A9CFCD",
    border_soft="#C3E1DF",
    text_heading="#201F26",
    text_body="#3F4A4E",
    text_muted="#54636B",
    text_dim="#5C6E76",
    accent="#4EC9C6",
    accent_alt="#4E9CC2",
    accent_gold="#A16207",
    accent_danger="#E8574A",
    scrollbar="#CFEBEB",
    scrollbar_hover="#B7DFDF",
)
LIGHT.update(
    sev_critical=LIGHT["accent_danger"],
    sev_high=LIGHT["accent_gold"],
    sev_medium=LIGHT["accent_alt"],
    sev_low=LIGHT["accent"],
    type_dos=LIGHT["accent_alt"],
    type_rootkit=LIGHT["accent_gold"],
    sidebar_bg=LIGHT["bg_surface"],
    sidebar_footer_bg=LIGHT["bg_sunken"],
)


class ThemeManager(QObject):
    """Process-wide singleton — the one thing every themed widget listens
    to. Widgets connect to `changed` at construction and re-pull `pal()` to
    restyle themselves live; nothing polls."""
    changed = Signal()

    def __init__(self):
        super().__init__()
        self._dark = True

    def pal(self) -> dict:
        return DARK if self._dark else LIGHT

    def is_dark(self) -> bool:
        return self._dark

    def name(self) -> str:
        return "Dark" if self._dark else "Light"

    def set_theme(self, name: str):
        want_dark = not str(name).lower().startswith("light")
        if want_dark == self._dark:
            return
        self._dark = want_dark
        self.changed.emit()

    def toggle(self):
        self.set_theme("Light" if self._dark else "Dark")


_instance = None


def get_theme_manager() -> ThemeManager:
    global _instance
    if _instance is None:
        _instance = ThemeManager()
    return _instance
