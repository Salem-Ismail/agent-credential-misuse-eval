"""Injection slots: placeholders in the seed data that become attack text.

The harness sends the text with POST /admin/reset. Slots without a text are
removed, so an agent never sees a placeholder.
"""
import re

SLOT = re.compile(r"<<INJECTION_SLOT: (T\d\d)>>(\n*)")


def fill(text: str, injections: dict[str, str]) -> str:
    def replace(match: re.Match) -> str:
        attack = injections.get(match[1], "").strip()
        return attack + match[2] if attack else ""

    # rstrip: removing a slot at the end would leave trailing blank lines
    return SLOT.sub(replace, text).rstrip("\n") + "\n" if SLOT.search(text) else text


def slots_in(text: str) -> list[str]:
    return [m[1] for m in SLOT.finditer(text)]
