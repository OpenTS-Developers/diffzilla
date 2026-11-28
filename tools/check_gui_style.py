#!/usr/bin/env python3
"""Fails on GUI values that belong in the theme. See docs/development/design-guide.md."""
from __future__ import annotations

import re
import sys
from pathlib import Path

GUI = Path(__file__).resolve().parent.parent / "src" / "gui"

# The only file that may spell a colour.
# theme.cpp only mixes colours it is given.
COLOUR_FILES = {"theme_data.cpp", "theme.cpp"}

COLOUR = re.compile(
    r"QColor\s*[\({]\s*(\d|\"|'|0x)"
    r"|QColor::from"
    r"|\bqRgba?\("
    r"|Qt::(red|green|blue|yellow|black|white|gray|cyan|magenta|darkGray|lightGray|dark[A-Z]\w+)\b"
    r"|\"#[0-9a-fA-F]{3,8}\""
    r"|#[0-9a-fA-F]{6}\b"
    r"|(?<![.\w])rgba?\("
    r"|\b0x[0-9a-fA-F]{6,8}_rgba?\b"
)
RULES = [
    ("a style sheet; use the theme style and tokens", re.compile(r"\bsetStyleSheet\(")),
    ("a literal gap; use a spacing or margin token", re.compile(r"\b(setContentsMargins|setSpacing|setHorizontalSpacing|setVerticalSpacing)\(\s*[1-9]")),
    ("a literal row height; use a row token", re.compile(r"\bsetDefaultSectionSize\(\s*[1-9]")),
    ("a literal widget size; use a size token", re.compile(r"\b(setFixedWidth|setFixedHeight|setFixedSize|setMinimumWidth|setMaximumWidth|setMinimumHeight|setMaximumHeight|setMinimumSize|setMaximumSize)\(\s*[1-9]")),
    ("three dots in text; use the ellipsis character", re.compile(r'"[^"\n]*\.\.\.[^"\n]*"')),
]


def findings(name: str, text: str) -> list[str]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        code = line.split("//", 1)[0]
        if name not in COLOUR_FILES and COLOUR.search(code):
            out.append(f"{name}:{number}: a colour literal; use a token from theme.hpp")
        for reason, pattern in RULES:
            if pattern.search(code):
                out.append(f"{name}:{number}: {reason}")
    return out


def self_test() -> None:
    bad = [
        'view.setStyleSheet("color: red");',
        "QColor(255, 0, 0);",
        'QColor("#ff0000");',
        "painter.setPen(Qt::red);",
        "const auto c = 0xff0000_rgb;",
        "layout->setContentsMargins(4, 4, 4, 4);",
        "layout->setSpacing(6);",
        "view->verticalHeader()->setDefaultSectionSize(24);",
        "edit->setMaximumWidth(220);",
        'new QPushButton("Open...", this);',
    ]
    for line in bad:
        if not findings("example.cpp", line):
            raise SystemExit(f"check_gui_style: the rules miss: {line}")
    good = [
        "painter.setPen(ui::colors().text);",
        "layout->setContentsMargins(ui::flush_margins);",
        "label->setMinimumWidth(0);",
        'new QPushButton("Open…", this);',
        "// QColor(255, 0, 0) is only a comment.",
    ]
    for line in good:
        if found := findings("example.cpp", line):
            raise SystemExit(f"check_gui_style: wrongly flagged: {found[0]}")


def main() -> int:
    self_test()
    out = []
    files = sorted(GUI.glob("*.[ch]pp"))
    if not files:
        print(f"check_gui_style: no GUI sources under {GUI}", file=sys.stderr)
        return 1
    for path in files:
        out.extend(findings(path.name, path.read_text(encoding="utf-8")))
    if out:
        print("\n".join(out), file=sys.stderr)
        print(f"check_gui_style: {len(out)} finding(s). See docs/development/design-guide.md.", file=sys.stderr)
        return 1
    print(f"check_gui_style: {len(files)} GUI files follow the rules.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
