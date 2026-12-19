"""Capture README screenshots of the web workbench.

Uses Qt WebEngine (Chromium) so no browser download is needed:

    pip install PyQt6 PyQt6-WebEngine
    binarylens demo --out /tmp/bl-demo
    binarylens -w /tmp/bl-demo/workspace serve &
    QTWEBENGINE_CHROMIUM_FLAGS="--no-sandbox --disable-gpu" xvfb-run -a python scripts/screenshots.py

Pages and file names are listed in SHOTS below. Only the local workbench is opened.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PyQt6.QtCore import QSize, QTimer, QUrl
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import QApplication

BASE = "http://127.0.0.1:8765"
OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
SHOTS = [
    ("/", "01-home.png", 760),
    ("/analyses/13?tab=overview", "02-overview.png", 900),
    ("/analyses/13?tab=findings", "03-findings.png", 1100),
    ("/analyses/6?tab=components", "04-components-advisories.png", 860),
    ("/analyses/5?tab=hardening", "05-hardening.png", 860),
    ("/compare?a=1&b=13", "06-compare.png", 1200),
    ("/analyses/13?tab=hex&offset=10208&length=256", "07-hex.png", 620),
    ("/analyses/13?tab=entropy", "08-entropy.png", 760),
]


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    app = QApplication(sys.argv)
    view = QWebEngineView()
    queue = list(SHOTS)

    def next_shot() -> None:
        if not queue:
            app.quit()
            return
        path, name, height = queue[0]
        view.resize(QSize(1280, height))
        view.load(QUrl(BASE + path))

    def loaded(ok: bool) -> None:
        path, name, height = queue.pop(0)
        if not ok:
            print(f"failed to load {path}", file=sys.stderr)

        def grab() -> None:
            view.grab().save(str(OUT / name))
            print(f"wrote {OUT / name}")
            next_shot()

        QTimer.singleShot(600, grab)

    view.loadFinished.connect(loaded)
    view.show()
    next_shot()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
