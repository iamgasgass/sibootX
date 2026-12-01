"""Cuts siboot X's art from the masters tools/icon/render.mjs made.

    node tools/icon/render.mjs build/icon
    python3 tools/icon/build_assets.py build/icon

Writes rootshell/assets/art: SibootLogo (216 px, siboot X's own icon: the
page's header, favicon and popups, and the README) and the tools' tiles
(128 px), each the dark tile, as the page is dark.
"""
import sys
from pathlib import Path
from PIL import Image

src = Path(sys.argv[1] if len(sys.argv) > 1 else "build/icon")
art = Path(__file__).resolve().parents[2] / "rootshell" / "assets" / "art"
SIZES = {"SibootLogo": 216, "AppsLogo": 128, "CertsLogo": 128, "DownloadsLogo": 128, "EntitlementsLogo": 128,
         "JITLogo": 128, "PairingLogo": 128, "SourcesLogo": 128}
for name, size in SIZES.items():
    im = Image.open(src / f"tool-{name}-dark.png").convert("RGBA")
    flat = Image.new("RGBA", im.size, (18, 4, 10, 255))
    flat.alpha_composite(im)
    flat.convert("RGB").resize((size, size), Image.LANCZOS).save(art / f"{name}.png", optimize=True)
    print("wrote", art / f"{name}.png")
