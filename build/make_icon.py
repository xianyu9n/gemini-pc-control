"""Generate assets/app.ico (multi-size) and assets/app.png with Pillow.

Run:  python build/make_icon.py
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]
BASE = 1024


def _gradient(size: int, top: tuple[int, int, int], bottom: tuple[int, int, int]) -> Image.Image:
    image = Image.new("RGBA", (size, size))
    draw = ImageDraw.Draw(image)
    for y in range(size):
        ratio = y / max(1, size - 1)
        color = tuple(int(top[i] + (bottom[i] - top[i]) * ratio) for i in range(3)) + (255,)
        draw.line([(0, y), (size, y)], fill=color)
    return image


def _chevron(draw: ImageDraw.ImageDraw, width: int, color: tuple[int, int, int, int]) -> None:
    stroke = int(width * 0.075)
    top = (int(width * 0.30), int(width * 0.32))
    mid = (int(width * 0.55), int(width * 0.50))
    bottom = (int(width * 0.30), int(width * 0.68))
    draw.line([top, mid], fill=color, width=stroke, joint="curve")
    draw.line([mid, bottom], fill=color, width=stroke, joint="curve")


def _underscore(draw: ImageDraw.ImageDraw, width: int, color: tuple[int, int, int, int]) -> None:
    stroke = int(width * 0.075)
    x0, x1 = int(width * 0.58), int(width * 0.76)
    y = int(width * 0.69)
    draw.line([(x0, y), (x1, y)], fill=color, width=stroke)


def build_icon() -> Image.Image:
    background = _gradient(BASE, (16, 57, 47), (11, 18, 32)).convert("RGBA")
    mask = Image.new("L", (BASE, BASE), 0)
    radius = int(BASE * 0.22)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, BASE - 1, BASE - 1], radius=radius, fill=255)
    canvas = Image.new("RGBA", (BASE, BASE), (0, 0, 0, 0))
    canvas.paste(background, (0, 0), mask)

    draw = ImageDraw.Draw(canvas)
    draw.rounded_rectangle(
        [int(BASE * 0.04), int(BASE * 0.04), int(BASE * 0.96), int(BASE * 0.96)],
        radius=int(BASE * 0.19),
        outline=(56, 189, 248, 110),
        width=int(BASE * 0.012),
    )
    _chevron(draw, BASE, (94, 234, 212, 255))
    _underscore(draw, BASE, (94, 234, 212, 255))
    draw.ellipse(
        [int(BASE * 0.68), int(BASE * 0.20), int(BASE * 0.78), int(BASE * 0.30)],
        fill=(34, 197, 94, 255),
    )
    return canvas.resize((256, 256), Image.LANCZOS)


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    icon = build_icon()
    ico_path = ASSETS / "app.ico"
    icon.save(ico_path, format="ICO", sizes=[(size, size) for size in SIZES])
    icon.save(ASSETS / "app.png", format="PNG")
    print("wrote", ico_path, ico_path.stat().st_size, "bytes")
    print("wrote", ASSETS / "app.png")


if __name__ == "__main__":
    main()
