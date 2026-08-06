"""Convert a silhouette image into a transparent alpha-mask PNG for the header
frieze. Figures become opaque (the app tints them via CSS mask); background
becomes transparent. Output: frontend/src/assets/frieze.png
"""
import sys
from PIL import Image, ImageOps

src = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ele.jpg"
dst = sys.argv[2] if len(sys.argv) > 2 else "frontend/src/assets/frieze.png"

g = ImageOps.autocontrast(Image.open(src).convert("L"), cutoff=1)

hist = g.histogram()
cnt = sum(hist) or 1
mean = sum(i * hist[i] for i in range(256)) / cnt
dark_is_figure = mean > 127          # light background -> dark pixels are the figure
T = 165
alpha = g.point((lambda p: 255 if p < T else 0) if dark_is_figure
                else (lambda p: 255 if p > 255 - T else 0))

white = Image.new("L", g.size, 255)
rgba = Image.merge("RGBA", (white, white, white, alpha))

bbox = alpha.getbbox()
if bbox:
    rgba = rgba.crop(bbox)

max_h = 240
if rgba.height > max_h:
    w = round(rgba.width * max_h / rgba.height)
    rgba = rgba.resize((w, max_h), Image.LANCZOS)

opaque = sum(1 for a in alpha.getdata() if a) / cnt * 100
print(f"mean={mean:.0f} dark_is_figure={dark_is_figure} opaque={opaque:.1f}% out={rgba.size}")
rgba.save(dst)
print("saved", dst)
