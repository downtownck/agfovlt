"""assets/agfo-vault.ico uretir (Pillow). Derleme icin gerekli degil; simge depoda hazir bulunur."""
import pathlib
import sys
from PIL import Image, ImageDraw

out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1] / 'assets' / 'agfo-vault.ico')
S = 256
img = Image.new('RGBA', (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle((8, 8, S - 8, S - 8), radius=52, fill=(23, 74, 150, 255))
# kilit govdesi ve halkasi
d.rounded_rectangle((70, 118, 186, 210), radius=18, fill=(255, 255, 255, 255))
d.arc((88, 52, 168, 150), start=180, end=360, fill=(255, 255, 255, 255), width=20)
d.line((98, 100, 98, 124), fill=(255, 255, 255, 255), width=20)
d.line((158, 100, 158, 124), fill=(255, 255, 255, 255), width=20)
d.ellipse((116, 140, 140, 164), fill=(23, 74, 150, 255))
d.rectangle((124, 156, 132, 186), fill=(23, 74, 150, 255))
out.parent.mkdir(parents=True, exist_ok=True)
img.save(out, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print(out)
