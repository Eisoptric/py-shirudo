"""The product catalog: a YAML import, Markdown descriptions, product photos.

A photo arrives as an upload or as a link in the supplier's price list. The
shop keeps a watermarked thumbnail, a strip of frames for animated photos
(a product turning), and the photo's dominant colours for the storefront's
swatches. The storefront asks for the thumbnail in the format it wants.
"""

import io
import json
import os

import markdown
import yaml
from fastapi import HTTPException
from PIL import Image, ImageSequence

from . import media
from .db import DATA, Product, Session

IMAGES = os.path.join(DATA, "images")
os.makedirs(IMAGES, exist_ok=True)


def import_yaml(text):
    """Upsert products from the supplier's price list."""
    try:
        doc = yaml.safe_load(text)
        rows = doc["products"]
    except (yaml.YAMLError, KeyError, TypeError):
        raise HTTPException(status_code=400, detail="not a price list") from None
    with Session() as s:
        for row in rows:
            product = s.get(Product, row["sku"]) or Product(sku=row["sku"])
            product.name = row["name"]
            product.description_md = row.get("description", "")
            product.price_cents = round(float(row["price"]) * 100)
            product.stock = int(row.get("stock", 0))
            s.add(product)
        s.commit()
    # A price list may link to each product's photo on the supplier's site.
    for row in rows:
        if row.get("image"):
            save_photo(row["sku"], media.fetch(row["image"]))
    return len(rows)


def listing():
    with Session() as s:
        return [{"sku": p.sku, "name": p.name, "price": p.price_cents / 100, "stock": p.stock,
                 "description_html": markdown.markdown(p.description_md),
                 "swatches": _swatches(p.sku)}
                for p in s.query(Product).order_by(Product.sku)]


THUMB = (256, 256)
# The shop's mark in the corner of every thumbnail: a small translucent square.
_MARK = Image.new("RGBA", (16, 16), (255, 255, 255, 96))


def _swatches(sku):
    try:
        with open(os.path.join(IMAGES, f"{sku}.json"), encoding="utf-8") as f:
            return json.load(f)["swatches"]
    except (OSError, ValueError, KeyError):
        return []


def save_photo(sku, data, crop=None):
    """Store a product photo. ``crop`` is (left, top, right, bottom) in the
    photo's own pixels, from the staff's crop tool."""
    with Session() as s:
        if s.get(Product, sku) is None:
            raise HTTPException(status_code=404, detail="no such product")
    try:
        image = Image.open(io.BytesIO(data))
        if image.format == "JPEG":
            image.draft("RGB", (THUMB[0] * 2, THUMB[1] * 2))   # decode large photos at reduced size
        frames = getattr(image, "n_frames", 1)
        if frames > 1:
            # An animated photo (the product turning): keep a strip of its first frames.
            strip = Image.new("RGB", (64 * min(frames, 8), 64), "white")
            for n, frame in enumerate(ImageSequence.Iterator(image)):
                if n == 8:
                    break
                tile = frame.convert("RGB")
                tile.thumbnail((64, 64))
                strip.paste(tile, (64 * n, 0))
            strip.save(os.path.join(IMAGES, f"{sku}-strip.jpg"), "JPEG")
            image.seek(0)
        picture = image.convert("RGB")
        if crop:
            left, top, right, bottom = (int(v) for v in crop)
            picture = picture.transform((right - left, bottom - top), Image.EXTENT,
                                        (left, top, right, bottom))
        picture.thumbnail(THUMB)
        palette = picture.quantize(colors=5).getpalette()[:15]
        swatches = ["#%02x%02x%02x" % tuple(palette[i:i + 3]) for i in range(0, len(palette), 3)]
        picture.paste(_MARK, (max(0, picture.width - 18), max(0, picture.height - 18)), _MARK)
        picture.save(os.path.join(IMAGES, f"{sku}.jpg"), "JPEG", quality=85,
                     icc_profile=image.info.get("icc_profile"))
        with open(os.path.join(IMAGES, f"{sku}.json"), "w", encoding="utf-8") as f:
            json.dump({"swatches": swatches, "frames": frames}, f)
    except (OSError, ValueError, SyntaxError, EOFError):
        raise HTTPException(status_code=400, detail="not an image") from None
    return {"size": picture.size, "frames": frames, "swatches": swatches}


def photo(sku, fmt="jpeg", width=None):
    """The stored thumbnail in the format the storefront asks for."""
    try:
        picture = Image.open(os.path.join(IMAGES, f"{os.path.basename(sku)}.jpg"))
    except OSError:
        raise HTTPException(status_code=404, detail="no photo") from None
    if width:
        picture.thumbnail((int(width), int(width)))
    out = io.BytesIO()
    try:
        picture.save(out, format=fmt)
    except (KeyError, OSError, ValueError):
        raise HTTPException(status_code=400, detail="cannot write that format") from None
    return out.getvalue(), Image.MIME.get(fmt.upper(), "application/octet-stream")
