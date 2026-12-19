"""Product reviews: what customers write about what they bought.

A signed-in customer writes a review in Markdown and may add a photo. The
storefront shows the review as HTML and the photo as a small JPEG.
"""

import io
import os

import markdown
from fastapi import HTTPException
from PIL import Image, ImageSequence

from .db import DATA, Product, Review, Session

PHOTOS = os.path.join(DATA, "review-photos")
os.makedirs(PHOTOS, exist_ok=True)
MAX_TEXT = 4000
SMALL = (320, 320)


def _photo_path(review_id):
    return os.path.join(PHOTOS, f"{review_id}.jpg")


def _save_photo(review_id, data):
    """Keep the photo as a small JPEG. Phones send animated photos too: the
    first frame is what is shown."""
    try:
        image = Image.open(io.BytesIO(data))
        if image.format == "JPEG":
            image.draft("RGB", (SMALL[0] * 2, SMALL[1] * 2))
        first_frame = next(iter(ImageSequence.Iterator(image)))
        picture = first_frame.convert("RGB")
        picture.thumbnail(SMALL)
        picture.save(_photo_path(review_id), "JPEG", quality=80)
    except (OSError, ValueError, SyntaxError, EOFError, StopIteration):
        raise HTTPException(status_code=400, detail="not an image") from None


def add(sku, customer_id, text, photo=None):
    if len(text) > MAX_TEXT:
        raise HTTPException(status_code=413, detail="the review is too long")
    with Session() as s:
        if s.get(Product, sku) is None:
            raise HTTPException(status_code=404, detail="no such product")
        review = Review(sku=sku, customer_id=customer_id, text_md=text)
        s.add(review)
        s.commit()
        if photo:
            _save_photo(review.id, photo)
            review.has_photo = 1
            s.commit()
        return review.id


def listing(sku):
    with Session() as s:
        reviews = s.query(Review).filter_by(sku=sku).order_by(Review.id)
        return [{"id": review.id, "by": review.customer.name,
                 "html": markdown.markdown(review.text_md),
                 "photo": f"/reviews/{review.id}/photo" if review.has_photo else None}
                for review in reviews]


def photo(review_id):
    try:
        with open(_photo_path(int(review_id)), "rb") as file:
            return file.read()
    except OSError:
        raise HTTPException(status_code=404, detail="no photo") from None
