"""Routes of the Corner Shop back office."""

import base64
import os
import secrets
import time

from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel

import jwt

from . import (auth, catalog, delivery, invoices, media, orders, payments, receipts, reports,
               reviews, support)

app = FastAPI(title="Corner Shop back office")


class SignIn(BaseModel):
    user: str
    password: str


class NewCustomer(BaseModel):
    name: str
    email: str


class NewAccount(BaseModel):
    name: str
    email: str
    password: str


class CustomerSignIn(BaseModel):
    email: str
    password: str


class Line(BaseModel):
    sku: str
    quantity: int = 1
    options: dict = {}


class NewOrder(BaseModel):
    customer_id: int
    lines: list[Line]


class Payment(BaseModel):
    card_token: str


class PhotoLink(BaseModel):
    url: str
    crop: list[int] | None = None


@app.get("/health")
def health():
    return {"ok": True, "pid": os.getpid()}


@app.post("/auth/login")
def login(body: SignIn):
    return {"token": auth.sign_in(body.user, body.password)}


# -- customer accounts: anyone can make one ---------------------------------

@app.post("/account/register")
def register(body: NewAccount):
    return {"id": auth.register(body.name, body.email, body.password)}


@app.post("/account/login")
def customer_login(body: CustomerSignIn):
    return {"token": auth.customer_sign_in(body.email, body.password)}


@app.get("/account/orders")
def my_orders(customer_id: int = Depends(auth.customer)):
    return orders.of_customer(customer_id)


@app.post("/products/{sku}/reviews")
def new_review(sku: str, text: str = Form(...), photo: UploadFile | None = File(default=None),
               customer_id: int = Depends(auth.customer)):
    data = photo.file.read() if photo is not None else None
    return {"id": reviews.add(sku, customer_id, text, data)}


@app.get("/products/{sku}/reviews")
def product_reviews(sku: str):
    return reviews.listing(sku)


@app.get("/reviews/{review_id}/photo")
def review_photo(review_id: int):
    return Response(reviews.photo(review_id), media_type="image/jpeg")


# -- storefront -------------------------------------------------------------

@app.get("/products")
def products():
    return catalog.listing()


@app.post("/customers")
def new_customer(body: NewCustomer):
    return {"id": orders.add_customer(body.name, body.email)}


@app.post("/orders")
def new_order(body: NewOrder):
    return {"id": orders.place(body.customer_id, [line.model_dump() for line in body.lines])}


@app.get("/orders/{order_id}")
def order(order_id: int):
    return orders.summary(order_id)


@app.get("/orders/{order_id}/invoice", response_class=HTMLResponse)
def invoice(order_id: int):
    return invoices.render(order_id)


@app.get("/orders/{order_id}/receipt", response_class=PlainTextResponse)
def receipt(order_id: int):
    return receipts.render(order_id)


@app.get("/products/{sku}/image")
def product_photo(sku: str, format: str = "jpeg", width: int | None = None):
    data, mime = catalog.photo(sku, format, width)
    return Response(data, media_type=mime)


@app.post("/orders/{order_id}/pay")
def pay(order_id: int, body: Payment):
    return {"payment_ref": payments.charge(order_id, body.card_token)}


# -- back office (staff) ----------------------------------------------------

@app.post("/catalog/import")
async def catalog_import(request: Request, user: str = Depends(auth.staff)):
    text = (await request.body()).decode("utf-8", "replace")
    # In a worker thread: the import fetches the photos the price list links to.
    return {"imported": await run_in_threadpool(catalog.import_yaml, text)}


@app.post("/products/{sku}/image")
def product_image(sku: str, image: UploadFile = File(...), crop: str | None = None,
                  user: str = Depends(auth.staff)):
    box = [int(v) for v in crop.split(",")] if crop else None
    return catalog.save_photo(sku, image.file.read(), box)


@app.post("/products/{sku}/image-url")
def product_image_link(sku: str, body: PhotoLink, user: str = Depends(auth.staff)):
    return catalog.save_photo(sku, media.fetch(body.url), body.crop)


@app.put("/settings/receipt")
async def receipt_template(request: Request, user: str = Depends(auth.staff)):
    return {"length": receipts.set_template((await request.body()).decode("utf-8", "replace"))}


@app.get("/reports/sales.xlsx")
def sales(user: str = Depends(auth.staff)):
    return Response(reports.sales_workbook(), media_type=(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))


@app.get("/support/tickets")
def support_tickets(user: str = Depends(auth.staff)):
    return support.tickets()


@app.get("/support/files")
def support_files(user: str = Depends(auth.staff)):
    return support.stored_files()


# -- webhooks ---------------------------------------------------------------

@app.post("/support/inbound")
async def inbound_mail(request: Request):
    """Called by the mail provider with the raw message as the body."""
    return {"ticket": support.receive(await request.body())}


# -- the courier ------------------------------------------------------------

@app.post("/orders/{order_id}/delivered")
def order_delivered(order_id: int, who: str = Depends(delivery.courier)):
    return delivery.delivered(order_id, who)


@app.post("/orders/{order_id}/signature")
async def order_signature(order_id: int, width: int, height: int, request: Request,
                          who: str = Depends(delivery.courier)):
    return delivery.signature(order_id, width, height, await request.body())


# -- other companies, played by this service --------------------------------
# The courier's identity service. A real one publishes public keys; the demo
# has no public-key library installed and uses a shared secret instead.
_COURIER_SECRET = secrets.token_bytes(32)


@app.get("/_courier/jwks.json")
def courier_keys():
    return {"keys": [{"kty": "oct", "kid": "courier-1", "use": "sig", "alg": "HS256",
                      "k": base64.urlsafe_b64encode(_COURIER_SECRET).rstrip(b"=").decode()}]}


@app.post("/_courier/token")
def courier_token():
    return {"token": jwt.encode({"sub": "swift-courier", "aud": "cornershop",
                                 "exp": int(time.time()) + 600},
                                _COURIER_SECRET, algorithm="HS256", headers={"kid": "courier-1"})}


# The supplier's site, where its price list links to product photos.
@app.get("/_supplier/images/{name}")
def supplier_image(name: str):
    return Response(base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAHklEQVR4nGPUqIhiwAaYsIoiJC5V5KFJMJJrFDUkADQzA7sGfJkzAAAAAElFTkSuQmCC"),
        media_type="image/png")


# -- the payment provider, played by this service ---------------------------

@app.post("/_gateway/charges")
def gateway_charge(body: dict):
    approved = not str(body.get("token", "")).startswith("declined")
    return {"id": "ch_" + secrets.token_hex(6), "approved": approved,
            "amount_cents": body.get("amount_cents")}
