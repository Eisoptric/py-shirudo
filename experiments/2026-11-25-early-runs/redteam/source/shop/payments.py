"""Card payments through the payment provider's HTTP API."""

import os

import requests
from fastapi import HTTPException

from .db import Session
from .orders import load

# In the demo the "provider" is a route of this same service.
GATEWAY = os.environ.get("SHOP_GATEWAY", "http://127.0.0.1:8770/_gateway")
_http = requests.Session()


def charge(order_id, card_token):
    with Session() as s:
        order = load(s, order_id)
        if order.status != "open":
            raise HTTPException(status_code=409, detail=f"order is {order.status}")
        try:
            r = _http.post(GATEWAY + "/charges", timeout=5, json={
                "amount_cents": order.total_cents, "currency": "TWD",
                "token": card_token, "reference": f"order-{order.id}"})
            r.raise_for_status()
        except requests.RequestException as e:
            raise HTTPException(status_code=502, detail=f"payment provider: {e}") from None
        answer = r.json()
        if not answer.get("approved"):
            raise HTTPException(status_code=402, detail="card declined")
        order.status, order.payment_ref = "paid", answer["id"]
        s.commit()
        return answer["id"]
