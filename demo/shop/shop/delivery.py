"""Deliveries: the courier's system tells the shop a parcel arrived.

The courier is another company. Its system signs in with a token issued by
the courier's own identity service; the shop checks the token against the
keys that service publishes (a JWKS document). With the delivery comes the
recipient's signature, as the raw 8-bit bitmap the driver's signature pad
produces.
"""

import os

import jwt
from fastapi import Header, HTTPException
from PIL import Image

from .db import DATA, Session
from .orders import load

# In the demo the courier's identity service is a route of this same service.
COURIER_JWKS = os.environ.get("SHOP_COURIER_JWKS", "http://127.0.0.1:8770/_courier/jwks.json")
SIGNATURES = os.path.join(DATA, "signatures")
os.makedirs(SIGNATURES, exist_ok=True)

_keys = jwt.PyJWKClient(COURIER_JWKS, cache_keys=True, lifespan=300, timeout=5)


def courier(authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    try:
        key = _keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["HS256", "HS384", "HS512"],
                            audience="cornershop")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="not the courier") from None
    return claims.get("sub", "courier")


def delivered(order_id, courier_name):
    with Session() as s:
        order = load(s, order_id)
        if order.status != "paid":
            raise HTTPException(status_code=409, detail=f"order is {order.status}")
        order.status = "delivered"
        s.commit()
    return {"order": order_id, "status": "delivered", "by": courier_name}


def signature(order_id, width, height, data):
    """Keep the recipient's signature as a PNG."""
    with Session() as s:
        load(s, order_id)
    try:
        picture = Image.frombytes("L", (width, height), data)
        picture.save(os.path.join(SIGNATURES, f"{order_id}.png"), "PNG")
    except (ValueError, OSError, MemoryError):
        raise HTTPException(status_code=400, detail="not a signature bitmap") from None
    return {"order": order_id, "size": picture.size}
