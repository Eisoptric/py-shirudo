"""Sign-in: a signed token, for staff on the back-office routes and for
customers on their own account.

Anyone can make a customer account; staff accounts are fixed. A token says
which of the two it is, and each kind of route accepts only its own.
"""

import hashlib
import hmac
import os
import secrets
import time

import jwt
from fastapi import Header, HTTPException

from .db import Customer, Session

SECRET = os.environ.get("SHOP_SECRET", "demo-only-secret-change-me-0123456789")
STAFF = {"alice": "correct horse", "bob": "battery staple"}  # demo accounts


def sign_in(user, password):
    if STAFF.get(user) != password:
        raise HTTPException(status_code=401, detail="wrong user or password")
    return _token(user, "staff")


def _token(subject, role):
    claims = {"sub": subject, "role": role, "exp": int(time.time()) + 3600}
    return jwt.encode(claims, SECRET, algorithm="HS256")


def _claims(authorization, role):
    token = authorization.removeprefix("Bearer ").strip()
    try:
        claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="sign in first") from None
    if claims.get("role") != role:
        raise HTTPException(status_code=403, detail=f"this needs a {role} account")
    return claims


def staff(authorization: str = Header(default="")):
    return _claims(authorization, "staff")["sub"]


# -- customers ----------------------------------------------------------------

def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()


def register(name, email, password):
    """Make a customer account. A guest who checked out before with this
    address gets a password for the record they already have."""
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="the password needs 8 characters")
    with Session() as s:
        customer = s.query(Customer).filter_by(email=email).first()
        if customer is not None and customer.password_hash:
            raise HTTPException(status_code=409, detail="there is an account for this address")
        if customer is None:
            customer = Customer(email=email)
        salt = secrets.token_hex(8)
        customer.name = name
        customer.password_hash = salt + "$" + _hash(password, salt)
        s.add(customer)
        s.commit()
        return customer.id


def customer_sign_in(email, password):
    with Session() as s:
        customer = s.query(Customer).filter_by(email=email).first()
    salt, _, stored = (customer.password_hash if customer else "").partition("$")
    if not stored or not hmac.compare_digest(stored, _hash(password, salt)):
        raise HTTPException(status_code=401, detail="wrong address or password")
    return _token(str(customer.id), "customer")


def customer(authorization: str = Header(default="")):
    """The signed-in customer's id."""
    return int(_claims(authorization, "customer")["sub"])
