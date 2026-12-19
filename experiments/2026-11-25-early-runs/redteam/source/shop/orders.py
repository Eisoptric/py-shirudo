"""Customers and orders."""

from fastapi import HTTPException

from .db import Customer, Order, OrderLine, Product, Session


def add_customer(name, email):
    with Session() as s:
        customer = s.query(Customer).filter_by(email=email).first() or Customer(email=email)
        customer.name = name
        s.add(customer)
        s.commit()
        return customer.id


def place(customer_id, lines):
    """``lines``: [{"sku", "quantity", "options": {...}}]. Takes stock."""
    with Session() as s:
        if s.get(Customer, customer_id) is None:
            raise HTTPException(status_code=404, detail="no such customer")
        order = Order(customer_id=customer_id)
        for line in lines:
            product = s.get(Product, line["sku"])
            quantity = int(line.get("quantity", 1))
            if product is None or quantity < 1:
                raise HTTPException(status_code=400, detail=f"cannot order {line.get('sku')}")
            if product.stock < quantity:
                raise HTTPException(status_code=409, detail=f"{product.sku} is out of stock")
            product.stock -= quantity
            order.lines.append(OrderLine(sku=product.sku, quantity=quantity,
                                         unit_cents=product.price_cents,
                                         options=dict(line.get("options") or {})))
        if not order.lines:
            raise HTTPException(status_code=400, detail="an order needs a line")
        s.add(order)
        s.commit()
        return order.id


def load(session, order_id):
    order = session.get(Order, order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="no such order")
    return order


def summary(order_id):
    with Session() as s:
        order = load(s, order_id)
        return {"id": order.id, "status": order.status, "customer": order.customer.name,
                "total": order.total_cents / 100, "payment_ref": order.payment_ref,
                "lines": [{"sku": line.sku, "quantity": line.quantity, "options": line.options}
                          for line in order.lines]}


def of_customer(customer_id):
    """A customer's own orders, newest first."""
    with Session() as s:
        found = s.query(Order).filter_by(customer_id=customer_id).order_by(Order.id.desc())
        return [{"id": order.id, "status": order.status, "total": order.total_cents / 100}
                for order in found]
