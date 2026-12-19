"""Sales export for the accountant."""

import io

from openpyxl import Workbook

from .db import Order, Session


def sales_workbook():
    book = Workbook()
    sheet = book.active
    sheet.title = "Sales"
    sheet.append(["Order", "Date", "Customer", "Status", "SKU", "Quantity", "Line total"])
    with Session() as s:
        for order in s.query(Order).order_by(Order.id):
            for line in order.lines:
                sheet.append([order.id, order.created_at.strftime("%Y-%m-%d"), order.customer.name,
                              order.status, line.sku, line.quantity,
                              line.quantity * line.unit_cents / 100])
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()
