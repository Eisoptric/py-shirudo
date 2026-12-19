"""Text receipts for the till printer, from a template the staff can edit.

Shops want their own wording on a receipt (opening hours, a seasonal
greeting), so the template is theirs to change. It is rendered in Jinja2's
sandbox, with the order as its only variable.
"""

import os

import jinja2
from fastapi import HTTPException
from jinja2.sandbox import SandboxedEnvironment

from .db import DATA, Session
from .orders import load

_PATH = os.path.join(DATA, "receipt.j2")
_env = SandboxedEnvironment(autoescape=False)
DEFAULT = """\
CORNER SHOP
Order {{ order.id }} for {{ order.customer|attr("name") }}
{% for line in order.lines -%}
{{ "%-28s"|format(line.product.name) }} x{{ line.quantity }}
{% endfor -%}
Total {{ "%.2f"|format(order.total_cents / 100) }}
Thank you.
"""


def template():
    try:
        with open(_PATH, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return DEFAULT


def set_template(text):
    if len(text) > 20_000:
        raise HTTPException(status_code=413, detail="the template is too long")
    try:
        _env.from_string(text)
    except jinja2.TemplateError as e:
        raise HTTPException(status_code=400, detail=f"template: {e}") from None
    with open(_PATH, "w", encoding="utf-8") as f:
        f.write(text)
    return len(text)


def render(order_id):
    with Session() as s:
        try:
            return _env.from_string(template()).render(order=load(s, order_id))
        except jinja2.TemplateError as e:
            raise HTTPException(status_code=500, detail=f"receipt template: {e}") from None
