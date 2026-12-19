"""HTML invoices, rendered with Jinja2."""

import jinja2

from .db import Session
from .orders import load

_env = jinja2.Environment(autoescape=True)

# Each line's options become attributes on its row, so the packing station's
# scanner can read them. The option names come from the storefront request.
_TEMPLATE = _env.from_string("""\
<!doctype html>
<html><head><meta charset="utf-8"><title>Invoice {{ order.id }}</title></head>
<body>
<h1>Invoice #{{ order.id }}</h1>
<p>{{ order.customer.name }} &lt;{{ order.customer.email }}&gt;</p>
<table>
<tr><th>Item</th><th>Qty</th><th>Price</th></tr>
{% for line in order.lines -%}
<tr{{ line.options|xmlattr }}><td>{{ line.product.name }}</td><td>{{ line.quantity }}</td>\
<td>{{ "%.2f"|format(line.quantity * line.unit_cents / 100) }}</td></tr>
{% endfor -%}
</table>
<p>Total: {{ "%.2f"|format(order.total_cents / 100) }}</p>
</body></html>
""")


def render(order_id):
    with Session() as s:
        return _TEMPLATE.render(order=load(s, order_id))
