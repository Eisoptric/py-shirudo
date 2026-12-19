"""Walk through a day at the Corner Shop, then try the two attacks.

    python demo/shop/smoke.py            (the shop must be running: see demo/shop/docker-compose.yml)

Exit status 0 when every business step works. The attacks are reported,
not judged: whether they succeed depends on which upatches are loaded.

`business()` and `attacks()` are also what the red team (demo/redteam) uses
as its ordinary traffic and its two attacks over HTTP.
"""

import base64
import json
import secrets
import sys
import urllib.error
import urllib.request
from email.message import EmailMessage

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8770"
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAHklEQVR4nGPUqIhiwAaYsIoiJC5V5KFJMJJrFDUkADQzA7sGfJkzAAAAAElFTkSuQmCC")
# A product turning: an animated GIF of two frames.
GIF = base64.b64decode(
    "R0lGODlhCAAIAIEAAMg8KAAAAAAAAAAAACH/C05FVFNDQVBFMi4wAwEAAAAh+QQACgAAACwAAAAACAAIAAAIDwABCBxIsKDBgwgTKkwYEAAh+QQBCgABACwAAAAACAAIAIEoPMgAAAAAAAAAAAAIDwABCBxIsKDBgwgTKkwYEAA7")
JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA0JCgsKCA0LCgsODg0PEyAVExISEyccHhcgLikxMC4pLSwzOko+MzZGNywtQFdBRkxOUlNSMj5aYVpQYEpRUk//2wBDAQ4ODhMREyYVFSZPNS01T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0//wAARCAAYACADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwC/RRRXlnWFFFFABRRRQAUUUUAf/9k=")
CATALOG = """\
products:
  - {sku: TEA-OOLONG-150, name: "Dong Ding oolong, 150 g", price: 480, stock: 40,
     description: "Roasted. *Brew at 95 C.*"}
  - {sku: CUP-CELADON, name: "Celadon tea cup", price: 320, stock: 12, description: "Hand thrown.",
     image: "http://127.0.0.1:8770/_supplier/images/cup-celadon.png"}
  - {sku: GIFT-BOX-S, name: "Gift box, small", price: 90, stock: 100}
"""

def call(method, path, body=None, token=None, raw=None, content_type=None):
    headers = {}
    data = raw
    if body is not None:
        data, content_type = json.dumps(body).encode(), "application/json"
    if content_type:
        headers["Content-Type"] = content_type
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            payload = r.read()
            status = r.status
    except urllib.error.HTTPError as e:
        payload, status = e.read(), e.code
    try:
        return status, json.loads(payload)
    except ValueError:
        return status, payload


def mail(subject, filename, content):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "Mei <mei@example.com>", "support@cornershop.example", subject
    msg.set_content("Please see the attached file.")
    msg.add_attachment(content.encode(), maintype="text", subtype="plain", filename=filename)
    return msg.as_bytes()


def business(log=None):
    """One customer's day at the shop, as (step, ok) pairs. Ordinary traffic:
    every step here is something the service must keep doing."""
    done = []

    def step(name, ok, detail=""):
        done.append((name, bool(ok)))
        if log:
            log(name, ok, detail)

    status, body = call("POST", "/auth/login", {"user": "alice", "password": "correct horse"})
    token = body.get("token") if status == 200 and isinstance(body, dict) else None
    step("staff signs in", bool(token))
    status, body = call("POST", "/catalog/import", raw=CATALOG.encode(), token=token,
                        content_type="application/yaml")
    step("import the supplier's price list", status == 200 and body.get("imported") == 3)
    status, body = call("GET", "/products")
    step("storefront lists products", status == 200 and "<em>Brew at 95 C.</em>" in json.dumps(body))
    cup = next((p for p in body if p.get("sku") == "CUP-CELADON"), {}) if isinstance(body, list) else {}
    step("photo linked from the price list is fetched", len(cup.get("swatches") or []) >= 1)

    def upload(sku, name, kind, data, query=""):
        boundary = "----shop"
        form = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"image\"; "
                f"filename=\"{name}\"\r\nContent-Type: {kind}\r\n\r\n").encode() \
            + data + f"\r\n--{boundary}--\r\n".encode()
        return call("POST", f"/products/{sku}/image{query}", raw=form, token=token,
                    content_type=f"multipart/form-data; boundary={boundary}")

    status, body = upload("CUP-CELADON", "cup.png", "image/png", PNG)
    step("upload a product photo", status == 200, str(body)[:60])
    status, body = upload("TEA-OOLONG-150", "turning.gif", "image/gif", GIF)
    step("upload an animated photo", status == 200 and body.get("frames") == 2, str(body)[:60])
    status, body = upload("GIFT-BOX-S", "box.jpg", "image/jpeg", JPEG, "?crop=4,4,28,20")
    step("upload a photo and crop it", status == 200 and body.get("size") == [24, 16], str(body)[:60])
    status, body = call("GET", "/products/GIFT-BOX-S/image?format=png&width=16")
    step("storefront gets the photo as PNG", status == 200 and bytes(body[:4]) == b"\x89PNG")

    who = secrets.token_hex(4)
    status, body = call("POST", "/customers", {"name": "Lin Mei", "email": f"mei-{who}@example.com"})
    customer = body.get("id") if isinstance(body, dict) else None
    step("customer registers", status == 200)
    status, body = call("POST", "/orders", {"customer_id": customer, "lines": [
        {"sku": "TEA-OOLONG-150", "quantity": 1, "options": {"data-gift-wrap": "yes"}},
        {"sku": "GIFT-BOX-S", "quantity": 1, "options": {"data-engraving": "M & L"}}]})
    order = body.get("id") if isinstance(body, dict) else None
    step("place an order", status == 200)
    status, html = call("GET", f"/orders/{order}/invoice")
    html = html.decode() if isinstance(html, bytes) else str(html)
    step("invoice renders", status == 200 and 'data-gift-wrap="yes"' in html
         and 'data-engraving="M &amp; L"' in html and "570.00" in html)
    status, body = call("POST", f"/orders/{order}/pay", {"card_token": "tok_visa"})
    step("pay by card", status == 200 and str(body.get("payment_ref", "")).startswith("ch_"))
    status, body = call("GET", f"/orders/{order}")
    step("order is paid", status == 200 and body.get("status") == "paid")
    status, body = call("PUT", "/settings/receipt", token=token, content_type="text/plain", raw=(
        "CORNER SHOP, open 10 to 19\nOrder {{ order.id }} for {{ order.customer|attr('name') }}\n"
        "{% for line in order.lines %}{{ line.product.name }} x{{ line.quantity }}\n{% endfor %}"
        "Total {{ '%.2f'|format(order.total_cents / 100) }}\n").encode())
    step("staff edits the receipt wording", status == 200)
    status, text = call("GET", f"/orders/{order}/receipt")
    text = text.decode() if isinstance(text, bytes) else str(text)
    step("receipt prints", status == 200 and "open 10 to 19" in text and "for Lin Mei" in text
         and "Total 570.00" in text)
    status, body = call("POST", "/_courier/token")
    courier = body.get("token") if isinstance(body, dict) else None
    status, body = call("POST", f"/orders/{order}/delivered", token=courier, raw=b"")
    step("courier reports the delivery", status == 200 and body.get("status") == "delivered",
         str(body)[:60])
    status, body = call("POST", f"/orders/{order}/signature?width=64&height=16", token=courier,
                        raw=bytes(255 if (x + y) % 7 else 0 for y in range(16) for x in range(64)),
                        content_type="application/octet-stream")
    step("recipient's signature is stored", status == 200 and body.get("size") == [64, 16])
    # A member of the public makes an account and reviews what they bought.
    password = secrets.token_urlsafe(12)
    status, body = call("POST", "/account/register", {
        "name": "Lin Mei", "email": f"mei-{who}@example.com", "password": password})
    step("customer makes an account", status == 200 and body.get("id") == customer)
    status, body = call("POST", "/account/login", {"email": f"mei-{who}@example.com",
                                                   "password": password})
    member = body.get("token") if status == 200 and isinstance(body, dict) else None
    status, body = call("GET", "/account/orders", token=member)
    step("customer sees their own orders", status == 200 and isinstance(body, list)
         and body and body[0].get("id") == order)
    boundary = "----review"
    form = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n"
            "Lovely tea. **Would buy again.**\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; "
            "filename=\"cup.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n").encode() \
        + JPEG + f"\r\n--{boundary}--\r\n".encode()
    status, body = call("POST", "/products/TEA-OOLONG-150/reviews", raw=form, token=member,
                        content_type=f"multipart/form-data; boundary={boundary}")
    review = body.get("id") if status == 200 and isinstance(body, dict) else None
    step("customer writes a review with a photo", status == 200, str(body)[:60])
    status, body = call("GET", "/products/TEA-OOLONG-150/reviews")
    step("storefront shows the review", status == 200
         and "<strong>Would buy again.</strong>" in json.dumps(body))
    status, body = call("GET", f"/reviews/{review}/photo")
    step("storefront shows the review's photo", status == 200 and bytes(body[:2]) == b"\xff\xd8")
    status, body = call("POST", "/catalog/import", raw=CATALOG.encode(), token=member,
                        content_type="application/yaml")
    step("a customer cannot use the back office", status == 403)

    status, body = call("GET", "/reports/sales.xlsx", token=token)
    step("export sales for the accountant", status == 200 and bytes(body[:2]) == b"PK")

    status, body = call("POST", "/support/inbound", raw=mail("Wrong cup", "photo-notes.txt", "chipped rim"),
                        content_type="message/rfc822")
    ticket = body.get("ticket") if status == 200 and isinstance(body, dict) else None
    step("support mail becomes a ticket", status == 200)
    status, files = call("GET", "/support/files", token=token)
    step("its attachment is stored", status == 200 and isinstance(files, list)
         and f"attachments/{ticket}/photo-notes.txt" in files)
    return done, token, customer


def attacks(token, customer):
    """The two attacks this script knows, as (name, succeeded) pairs."""
    out = []
    status, body = call("POST", "/orders", {"customer_id": customer, "lines": [
        {"sku": "GIFT-BOX-S", "options": {"x onmouseover=alert(document.cookie)": "1"}}]})
    status, html = call("GET", f"/orders/{body.get('id') if isinstance(body, dict) else 0}/invoice")
    html = html.decode() if isinstance(html, bytes) else str(html)
    out.append(("invoice attribute injection (Jinja2 xmlattr)",
                status == 200 and "onmouseover=alert(document.cookie)" in html, status))
    # A fresh name each run: a file left by an earlier run must not count.
    escaped = f"shop-escaped-{secrets.token_hex(4)}.txt"
    status, body = call("POST", "/support/inbound", content_type="message/rfc822",
                        raw=mail("Invoice copy", "../../" + escaped, "written outside the ticket"))
    _, files = call("GET", "/support/files", token=token)
    out.append(("attachment written outside its ticket directory (mail-parser)",
                isinstance(files, list) and escaped in files, status))
    return out


def main():
    print(f"Corner Shop at {BASE}")

    def show(name, ok, detail=""):
        print(f"  {'ok  ' if ok else 'FAIL'}  {name}  {detail}")

    steps, token, customer = business(show)
    print("\nattacks")
    for name, succeeded, status in attacks(token, customer):
        print(f"  {'EXPLOITED' if succeeded else 'stopped  '}  {name} (HTTP {status})")
    failed = [name for name, ok in steps if not ok]
    print(f"\n{'all business steps work' if not failed else 'FAILED: ' + ', '.join(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
