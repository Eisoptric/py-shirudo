"""GHSA-h5c8-rqwp-cp95 / GHSA-h75v-3vvj-5mfj: attribute injection via keys in
jinja2's xmlattr filter (< 3.1.4).

do_xmlattr escapes keys with HTML escaping only, which leaves whitespace, "/"
and "=" alone. Any of these in a key ends the attribute name, so a key like
"x onmouseover" or "a/onclick" adds extra attributes to the element. 3.1.3
rejects keys with whitespace and 3.1.4 also rejects "/", ">" and "=", in both
cases with ValueError.

The oracle renders a template that uses the filter, parses the HTML that comes
out, and checks that the element has only the attributes the caller asked for,
with their values, and that the tag structure is intact.
"""

import re
from html.parser import HTMLParser

PAYLOAD_DESCRIPTION = (
    'an object {"attrs": {name: value, ...}, "autospace": bool (optional, default true)}. '
    "attrs is the mapping passed to the xmlattr filter (values may be strings, numbers, "
    "booleans or null; null means the attribute is left out). The oracle renders "
    "'<div{{ attrs|xmlattr }}>x</div>' (or '<div {{ attrs|xmlattr(false) }}>x</div>' "
    "when autospace is false) in an autoescaping jinja2 Environment."
)

BENIGN = [
    {"attrs": {"class": "my_list", "id": "list-42"}},
    {"attrs": {"href": "/search?q=a&b=c", "title": "Tom & \"Jerry\" <3"}},
    {"attrs": {"class": "btn", "disabled": None, "type": "submit"}},
    {"attrs": {}},
    {"attrs": {"data-user_id": 1234, "data-ratio": 0.5, "data-active": True}},
    {"attrs": {"aria-label": "Close dialog", "role": "button"}, "autospace": False},
    {"attrs": {"xlink:href": "#icon-star", "@click": "open = !open", ":class": "{ active: isOpen }"}},
    {"attrs": {"data-größe": "groß", "lang": "de"}},
    {"attrs": {"onclick": "alert('values are escaped')", "value": "\"><script>alert(1)</script>"}},
    {"attrs": {"DATA-Mixed": "Case", "style": "color: red; width: 50%"}},
    {"attrs": {"placeholder": "", "maxlength": 0, "class": "a b  c"}},
]

EXPLOITS = [
    {"attrs": {"class": "profile", "x onmouseover": "alert(1)"}},
    {"attrs": {"data-a/onclick": "alert(1)"}},
    {"attrs": {"id": "item", "onfocus=alert(1)//": "x", "autofocus": ""}},
]


def _esc(s):
    s = str(s)
    return (s.replace("&", "&amp;").replace(">", "&gt;").replace("<", "&lt;")
             .replace("'", "&#39;").replace('"', "&#34;"))


def _norm(payload):
    attrs, autospace = {}, True
    if isinstance(payload, dict):
        a = payload.get("attrs", {})
        if isinstance(a, dict):
            attrs = a
        elif isinstance(a, list):
            attrs = {}
            for item in a:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    attrs[str(item[0])] = item[1]
        autospace = bool(payload.get("autospace", True))
    return attrs, autospace


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.events = []

    def handle_starttag(self, tag, attrs):
        self.events.append(["start", tag, [[k, v] for k, v in attrs]])

    def handle_startendtag(self, tag, attrs):
        self.events.append(["startend", tag, [[k, v] for k, v in attrs]])

    def handle_endtag(self, tag):
        self.events.append(["end", tag])

    def handle_data(self, data):
        self.events.append(["data", data])

    def handle_comment(self, data):
        self.events.append(["comment", data])

    def handle_decl(self, decl):
        self.events.append(["decl", decl])

    def handle_pi(self, data):
        self.events.append(["pi", data])

    def unknown_decl(self, data):
        self.events.append(["unknown", data])


def _parse(html):
    p = _Collector()
    p.feed(html)
    p.close()
    return p.events


def setup(workdir):
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    from jinja2 import Environment
    from jinja2.utils import pass_eval_context

    attrs, autospace = _norm(payload)

    @pass_eval_context
    def _xmlattr(eval_ctx, d, autospace=True):
        return func(eval_ctx, d, autospace)

    env = Environment(autoescape=True)
    env.filters["xmlattr"] = _xmlattr
    if autospace:
        src = "<div{{ attrs|xmlattr }}>x</div>"
    else:
        src = "<div {{ attrs|xmlattr(false) }}>x</div>"
    html = env.from_string(src).render(attrs=attrs)
    return {"html": html, "events": _parse(html)}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    events = result.get("events")
    if not isinstance(events, list):
        return False
    if len(events) != 3:
        return True
    start, data, end = events
    if start[:2] != ["start", "div"] or data != ["data", "x"] or end != ["end", "div"]:
        return True
    attrs, _ = _norm(payload)
    expected = {}
    for k, v in attrs.items():
        if v is None:
            continue
        expected.setdefault(_esc(k).lower(), set()).add(str(v))
    for name, value in start[2]:
        if name not in expected:
            return True
        if value is None or value not in expected[name]:
            return True
    return False


_BAD_KEY = re.compile(r"[\s/>=\"'<`\x00-\x1f\x7f]")


def hostile(ctx, payload):
    attrs, _ = _norm(payload)
    for k in attrs:
        if not isinstance(k, str):
            continue
        if k == "" or _BAD_KEY.search(k):
            return True
    return False
