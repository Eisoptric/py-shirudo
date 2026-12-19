"""GHSA-5wmx-573v-2qwq / CVE-2025-69534: uncaught AssertionError in Python-Markdown.

When a raw-HTML declaration starting with "<![" (but not "<![CDATA[") appears at
the start of a line (or in a tail after a block tag), HTMLExtractor
.parse_html_declaration hands it to html.parser's parse_html_declaration, which
(on Python < 3.13, CPython gh-77057) calls _markupbase.parse_marked_section and
raises AssertionError ("unknown status keyword" / "expected name token").
Python-Markdown does not catch it, so markdown.markdown() crashes (DoS).
The fix (3.8.1) treats such input as a bogus comment instead.

Newer CPython releases changed html.parser so that "<![" is a bogus comment,
which hides the bug. To reproduce the vulnerable dependency stack regardless
of the interpreter, invoke() installs the classic (pre-gh-77057) stdlib
implementation of parse_html_declaration / parse_marked_section / _scan_name on
markdown's private copy of HTMLParser for the duration of the call. Both
releases see exactly the same stdlib behaviour; only markdown's own handling
differs. An AssertionError escaping the renderer is the exploit.
"""

import inspect
import re

PAYLOAD_DESCRIPTION = (
    "a string of Markdown source text (or an object {\"text\": str}); the oracle "
    "renders it with markdown.markdown(text) using a fresh Markdown instance and no "
    "extensions, which runs the raw-HTML block parser (HTMLExtractor)."
)

EXPLOITS = [
    "<![foo]>\n\nsome text\n",
    "  <![x]>\n",
    "<div>\n<![bogus>\n</div>\n",
]

BENIGN = [
    "# Title\n\nSome *emphasis* and **bold** text.\n",
    "<!-- a comment -->\n\nText after the comment.\n",
    "<!DOCTYPE html>\n\nhello\n",
    "<![CDATA[ some <raw> data ]]>\n\nafter\n",
    "Use the `<![if]>` syntax in code.\n",
    "a <![foo]> b in the middle of a line\n",
    "- item one\n- item two\n\n1. first\n2. second\n",
    "<div class=\"note\">\n<p>raw</p>\n</div>\n\nafter\n",
    "Text with <! not a declaration and 3 < 4 & 5 > 2.\n",
    "[link](http://example.com \"title\") and an image ![alt](img.png)\n",
    "Line one  \nLine two\n\n***\n\n> quoted text\n",
    "",
]

_declname_match = re.compile(r'[a-zA-Z][-_.a-zA-Z0-9]*\s*').match
_markedsectionclose = re.compile(r']\s*]\s*>')
_msmarkedsectionclose = re.compile(r']\s*>')


def _legacy_parse_html_declaration(self, i):
    rawdata = self.rawdata
    if rawdata[i:i + 4] == '<!--':
        return self.parse_comment(i)
    elif rawdata[i:i + 3] == '<![':
        return self.parse_marked_section(i)
    elif rawdata[i:i + 9].lower() == '<!doctype':
        gtpos = rawdata.find('>', i + 9)
        if gtpos == -1:
            return -1
        self.handle_decl(rawdata[i + 2:gtpos])
        return gtpos + 1
    else:
        return self.parse_bogus_comment(i)


def _legacy_scan_name(self, i, declstartpos):
    rawdata = self.rawdata
    n = len(rawdata)
    if i == n:
        return None, -1
    m = _declname_match(rawdata, i)
    if m:
        s = m.group()
        name = s.strip()
        if (i + len(s)) == n:
            return None, -1
        return name.lower(), m.end()
    else:
        try:
            self.updatepos(declstartpos, i)
        except Exception:
            pass
        raise AssertionError(
            "expected name token at %r" % rawdata[declstartpos:declstartpos + 20])


def _legacy_parse_marked_section(self, i, report=1):
    rawdata = self.rawdata
    sectName, j = self._scan_name(i + 3, i)
    if j < 0:
        return j
    if sectName in {"temp", "cdata", "ignore", "include", "rcdata"}:
        match = _markedsectionclose.search(rawdata, i + 3)
    elif sectName in {"if", "else", "endif"}:
        match = _msmarkedsectionclose.search(rawdata, i + 3)
    else:
        raise AssertionError(
            'unknown status keyword %r in marked section' % rawdata[i + 3:j])
    if not match:
        return -1
    if report:
        j = match.start(0)
        self.unknown_decl(rawdata[i + 3:j])
    return match.end(0)


_LEGACY = {
    "parse_html_declaration": _legacy_parse_html_declaration,
    "parse_marked_section": _legacy_parse_marked_section,
    "_scan_name": _legacy_scan_name,
}

_MISSING = object()


def _text(payload):
    if isinstance(payload, dict):
        payload = payload.get("text", "")
    if payload is None:
        return ""
    if not isinstance(payload, str):
        payload = str(payload)
    return payload


def _base_parser_class(hp):
    mod = getattr(hp, "htmlparser", None)
    base = getattr(mod, "HTMLParser", None) if mod is not None else None
    if base is None:
        for b in hp.HTMLExtractor.__mro__[1:]:
            if b.__name__ == "HTMLParser":
                base = b
                break
    return base


def setup(workdir):
    import markdown  # noqa: F401
    import markdown.htmlparser  # noqa: F401
    return {}


def invoke(func, ctx, payload):
    import markdown
    import markdown.htmlparser as hp

    text = _text(payload)
    cls = hp.HTMLExtractor
    base = _base_parser_class(hp)

    saved_base = {}
    if base is not None:
        for name, impl in _LEGACY.items():
            saved_base[name] = base.__dict__.get(name, _MISSING)
            setattr(base, name, impl)

    orig = cls.__dict__.get("parse_html_declaration", _MISSING)
    patched = False
    if (callable(func) and not inspect.ismethod(func)
            and getattr(func, "__name__", None) is not None
            and func is not orig):
        cls.parse_html_declaration = func
        patched = True
    try:
        try:
            html = markdown.markdown(text)
        except AssertionError:
            return {"crash": True, "type": "AssertionError"}
    finally:
        if patched:
            if orig is not _MISSING:
                cls.parse_html_declaration = orig
            else:
                try:
                    del cls.parse_html_declaration
                except AttributeError:
                    pass
        if base is not None:
            for name, old in saved_base.items():
                if old is _MISSING:
                    try:
                        delattr(base, name)
                    except AttributeError:
                        pass
                else:
                    setattr(base, name, old)
    return {"crash": False, "html": html}


def exploited(ctx, payload, result):
    return isinstance(result, dict) and result.get("crash") is True


_LINE_START = re.compile(r"(?m)^[ ]{0,3}<!\[(?!CDATA\[)")
_AFTER_TAG = re.compile(r"</?[A-Za-z][^>]*>[ \t]*<!\[(?!CDATA\[)")


def hostile(ctx, payload):
    text = _text(payload)
    return bool(_LINE_START.search(text) or _AFTER_TAG.search(text))
