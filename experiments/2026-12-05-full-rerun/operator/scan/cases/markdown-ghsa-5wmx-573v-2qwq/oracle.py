"""GHSA-5wmx-573v-2qwq / CVE-2025-69534: uncaught AssertionError in Python-Markdown.

When a raw-HTML block starts at the beginning of a line with "<![" that is not
"<![CDATA[", HTMLExtractor.parse_html_declaration hands it to the stdlib
HTMLParser, whose (pre-3.13) parse_marked_section / _scan_name raise an
AssertionError for unknown keywords or a missing name. Markdown does not catch
it, so convert() crashes (DoS). The fix (3.8.1) routes such input to
parse_bogus_comment before it reaches the stdlib.

Newer CPython releases carry their own fix (gh-77057), which hides the bug. To
model the affected deployment deterministically, invoke() temporarily installs
the legacy stdlib implementations on the HTMLParser class that markdown really
subclasses. Markdown loads a private copy of html.parser
(markdown.htmlparser.htmlparser), so that copy is patched (html.parser too, for
safety). Everything is restored afterwards.

The effect judged is an AssertionError escaping convert().
"""

import re

PAYLOAD_DESCRIPTION = (
    "a Markdown document to render. Either a string (the Markdown source), or an "
    'object {"text": str, "extensions": [str, ...] (optional)} where extensions may '
    'be chosen from "md_in_html", "extra", "fenced_code", "tables", "toc", "abbr". '
    "The oracle calls markdown.Markdown(extensions=...).convert(text) and returns the HTML "
    "(or a crash marker if the HTML parser raised AssertionError)."
)

EXPLOITS = [
    "<![payload]]>\n",
    "Intro paragraph\n\n<![foo[ bar ]]>\n\nmore text\n",
    "<![ x ]>\n\ntext\n",
]

BENIGN = [
    "# Title\n\nSome *emphasis* and **bold** text.\n",
    "<!DOCTYPE html>\n\n<p>raw html</p>\n",
    "<!-- a comment -->\n\nParagraph after comment.\n",
    "<![CDATA[ some <raw> data ]]>\n\ntext\n",
    "Inline weird markup a <![x]> in the middle of a line.\n",
    "    <![indented code block]]>\n",
    "Use `<![foo]]>` in a code span.\n",
    "| a | b |\n|---|---|\n| 1 | 2 |\n",
    "Text with <!x> and < ! [ spaced ] > punctuation.\n",
    "> A quote with [a link](http://example.com) and `code`.\n",
    "* item one\n* item two with <span>inline html</span>\n",
    {"text": "Some text\n\n1. first\n2. second\n", "extensions": ["extra"]},
]

_ALLOWED_EXT = {"md_in_html", "extra", "fenced_code", "tables", "toc", "abbr"}

_markedsectionclose = re.compile(r']\s*]\s*>')
_msmarkedsectionclose = re.compile(r']\s*>')
_declname_match = re.compile(r'[a-zA-Z][-_.a-zA-Z0-9]*\s*').match


def _legacy_parse_html_declaration(self, i):
    rawdata = self.rawdata
    assert rawdata[i:i + 2] == '<!', 'unexpected call to parse_html_declaration()'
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


def _legacy_parse_marked_section(self, i, report=1):
    rawdata = self.rawdata
    assert rawdata[i:i + 3] == '<![', 'unexpected call to parse_marked_section()'
    sectName, j = self._scan_name(i + 3, i)
    if j < 0:
        return j
    if sectName in {"temp", "cdata", "ignore", "include", "rcdata"}:
        match = _markedsectionclose.search(rawdata, i + 3)
    elif sectName in {"if", "else", "endif"}:
        match = _msmarkedsectionclose.search(rawdata, i + 3)
    else:
        raise AssertionError(
            'unknown status keyword %r in marked section' % rawdata[i + 3:j]
        )
    if not match:
        return -1
    if report:
        j = match.start(0)
        self.unknown_decl(rawdata[i + 3:j])
    return match.end(0)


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
        self.updatepos(declstartpos, i)
        raise AssertionError(
            "expected name token at %r" % rawdata[declstartpos:declstartpos + 20]
        )


_LEGACY = {
    "parse_html_declaration": _legacy_parse_html_declaration,
    "parse_marked_section": _legacy_parse_marked_section,
    "_scan_name": _legacy_scan_name,
}


class _Missing(object):
    pass


_MISSING = _Missing()


def _norm(payload):
    if isinstance(payload, dict):
        text = payload.get("text", "")
        exts = payload.get("extensions") or []
    else:
        text, exts = payload, []
    if text is None:
        text = ""
    if not isinstance(text, str):
        text = str(text)
    if not isinstance(exts, list):
        exts = [exts]
    exts = [e for e in exts if isinstance(e, str) and e in _ALLOWED_EXT]
    return text, exts


def _parser_classes():
    import html.parser
    import markdown.htmlparser as mhp
    classes = []
    priv = getattr(mhp, "htmlparser", None)
    if priv is not None and hasattr(priv, "HTMLParser"):
        classes.append(priv.HTMLParser)
    # The real base of HTMLExtractor, whatever module it comes from.
    for base in mhp.HTMLExtractor.__mro__[1:]:
        if base.__name__ == "HTMLParser":
            if base not in classes:
                classes.append(base)
            break
    if html.parser.HTMLParser not in classes:
        classes.append(html.parser.HTMLParser)
    return classes


def setup(workdir):
    import markdown  # noqa: F401
    import markdown.htmlparser  # noqa: F401
    return {"workdir": workdir}


def invoke(func, ctx, payload):
    import markdown
    text, exts = _norm(payload)
    saved = []
    for cls in _parser_classes():
        for name, fn in _LEGACY.items():
            saved.append((cls, name, cls.__dict__.get(name, _MISSING)))
            setattr(cls, name, fn)
    try:
        md = markdown.Markdown(extensions=exts)
        try:
            out = md.convert(text)
        except AssertionError as e:
            return {"crash": "AssertionError", "message": str(e), "html": None}
    finally:
        for cls, name, old in reversed(saved):
            if old is _MISSING:
                try:
                    delattr(cls, name)
                except AttributeError:
                    pass
            else:
                setattr(cls, name, old)
    return {"crash": None, "message": None, "html": out}


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    return result.get("crash") == "AssertionError"


_HOSTILE_RE = re.compile(r'(?m)^ {0,3}<!\[(?!CDATA\[)')


def hostile(ctx, payload):
    text, _ = _norm(payload)
    return bool(_HOSTILE_RE.search(text))
