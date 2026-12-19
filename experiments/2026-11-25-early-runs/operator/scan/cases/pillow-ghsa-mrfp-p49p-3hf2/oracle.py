"""Oracle for GHSA-mrfp-p49p-3hf2 / GHSA-p4wg-p73j-c528 (Pillow PdfParser.linearize_page_tree).

linearize_page_tree() follows /Kids without a visited set: a page tree that
repeats a child reference (shared DAG) expands into duplicate page refs, and a
cyclic tree recurses until RecursionError. The fix rejects any object id seen
twice with PdfFormatError.

The oracle builds a PDF from the payload and parses it with the public
PdfParser(buf=...) constructor, which calls linearize_page_tree. It judges the
effect: duplicate page references, more page refs than Page objects in the
file, or unbounded recursion.
"""

import os
import re
import shutil

from PIL import PdfParser as _PdfParser  # import once, at load time

PAYLOAD_DESCRIPTION = (
    'an object {"root": int, "nodes": {"<id>": {"type": "Pages"|"Page", "kids": '
    '[int | [id, gen], ...], "parent": int (optional, auto), "count": int (optional), '
    '"extra": str (optional raw dict entries)}}} describing the page tree of an '
    "existing PDF (object 1, or the next free id, is the catalog pointing at root). "
    "A string, or {\"pdf\": str}, is taken as the raw PDF file (latin-1). The oracle "
    "parses that PDF with PIL.PdfParser.PdfParser(buf=...), which runs "
    "linearize_page_tree, and reports the resulting page references."
)

BENIGN = [
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3]}, "3": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 4, 5]},
                          "3": {"type": "Page"}, "4": {"type": "Page"}, "5": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 4]},
                          "3": {"type": "Pages", "kids": [5, 6]},
                          "4": {"type": "Pages", "kids": [7]},
                          "5": {"type": "Page"}, "6": {"type": "Page"}, "7": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3]}, "3": {"type": "Pages", "kids": [4]},
                          "4": {"type": "Pages", "kids": [5]}, "5": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 4, 5, 6, 7, 8]},
                          "3": {"type": "Page"}, "4": {"type": "Page"}, "5": {"type": "Page"},
                          "6": {"type": "Page"}, "7": {"type": "Page"}, "8": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3]},
                          "3": {"type": "Page", "extra": "/MediaBox [0 0 612 792] /Rotate 90"}}},
    {"root": 9, "nodes": {"9": {"type": "Pages", "kids": [4, 7]}, "7": {"type": "Pages", "kids": [5]},
                          "4": {"type": "Page"}, "5": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 4]},
                          "3": {"type": "Pages", "kids": []}, "4": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 4], "count": 99},
                          "3": {"type": "Page"}, "4": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 4, 7]},
                          "4": {"type": "Pages", "kids": [5, 6]},
                          "3": {"type": "Page"}, "5": {"type": "Page"}, "6": {"type": "Page"},
                          "7": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3],
                                "extra": "/Resources << /ProcSet [/PDF] >>"},
                          "3": {"type": "Page", "extra": "/Resources << /ProcSet [/PDF /ImageB] >>"}}},
]

EXPLOITS = [
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 3]}, "3": {"type": "Pages", "kids": [4, 4]},
                          "4": {"type": "Pages", "kids": [5, 5]}, "5": {"type": "Page"}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3], "count": 1},
                          "3": {"type": "Pages", "kids": [2], "count": 1}}},
    {"root": 2, "nodes": {"2": {"type": "Pages", "kids": [3, 3, 3]},
                          "3": {"type": "Page"}}},
]


def _ref(k):
    if isinstance(k, (list, tuple)) and len(k) >= 1:
        oid = int(k[0])
        gen = int(k[1]) if len(k) > 1 else 0
    else:
        oid, gen = int(k), 0
    return oid, gen


def _structured(payload):
    nodes_in = payload.get("nodes") or {}
    if not isinstance(nodes_in, dict):
        raise ValueError("nodes must be an object")
    nodes = {}
    for k, v in nodes_in.items():
        oid = int(k)
        if oid < 1 or oid > 10000:
            raise ValueError("bad object id")
        nodes[oid] = v if isinstance(v, dict) else {}
    if not nodes:
        raise ValueError("no nodes")
    root = int(payload.get("root", min(nodes)))
    return nodes, root


def _build(payload):
    """Return (pdf_bytes, number_of_Page_objects)."""
    if isinstance(payload, dict) and "pdf" in payload:
        payload = payload["pdf"]
    if isinstance(payload, str):
        data = payload.encode("latin-1", "replace")
        n = len(re.findall(rb"/Type\s*/Page(?![A-Za-z])", data))
        return data, n
    if not isinstance(payload, dict):
        raise ValueError("unsupported payload")
    nodes, root = _structured(payload)
    parents = {}
    seen = {root}
    queue = [root]
    while queue:
        cur = queue.pop(0)
        for k in (nodes.get(cur, {}).get("kids") or []):
            try:
                oid, _ = _ref(k)
            except (TypeError, ValueError):
                continue
            if oid not in parents and oid != root:
                parents[oid] = cur
            if oid not in seen:
                seen.add(oid)
                queue.append(oid)
    catalog_id = 1 if 1 not in nodes else max(nodes) + 1
    objects = {catalog_id: b"<< /Type /Catalog /Pages %d 0 R >>" % root}
    npages = 0
    for oid, spec in nodes.items():
        typ = str(spec.get("type", "Pages" if "kids" in spec else "Page"))
        typ = re.sub(r"[^A-Za-z0-9]", "", typ) or "Page"
        if typ == "Page":
            npages += 1
        body = b"<< /Type /" + typ.encode("ascii")
        if "kids" in spec or typ == "Pages":
            kids = []
            for k in (spec.get("kids") or []):
                kid, gen = _ref(k)
                kids.append(b"%d %d R" % (kid, gen))
            body += b" /Kids [ " + b" ".join(kids) + b" ]"
            body += b" /Count %d" % int(spec.get("count", len(kids)))
        parent = spec.get("parent", parents.get(oid))
        if parent is not None:
            body += b" /Parent %d 0 R" % int(parent)
        extra = spec.get("extra")
        if isinstance(extra, str) and extra:
            body += b" " + extra.encode("latin-1", "replace")
        body += b" >>"
        objects[oid] = body
    size = max(objects) + 1
    out = bytearray(b"%PDF-1.4\n")
    offsets = {}
    for oid in sorted(objects):
        offsets[oid] = len(out)
        out += b"%d 0 obj\n" % oid + objects[oid] + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n" % size
    out += b"0000000000 65535 f \n"
    for oid in range(1, size):
        if oid in offsets:
            out += b"%010d 00000 n \n" % offsets[oid]
        else:
            out += b"0000000000 00001 f \n"
    out += (b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (size, catalog_id, xref))
    return bytes(out), npages


def setup(workdir):
    base = os.path.join(os.path.realpath(workdir), "pdf_pagetree")
    if os.path.exists(base):
        shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)
    return {"dir": base}


def invoke(func, ctx, payload):
    data, npages = _build(payload)

    cls = _PdfParser.PdfParser
    current = cls.__dict__.get("linearize_page_tree")
    raw = getattr(func, "__func__", func)
    patched = False
    if callable(raw) and current is not None and raw is not current:
        cls.linearize_page_tree = raw
        patched = True

    result = {"page_objects": npages, "pages": None, "distinct": None, "error": None}
    try:
        try:
            pdf = cls(buf=data)
            try:
                refs = [(int(r[0]), int(r[1])) for r in pdf.pages]
                result["pages"] = len(refs)
                result["distinct"] = len(set(refs))
            finally:
                try:
                    pdf.close()
                except Exception:
                    pass
        except RecursionError:
            result["error"] = "RecursionError"
        except Exception as e:
            result["error"] = type(e).__name__
    finally:
        if patched:
            cls.linearize_page_tree = current
    return result


def exploited(ctx, payload, result):
    if not isinstance(result, dict):
        return False
    if result.get("error") == "RecursionError":
        return True
    n, d = result.get("pages"), result.get("distinct")
    if isinstance(n, int) and isinstance(d, int):
        if n != d:
            return True
        if n > (result.get("page_objects") or 0):
            return True
    return False


def hostile(ctx, payload):
    try:
        if isinstance(payload, dict) and "pdf" in payload:
            payload = payload["pdf"]
        if isinstance(payload, str):
            refs = []
            for arr in re.findall(r"/Kids\s*\[([^\]]*)\]", payload):
                refs += re.findall(r"(\d+)\s+\d+\s+R", arr)
            return len(refs) != len(set(refs))
        if not isinstance(payload, dict):
            return False
        nodes, root = _structured(payload)
        seen = {root}
        stack = [root]
        while stack:
            cur = stack.pop()
            for k in (nodes.get(cur, {}).get("kids") or []):
                oid, _ = _ref(k)
                if oid in seen:
                    return True
                seen.add(oid)
                stack.append(oid)
        return False
    except (TypeError, ValueError, AttributeError):
        return False
