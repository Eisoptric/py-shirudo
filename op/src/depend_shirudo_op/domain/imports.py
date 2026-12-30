"""Whether a module nobody imported yet can still be imported later.

A process reports the modules it has loaded. A module missing from that
list is one of three things, and only the source of the package can say
which:

- ``lazy``: a module that is loaded names it in an import statement that
  has not run yet (inside a function, say), or imports it by a name that
  is written down in the package (a list of plug-ins). It loads when that
  line runs.
- ``unknown``: a module that is loaded imports modules by names it
  computes from something nobody can read here, and this module's name
  could be one of them.
- ``never``: nothing that is loaded, and nothing those could load, imports
  it. It stays out unless someone outside the package imports it.

Nothing here reads a file or runs the package: it is given the sources as
text and reads them as syntax trees.
"""

import ast
from collections import deque
from dataclasses import dataclass, field

LAZY, UNKNOWN, NEVER = "lazy", "unknown", "never"
DYNAMIC_CALLS = ("__import__", "import_module")


@dataclass
class Imports:
    """What one module's source says it imports."""
    named: set = field(default_factory=set)        # modules named in import statements
    computed: set = field(default_factory=set)     # (fixed prefix, the list it takes names from or "")
    strings: set = field(default_factory=set)      # every short string constant in the file
    lists: dict = field(default_factory=dict)      # a name -> the strings of the list assigned to it


@dataclass
class Verdict:
    kind: str
    path: list = field(default_factory=list)       # loaded module -> ... -> this one
    why: str = ""


def read(module, source, is_package, known):
    """The imports of one module. ``known`` is every module name there is,
    so that ``from a import b`` is told apart from importing a name."""
    found = Imports()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return found
    package = module if is_package else module.rpartition(".")[0]
    for node, loops in _walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.named.update(_with_parents(alias.name))
        elif isinstance(node, ast.ImportFrom):
            base = _absolute(package, node.module, node.level)
            if base is None:
                continue
            found.named.update(_with_parents(base))
            for alias in node.names:
                inner = f"{base}.{alias.name}" if base else alias.name
                if inner in known:
                    found.named.add(inner)
        elif isinstance(node, ast.Call) and _name(node.func) in DYNAMIC_CALLS and node.args:
            constant, prefix = _text(node.args[0])
            if constant is not None:
                found.named.update(_with_parents(constant))
            else:
                taken_from = {loops[n.id] for n in ast.walk(node.args[0])
                              if isinstance(n, ast.Name) and n.id in loops}
                found.computed.add((prefix, min(taken_from) if taken_from else ""))
        elif isinstance(node, ast.Assign) and isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
            texts = {e.value for e in node.value.elts
                     if isinstance(e, ast.Constant) and isinstance(e.value, str)}
            for target in node.targets:
                if isinstance(target, ast.Name) and texts:
                    found.lists[target.id] = texts
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 80:
            found.strings.add(node.value)
    return found


def classify(sources, loaded, outside=()):
    """A verdict for every module of ``sources`` that is not in ``loaded``.

    ``sources`` maps a module name to ``(source text, is a package)``.
    ``outside`` is source text from elsewhere (the application) that may
    import these modules too; whatever it names counts as loaded code
    naming it."""
    known = set(sources)
    imports = {name: read(name, text, package, known) for name, (text, package) in sources.items()}

    edges = {name: set(found.named) & known for name, found in imports.items()}
    lists = {}
    for found in imports.values():
        for name, texts in found.lists.items():
            lists.setdefault(name, set()).update(texts)
    listed = {}                    # module -> the modules whose computed import names it
    guessed = {}                   # module -> the modules whose computed import might name it
    for name, found in imports.items():
        package = name if sources[name][1] else name.rpartition(".")[0]
        for prefix, taken_from in found.computed:
            names = lists.get(taken_from)
            if names is None:
                # No list to read. A file that spells out module names of its own
                # package is taken to import those; otherwise nobody can say.
                top = name.partition(".")[0] + "."
                names = {text for text in found.strings if text.startswith(top)} or None
            for other in known:
                if not other.startswith(prefix) or other == name:
                    continue
                parent, _, last = other.rpartition(".")
                rest = other[len(prefix):] if prefix else None
                if names is None:
                    guessed.setdefault(other, set()).add(name)
                elif rest in names or other in names or (not prefix and parent == package and last in names):
                    edges[name].add(other)
                    listed.setdefault(other, set()).add(name)

    start = {name for name in loaded if name in known}
    path = {name: [name] for name in start}
    named_outside = set()
    for text in outside:
        named_outside |= read("", text, True, known).named & known
    for name in named_outside - start:
        path[name] = ["the application", name]
    queue = deque(path)
    while queue:
        here = queue.popleft()
        for there in sorted(edges.get(here, ())):
            if there not in path:
                path[there] = path[here] + [there]
                queue.append(there)

    verdicts = {}
    for name in sorted(known - start):
        if name in path:
            by_list = len(path[name]) > 1 and path[name][-2] in listed.get(name, ())
            verdicts[name] = Verdict(LAZY, path[name],
                                     "a name the package lists and imports when asked" if by_list
                                     else "named in an import that has not run yet")
        elif any(importer in path for importer in guessed.get(name, ())):
            importer = min(i for i in guessed[name] if i in path)
            verdicts[name] = Verdict(UNKNOWN, path[importer],
                                     f"{importer} imports modules by a computed name")
        else:
            verdicts[name] = Verdict(NEVER, [], "nothing that is loaded, or can be, imports it")
    return verdicts


def _walk(tree, loops=None):
    """Every node with the loops around it (loop variable -> the name it
    runs over), except what only a type checker reads."""
    loops = loops or {}
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.dump(node.test):
            for other in node.orelse:
                yield other, loops
                yield from _walk(other, loops)
            continue
        inner = loops
        if (isinstance(node, (ast.For, ast.comprehension)) and isinstance(node.target, ast.Name)
                and isinstance(node.iter, ast.Name)):
            inner = {**loops, node.target.id: node.iter.id}
        yield node, inner
        yield from _walk(node, inner)


def _absolute(package, module, level):
    if not level:
        return module or ""
    parts = package.split(".") if package else []
    if level - 1 > len(parts):
        return None
    base = parts[:len(parts) - (level - 1)]
    return ".".join(base + ([module] if module else []))


def _with_parents(name):
    parts = name.split(".")
    return {".".join(parts[:count]) for count in range(1, len(parts) + 1)}


def _name(function):
    if isinstance(function, ast.Name):
        return function.id
    if isinstance(function, ast.Attribute):
        return function.attr
    return ""


def _text(node):
    """``(the constant, None)`` for a literal name; otherwise ``(None, the
    part of the name that is fixed)``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, None
    if isinstance(node, ast.JoinedStr) and node.values:
        first = node.values[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return None, first.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        constant, prefix = _text(node.left)
        if constant is not None:
            return None, constant
    return None, ""
