"""The system prompts, in versions that can be set side by side.

``v1`` is what the published patches were made with. ``v2`` is a rewrite whose
effect has NOT been measured, so ``v1`` stays the default.

The user messages are not here. They carry the facts of a round and belong to
the loop that made them.
"""

from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure.models.prompts import v1, v2

DEFAULT = "v1"
VERSIONS = {"v1": v1, "v2": v2}


def named(version):
    try:
        return VERSIONS[version]
    except KeyError:
        raise ForgeError(f"no prompts called {version!r}; there are "
                         f"{', '.join(sorted(VERSIONS))}", "model_config") from None
