"""The long-running operator service: the pipeline's loop, the tree for
targets, their reports, and the dashboard's API and files."""

from pyshirudo_op.interface.service.http import configure, handler, serve, start  # noqa: F401
from pyshirudo_op.interface.service.operator import Operator  # noqa: F401
