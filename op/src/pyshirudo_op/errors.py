"""What the operator side raises."""

from pyshirudo_spec.errors import UpatchError


class ForgeError(UpatchError):
    """A failure of the pipeline, a model or the sandbox. ``category`` says
    which kind: the scan uses it to tell what is worth another try."""

    category = "forge_error"
