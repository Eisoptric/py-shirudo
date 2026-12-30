"""The one thing a target may remember across restarts: the epoch of the last
key list it accepted (``DEPEND_SHIRUDO_STATE_DIR``, a directory that outlives the
process). With it, a restarted process does not fall for an older list."""

import hashlib
import json
import os


class EpochFile:
    def __init__(self, directory, pinned):
        # Per set of pinned keys: a new root key starts at the beginning.
        which = hashlib.sha256("".join(sorted(pinned)).encode()).hexdigest()[:16]
        self.path = os.path.join(directory, f"keys-epoch-{which}.json")

    def read(self):
        """0 if nothing was written yet. A file that cannot be read is an error:
        starting without it would be to forget."""
        try:
            with open(self.path, encoding="utf-8") as file:
                epoch = json.load(file)["epoch"]
        except FileNotFoundError:
            return 0
        if not isinstance(epoch, int):
            raise ValueError("the key epoch file is damaged")
        return epoch

    def write(self, epoch):
        if epoch <= self.read():
            return              # another process of this service was first
        temporary = f"{self.path}.{os.getpid()}"
        with open(temporary, "w", encoding="utf-8") as file:
            json.dump({"epoch": epoch}, file)
        os.replace(temporary, self.path)
