"""Notes, kept as text files. Reads them through files.read_user_file, so a
upatch on that function is on the path of every call here."""

from vulnlib.files import read_user_file


def read_note(base_dir, title):
    """The text of the note called ``title``, in capitals."""
    return read_user_file(base_dir, title + ".txt").upper()
