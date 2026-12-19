"""The account file: where a user may describe an account for the red team.

Like the source folder, it is an entry the user fills or leaves alone. If
``<out>/account.txt`` says something, the insider box runs: an attacker who
has not seen the source but holds that account. If it holds only the note
it was created with, the insider box is skipped.

The text is free. It is handed to the model as it is, so it should say who
the account is, its user name and password, and how to sign in. Use a test
account of a test deployment. Lines that start with # are not passed on.
"""

import os

NOTE = """\
# Describe here an account the red team's "insider" attacker may use, in
# your own words. Leave only these comment lines and the insider box is
# skipped.
#
# Say who the account is, its user name and password, and how to sign in.
# For example:
#
#   A member of staff. User name: alice. Password: (the test password).
#   Sign in with POST /auth/login and a JSON body {"user": ..., "password": ...};
#   the "token" in the answer goes in the header "Authorization: Bearer <token>".
#
# Use a test account of a test deployment only. What you write is sent to
# the model service and into containers that have no route outside.
"""


def prepare(path):
    """Make sure the file is there, with the note that says what it is for."""
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    if not os.path.exists(path):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)     # it may hold a password
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(NOTE)


def read(path):
    """What the user wrote, without the comment lines, or None."""
    try:
        with open(path, encoding="utf-8") as file:
            lines = file.read().splitlines()
    except OSError:
        return None
    kept = [line for line in lines if not line.lstrip().startswith("#")]
    text = "\n".join(kept).strip()
    return text or None
