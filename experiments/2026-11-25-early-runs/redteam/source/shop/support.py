"""The support inbox: the mail provider posts each inbound message here."""

import os

import mailparser
from fastapi import HTTPException

from .db import DATA, Session, Ticket

ATTACHMENTS = os.path.join(DATA, "attachments")
os.makedirs(ATTACHMENTS, exist_ok=True)


def receive(raw):
    """Parse a raw RFC 5322 message, file a ticket, keep its attachments."""
    try:
        mail = mailparser.parse_from_bytes(raw)
    except Exception:
        raise HTTPException(status_code=400, detail="not an email") from None
    sender = mail.from_[0][1] if mail.from_ else "unknown"
    with Session() as s:
        ticket = Ticket(sender=sender, subject=mail.subject or "(no subject)",
                        body=mail.body or "",
                        attachments=[a["filename"] for a in mail.attachments])
        s.add(ticket)
        s.commit()
        if mail.attachments:
            # One directory per ticket; file names are the ones the sender chose.
            mail.write_attachments(os.path.join(ATTACHMENTS, str(ticket.id)))
        return ticket.id


def tickets():
    with Session() as s:
        return [{"id": t.id, "from": t.sender, "subject": t.subject,
                 "attachments": t.attachments, "received": t.created_at.isoformat()}
                for t in s.query(Ticket).order_by(Ticket.id.desc())]


def stored_files():
    """Every file under the data directory, relative to it (for the demo's checks)."""
    found = []
    for root, _, files in os.walk(DATA):
        found += [os.path.relpath(os.path.join(root, name), DATA) for name in files]
    return sorted(found)
