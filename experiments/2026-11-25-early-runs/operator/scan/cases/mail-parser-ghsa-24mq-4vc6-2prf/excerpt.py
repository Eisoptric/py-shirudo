# Excerpt of a longer file: class MailParser: only the target method, __init__ and the methods it calls on self; then the module-level functions they use.

class MailParser:
    ...

    def parse(self):
        """
        This method parses the raw email and makes the tokens.

        Returns:
            Instance of MailParser with raw email parsed
        """

        if not self.message:
            return self

        # reset and start parsing
        self._reset()
        parts = []  # Normal parts plus defects

        # walk all mail parts to search defects
        for p in self.message.walk():
            part_content_type = p.get_content_type()
            self._append_defects(p, part_content_type)
            parts.append(p)

        # If defects are in epilogue defects get epilogue
        if self.defects_categories & EPILOGUE_DEFECTS:
            log.debug("Found defects in emails")
            epilogue = find_between(
                self.message.epilogue,
                "{}".format("--" + self.message.get_boundary()),
                "{}".format("--" + self.message.get_boundary() + "--"),
            )

            if epilogue is not None:
                try:
                    p = email.message_from_string(epilogue)
                    parts.append(p)
                except Exception:
                    log.error("Failed to get epilogue part. Check raw mail.")

        # walk all mail parts
        for i, p in enumerate(parts):
            if (
                not p.is_multipart()
                or ported_string(p.get_content_disposition()).lower() == "attachment"
            ):
                charset = p.get_content_charset("utf-8")
                charset_raw = p.get_content_charset()
                log.debug(f"Charset {charset!r} part {i!r}")
                content_disposition = ported_string(p.get_content_disposition()).lower()
                log.debug(f"content-disposition {content_disposition!r} part {i!r}")
                content_id = ported_string(p.get("content-id"))
                log.debug(f"content-id {content_id!r} part {i!r}")
                content_subtype = ported_string(p.get_content_subtype())
                log.debug(f"content subtype {content_subtype!r} part {i!r}")
                filename = decode_header_part(p.get_filename())

                is_attachment = False
                if filename:
                    is_attachment = True
                else:
                    if content_id and content_subtype not in ("html", "plain"):
                        is_attachment = True
                        filename = content_id
                    elif content_subtype in ("rtf"):
                        is_attachment = True
                        filename = f"{random_string()}.rtf"
                    elif content_disposition == "attachment":
                        is_attachment = True
                        filename = f"{random_string()}.txt"

                # this is an attachment
                if is_attachment:
                    log.debug(f"Email part {i!r} is an attachment")
                    log.debug(f"Filename {filename!r} part {i!r}")
                    binary = False
                    mail_content_type = ported_string(p.get_content_type())
                    log.debug(f"Mail content type {mail_content_type!r} part {i!r}")
                    transfer_encoding = ported_string(
                        p.get("content-transfer-encoding", "")
                    ).lower()
                    log.debug(f"Transfer encoding {transfer_encoding!r} part {i!r}")
                    content_disposition = ported_string(p.get("content-disposition"))
                    log.debug(f"content-disposition {content_disposition!r} part {i!r}")

                    if p.is_multipart():
                        payload = "".join(
                            [m.as_string() for m in p.get_payload(decode=False)]
                        )
                        binary = False
                        log.debug(f"Filename {filename!r} part {i!r} is multipart")
                    elif transfer_encoding == "base64" or (
                        transfer_encoding == "quoted-printable"
                        and "application" in mail_content_type
                    ):
                        payload = p.get_payload(decode=False)
                        binary = True
                        log.debug(f"Filename {filename!r} part {i!r} is binary")
                    elif "uuencode" in transfer_encoding:
                        # Re-encode in base64
                        payload = base64.b64encode(p.get_payload(decode=True)).decode(
                            "ascii"
                        )
                        binary = True
                        transfer_encoding = "base64"
                        log.debug(
                            f"Filename {filename!r} part {i!r} is binary (uuencode"
                            " re-encoded to base64)"
                        )
                    else:
                        payload = ported_string(
                            p.get_payload(decode=True), encoding=charset
                        )
                        log.debug(f"Filename {filename!r} part {i!r} is not binary")

                    self._attachments.append(
                        {
                            "filename": filename,
                            "payload": payload,
                            "binary": binary,
                            "mail_content_type": mail_content_type,
                            "content-id": content_id,
                            "content-disposition": content_disposition,
                            "charset": charset_raw,
                            "content_transfer_encoding": transfer_encoding,
                        }
                    )

                # this isn't an attachments
                else:
                    log.debug(f"Email part {i!r} is not an attachment")

                    payload = p.get_payload(decode=True)
                    cte = p.get("Content-Transfer-Encoding")
                    if cte:
                        cte = cte.lower()

                    if not cte or cte in ["7bit", "8bit"]:
                        # message_from_bytes stores non-ASCII body bytes via
                        # ascii+surrogateescape, producing surrogates in the
                        # payload string.  message_from_string stores a proper
                        # Unicode str (no surrogates).  Detect which case we
                        # have via get_payload(decode=False) and decode
                        # accordingly so the declared charset is honoured.
                        raw_str = p.get_payload(decode=False)
                        if isinstance(raw_str, str):
                            try:
                                # Raises if surrogates present (from_bytes path)
                                raw_str.encode("utf-8")
                                payload = raw_str
                            except UnicodeEncodeError:
                                # Recover original bytes then decode with charset
                                orig_bytes = raw_str.encode("ascii", "surrogateescape")
                                payload = ported_string(orig_bytes, encoding=charset)
                        else:
                            payload = ported_string(payload, encoding=charset)
                    else:
                        payload = ported_string(payload, encoding=charset)

                    if payload:
                        if p.get_content_subtype() == "html":
                            self._text_html.append(payload)
                        elif p.get_content_subtype() == "plain":
                            self._text_plain.append(payload)
                        else:
                            log.warning(
                                f"Email content {p.get_content_subtype()!r} not handled"
                            )
                            self._text_not_managed.append(payload)

        # Parsed object mail with all parts
        self._mail = self._make_mail()

        # Parsed object mail with mains parts
        self._mail_partial = self._make_mail(complete=False)


    def __init__(self, message=None):
        """
        Init a new object from a message object structure.
        """
        self._message = message
        if message is not None:
            log.debug("All headers of emails: {}".format(", ".join(message.keys())))
        self.parse()


    def _append_defects(self, part, part_content_type):
        """
        Add new defects and defects categories to object attributes.

        The defects are a list of all the problems found
        when parsing this message.

        Args:
            part (string): mail part
            part_content_type (string): content type of part
        """

        part_defects = {}

        for e in part.defects:
            defects = f"{e.__class__.__name__}: {e.__doc__}"
            self._defects_categories.add(e.__class__.__name__)
            part_defects.setdefault(part_content_type, []).append(defects)
            log.debug(f"Added defect {defects!r}")

        # Tag mail with defect
        if part_defects:
            self._has_defects = True

            # Save all defects
            self._defects.append(part_defects)


    def _make_mail(self, complete=True):
        """
        This method assigns the right values to all tokens of email.
        Returns a parsed object

        Keyword Arguments:
            complete {bool} -- If True returns all mails parts
                                (default: {True})

        Returns:
            dict -- Parsed email object
        """

        mail = {}
        keys = get_mail_keys(self.message, complete)

        for i in keys:
            log.debug(f"Getting header or part {i!r}")
            value = getattr(self, i)
            if value:
                mail[i] = value

        # add defects
        mail["has_defects"] = self.has_defects
        if self.has_defects:
            mail["defects"] = self.defects
            mail["defects_categories"] = list(self.defects_categories)

        return mail


    def _reset(self):
        """
        Reset the state of mail object.
        """
        log.debug("Reset all variables")

        self._attachments = []
        self._text_plain = []
        self._text_html = []
        self._text_not_managed = []
        self._defects = []
        self._defects_categories = set()
        self._has_defects = False


    def defects_categories(self):
        """
        Return a set with only defects categories.
        """
        return self._defects_categories


    def message(self):
        """
        email.message.Message class.
        """
        return self._message
