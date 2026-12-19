def parse(self):
    msg = self.message
    if msg is not None:
        try:
            names = msg.keys()
        except Exception:
            names = None
        if names is not None:
            if len(names) == 0:
                raise Blocked("message without headers")
            attrs = None
            computed = ("attachments", "body", "date", "received", "timezone", "to_domains")
            for name in names:
                key = str(name).lower()
                if "_" in key:
                    raise Blocked("header name with underscore")
                if key in computed:
                    continue
                if attrs is None:
                    attrs = set(dir(type(self)))
                if key in attrs:
                    raise Blocked("header name collides with attribute")
    return original(self)
