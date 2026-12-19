def _validate_headers(self, headers):
    original(self, headers)
    if isinstance(headers, dict) and "crit" in headers:
        crit = headers["crit"]
        if not isinstance(crit, list) or len(crit) == 0:
            raise Blocked("crit not a non-empty list", instead=InvalidTokenError("Invalid 'crit' header: must be a non-empty list"))
        for ext in crit:
            if not isinstance(ext, str):
                raise Blocked("crit value not a string", instead=InvalidTokenError("Invalid 'crit' header: values must be strings"))
            if ext != "b64":
                raise Blocked("unsupported crit extension", instead=InvalidTokenError("Unsupported critical extension: " + ext))
            if ext not in headers:
                raise Blocked("crit extension missing", instead=InvalidTokenError("Critical extension " + ext + " is missing from headers"))
