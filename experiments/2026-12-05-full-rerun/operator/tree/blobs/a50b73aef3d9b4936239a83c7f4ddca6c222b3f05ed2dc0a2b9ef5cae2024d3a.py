def convert_mail_date(date):
    try:
        return original(date)
    except (OverflowError, OSError):
        raise Blocked("out-of-range mail date", instead=ValueError("Cannot convert date: %r" % (date,)))
