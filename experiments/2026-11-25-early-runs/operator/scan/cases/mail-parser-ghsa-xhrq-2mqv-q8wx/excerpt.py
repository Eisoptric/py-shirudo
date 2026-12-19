# Excerpt of a longer file: the target's definition and the module-level functions it uses.

def convert_mail_date(date):
    """
    Convert a mail date in a datetime object.
    """
    log.debug(f"Date to parse: {date!r}")
    d = email.utils.parsedate_tz(date)
    if d is None:
        raise ValueError(f"Cannot parse date: {date!r}")
    log.debug(f"Date parsed: {d!r}")
    t = email.utils.mktime_tz(d)
    log.debug(f"Date parsed in timestamp: {t!r}")
    date_utc = datetime.datetime.fromtimestamp(t, datetime.timezone.utc)
    timezone = d[9] / 3600.0 if d[9] else 0
    timezone = f"{timezone:+.1f}"
    log.debug(f"Calculated timezone: {timezone!r}")
    return date_utc, timezone
