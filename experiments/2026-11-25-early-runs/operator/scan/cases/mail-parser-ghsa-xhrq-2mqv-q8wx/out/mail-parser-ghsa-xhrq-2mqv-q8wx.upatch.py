def convert_mail_date(date):
    try:
        return original(date)
    except (OverflowError, OSError):
        raise ValueError("Cannot convert out-of-range mail date")
