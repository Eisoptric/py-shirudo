def read_prev_trailer(self, xref_section_offset):
    try:
        seen = self._upatch_prev_seen
    except AttributeError:
        seen = None
    if seen is None:
        self._upatch_prev_seen = [xref_section_offset]
        try:
            return original(self, xref_section_offset)
        finally:
            self._upatch_prev_seen = None
    if xref_section_offset in seen:
        raise Blocked("trailer /Prev loop")
    seen.append(xref_section_offset)
    return original(self, xref_section_offset)
