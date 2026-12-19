def _update_chunk_length(self):
    if self.chunk_left is not None:
        return original(self)
    line = self._fp.fp.readline(65537)
    if len(line) > 65536:
        self.close()
        raise Blocked(
            "chunk size line too long",
            instead=ProtocolError("Response chunk size line exceeded maximum allowed length"),
        )
    line = line.split(b";", 1)[0]
    try:
        self.chunk_left = int(line, 16)
    except ValueError:
        self.close()
        raise InvalidChunkLength(self, line) from None
