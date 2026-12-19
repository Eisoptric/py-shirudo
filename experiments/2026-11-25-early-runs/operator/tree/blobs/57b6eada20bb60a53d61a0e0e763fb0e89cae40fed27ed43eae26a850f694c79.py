def parse_html_declaration(self, i):
    if self.at_line_start() or self.intail:
        rawdata = self.rawdata
        if rawdata[i:i+3] == '<![':
            j = i + 3
            if j < len(rawdata):
                import re
                m = re.match(r'[a-zA-Z][-_.a-zA-Z0-9]*', rawdata[j:j+64])
                if m is None:
                    raise Blocked("malformed marked section")
                name = m.group().lower()
                if name not in ('temp', 'cdata', 'ignore', 'include', 'rcdata', 'if', 'else', 'endif'):
                    if m.end() < 64:
                        raise Blocked("unknown marked section keyword")
                    m2 = re.match(r'[-_.a-zA-Z0-9]*', rawdata, j)
                    name = rawdata[j:m2.end()].lower()
                    if name not in ('temp', 'cdata', 'ignore', 'include', 'rcdata', 'if', 'else', 'endif'):
                        raise Blocked("unknown marked section keyword")
    return original(self, i)
