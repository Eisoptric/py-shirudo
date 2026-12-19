# Excerpt of a longer file: class MailParser: only the target method, __init__ and the methods it calls on self; then the module-level functions they use.

class MailParser:
    ...

    def get_server_ipaddress(self, trust):
        """
        Return the ip address of sender

        Overview:
        Extract a reliable sender IP address heuristically for each message.
        Although the message format dictates a chain of relaying IP
        addresses in each message, a malicious relay can easily alter that.
        Therefore we cannot simply take the first IP in
        the chain. Instead, our method is as follows.
        First we trust the sender IP reported by our mail server in the
        Received headers, and if the previous relay IP address is on our trust
        list (e.g. other well-known mail services), we continue to
        follow the previous Received line, till we reach the first unrecognized
        IP address in the email header.

        From article Characterizing Botnets from Email Spam Records:
            Li Zhuang, J. D. Tygar

        In our case we trust only our mail server with the trust string.

        Args:
            trust (string): String that identify our mail server

        Returns:
            string with the ip address
        """
        log.debug(f"Trust string is {trust!r}")

        if not trust.strip():
            return

        if not self.message:
            return

        received = self.message.get_all("received", [])

        for i in received:
            i = ported_string(i)
            if trust in i:
                log.debug(f"Trust string {trust!r} is in {i!r}")
                ip_str = self._extract_ip(i)
                if ip_str:
                    return ip_str


    def __init__(self, message=None):
        """
        Init a new object from a message object structure.
        """
        self._message = message
        if message is not None:
            log.debug("All headers of emails: {}".format(", ".join(message.keys())))
        self.parse()


    def _extract_ip(self, received_header):
        """
        Extract the IP address from the received header if it is not private.
        Supports both IPv4 (RFC 791) and IPv6 (RFC 5952) addresses.

        Args:
            received_header (string): The received header string

        Returns:
            string with the ip address or None
        """
        by_idx = received_header.find("by")
        from_part = received_header[:by_idx] if by_idx != -1 else received_header

        # Try IPv4 first, then IPv6
        check = REGXIP.findall(from_part)
        if not check:
            check = REGXIP6.findall(from_part)

        if check:
            try:
                ip_str = str(check[-1])
                log.debug(f"Found sender IP {ip_str!r} in {received_header!r}")
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                return None
            else:
                if not ip.is_private:
                    log.debug(f"IP {ip_str!r} not private")
                    return ip_str
        return None


    def message(self):
        """
        email.message.Message class.
        """
        return self._message
