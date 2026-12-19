def connect(self):
    pc = self.proxy_config
    proxy = self.proxy
    if pc is not None and proxy is not None and proxy.scheme == "https":
        pctx = pc.ssl_context
        req = self.cert_reqs
        names = {"CERT_NONE": 0, "NONE": 0, "CERT_OPTIONAL": 1, "OPTIONAL": 1,
                 "CERT_REQUIRED": 2, "REQUIRED": 2}
        if req is None:
            r = 2
        elif isinstance(req, str):
            r = names.get(req)
        else:
            try:
                r = int(req)
            except (TypeError, ValueError):
                r = None
        target_ca = self.ca_certs or self.ca_cert_dir or self.ca_cert_data
        if self._tunnel_host is not None:
            if self._tunnel_scheme == "https" and pctx is not None:
                if r is not None and r != int(pctx.verify_mode):
                    raise Blocked("target cert_reqs would override proxy ssl context")
                if target_ca:
                    raise Blocked("target CA settings would be applied to proxy context")
        else:
            if pctx is not None:
                if pctx is not self.ssl_context:
                    raise Blocked("forwarding proxy would ignore proxy_ssl_context")
                if r is not None and r != int(pctx.verify_mode):
                    raise Blocked("target cert_reqs would override proxy ssl context")
                if target_ca:
                    raise Blocked("target CA settings would be applied to proxy context")
            if self.cert_file or self.key_file:
                raise Blocked("target client cert would be sent to proxy")
            import ipaddress

            def norm(h):
                if not isinstance(h, str):
                    return h
                n = h.strip("[]")
                if "%" in n:
                    n = n[: n.rfind("%")]
                try:
                    ipaddress.ip_address(n)
                    return n
                except ValueError:
                    return h

            sh = self.server_hostname
            if sh is not None and norm(sh) != norm(self.host):
                raise Blocked("target SNI would be sent to proxy")
            ctx = self.ssl_context
            if ctx is not None:
                init = bool(ctx.check_hostname)
            else:
                init = r == 2
            if init:
                ta = self.assert_hostname
                pa = pc.assert_hostname
                tflag = bool(self.assert_fingerprint) or bool(ta) or ta is False
                pflag = bool(pc.assert_fingerprint) or bool(pa) or pa is False
                if tflag != pflag:
                    raise Blocked("target hostname/fingerprint policy would be applied to proxy")
    return original(self)
