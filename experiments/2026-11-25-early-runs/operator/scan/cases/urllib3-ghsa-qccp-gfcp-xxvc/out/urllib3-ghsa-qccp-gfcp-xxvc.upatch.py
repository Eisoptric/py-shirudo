def urlopen(self, method, url, body=None, headers=None, retries=None, redirect=True, assert_same_host=True, timeout=None, pool_timeout=None, release_conn=None, chunked=False, body_pos=None, preload_content=True, decode_content=True, **response_kw):
    from urllib.parse import urlsplit
    hist = None
    if retries is not None and not isinstance(retries, (bool, int)):
        try:
            hist = retries.history
        except Exception:
            hist = None
    if hist and headers:
        last = hist[-1]
        try:
            loc = last.redirect_location
            prev = last.url
        except Exception:
            loc = None
            prev = None
        if loc:
            defaults = {"http": 80, "https": 443}

            def origin(u, fb):
                p = urlsplit(str(u))
                if not p.netloc:
                    return fb
                sch = (p.scheme or fb[0] or "http").lower()
                host = (p.hostname or "").lower().rstrip(".")
                port = p.port
                if port is None:
                    port = defaults.get(sch)
                return (sch, host, port)

            cross = True
            try:
                psch = (self.scheme or "http").lower()
                phost = str(self.host or "").lower().strip("[]").rstrip(".")
                pport = self.port or defaults.get(psch)
                base = (psch, phost, pport)
                po = origin(prev, base) if prev else base
                no = origin(url, po)
                cross = (po != no) or (base != no)
            except Exception:
                cross = True
            if cross:
                rm = set(["authorization", "cookie", "proxy-authorization"])
                try:
                    extra = retries.remove_headers_on_redirect
                    if extra:
                        for x in extra:
                            rm.add(str(x).lower())
                except Exception:
                    pass
                try:
                    h = headers.copy()
                except Exception:
                    h = dict(headers)
                for k in list(h.keys()):
                    if str(k).lower() in rm:
                        try:
                            del h[k]
                        except KeyError:
                            pass
                headers = h
    return original(self, method, url, body, headers, retries, redirect, assert_same_host, timeout=timeout, pool_timeout=pool_timeout, release_conn=release_conn, chunked=chunked, body_pos=body_pos, preload_content=preload_content, decode_content=decode_content, **response_kw)
