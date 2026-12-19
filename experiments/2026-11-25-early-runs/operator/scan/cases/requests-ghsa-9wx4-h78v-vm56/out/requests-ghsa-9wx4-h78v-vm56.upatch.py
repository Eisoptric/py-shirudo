def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
    url = request.url
    if isinstance(url, str) and url[:5].lower() == "https":
        try:
            conn = self.get_connection(url, proxies)
        except Exception:
            conn = None
        if conn is not None:
            if isinstance(verify, str):
                vkey = verify
            else:
                vkey = bool(verify)
            key = (vkey, cert)
            try:
                prev = conn.upatch_tls
                known = True
            except AttributeError:
                prev = None
                known = False
            stale = False
            if known:
                stale = prev != key
            else:
                try:
                    stale = conn.cert_reqs is not None
                except AttributeError:
                    stale = False
            if stale:
                try:
                    self.poolmanager.clear()
                except Exception:
                    pass
                try:
                    for pm in list(self.proxy_manager.values()):
                        try:
                            pm.clear()
                        except Exception:
                            pass
                except Exception:
                    pass
                try:
                    conn = self.get_connection(url, proxies)
                except Exception:
                    conn = None
            if conn is not None:
                try:
                    conn.upatch_tls = key
                except Exception:
                    pass
    return original(self, request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies)
