"""Who this process is, in terms an operator can group by.

A microservice runs as many short-lived copies. Reports are grouped by
``service`` (and its ``version``); ``instance`` tells the copies apart.

    DEPEND_SHIRUDO_SERVICE           the service's name; otherwise taken from the
                                platform: K_SERVICE (Cloud Run),
                                AWS_LAMBDA_FUNCTION_NAME, FUNCTION_TARGET,
                                and last the host name
    DEPEND_SHIRUDO_SERVICE_VERSION   its version; otherwise K_REVISION or
                                AWS_LAMBDA_FUNCTION_VERSION
"""

import os
import re
import socket

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _clean(value, limit=63):
    return _SAFE.sub("-", str(value or "")).strip("-.")[:limit]


def host():
    return _clean(socket.gethostname()) or "host"


def service():
    for name in ("DEPEND_SHIRUDO_SERVICE", "K_SERVICE", "AWS_LAMBDA_FUNCTION_NAME", "FUNCTION_TARGET"):
        if os.environ.get(name):
            return _clean(os.environ[name])
    return host()


def version():
    for name in ("DEPEND_SHIRUDO_SERVICE_VERSION", "K_REVISION", "AWS_LAMBDA_FUNCTION_VERSION"):
        if os.environ.get(name):
            return _clean(os.environ[name])
    return ""


def instance():
    return f"{host()}-{os.getpid()}"


def fields():
    """What every report and log line says about its origin."""
    return {"service": service(), "version": version(), "host": host(), "instance": instance()}
