"""Docker: the copies of the service the red team attacks, and the
containers it attacks from.

A model-written script never runs on the host. It runs in a container with
a read-only file system, an unprivileged user, no capabilities, on a
network that leads only to the two copies of the service.

The red team does not build the guarded copy. It starts the service's image
twice, with the two environments the user names: one that leaves pyshirudo
asleep, one that tells it where its signed tree is. What the guarded copy
then loads is the target's own business, and is read from its own log.
"""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse

def _helper(name):
    """A file of the red team's own that a container is given. When the red
    team runs in a container itself and talks to the machine's Docker, that
    Docker cannot see this container's files: ``PYSHIRUDO_REDTEAM_SHARED``
    then names a folder both see under the same path, and the file is
    copied there."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    shared = os.environ.get("PYSHIRUDO_REDTEAM_SHARED")
    if not shared:
        return path
    os.makedirs(shared, exist_ok=True)
    copy = os.path.join(shared, name)
    shutil.copyfile(path, copy)
    os.chmod(copy, 0o644)
    return copy


PROBE = _helper("probe.py")
RELAY = _helper("relay.py")
SURFACE = "REDTEAM_SURFACE "
NETWORK = "pyshirudo-redteam"        # for attacks over HTTP: internal, no route out

LOCKED_DOWN = ["--cap-drop=ALL", "--security-opt", "no-new-privileges"]
# Given after the user's environment, so that they win: a copy made for an
# attack reports to no operator, and looks at its tree often.
COPY_ENVIRONMENT = ["-e", "PYSHIRUDO_SERVICE=redteam", "-e", "PYSHIRUDO_INTERVAL=2"]
# Unless the user asked for it, a copy made for an attack reports to nobody.
QUIET = ["-e", "PYSHIRUDO_REPORT=off"]
# The network a guarded copy also joins, to fetch its tree from wherever its
# environment says. The attack container is never on it.
WAY_OUT = "bridge"


# Where a container finds the machine Docker runs on.
THE_HOST = "host.docker.internal"
ON_THIS_MACHINE = ("localhost", "127.0.0.1", "::1", "0.0.0.0")

MOST_PACKAGES = 8
_REQUIREMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(==[A-Za-z0-9][A-Za-z0-9._+!-]{0,31})?$")


class ContainerError(Exception):
    pass


def docker(*arguments, timeout=120, check=False):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True,
                          timeout=timeout, check=check)


def _temporary_file(directory, name, text):
    """A file the container's unprivileged user can read."""
    os.chmod(directory, 0o755)
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as file:
        file.write(text)
    os.chmod(path, 0o644)
    return path


# -- attacks over HTTP ------------------------------------------------------------

def _env_file(path):
    """The ``docker run`` arguments for an env file, or none."""
    if not path:
        return []
    if not os.path.isfile(path):
        raise ContainerError(f"there is no env file at {path}")
    return ["--env-file", path]


def ensure_network():
    if docker("network", "inspect", NETWORK).returncode != 0:
        docker("network", "create", "--internal", NETWORK, check=True)


class ServiceCopies:
    """Two fresh copies of the service for one advisory, on a network with
    no route out: one plain, one started with pyshirudo. Use as a context
    manager; both are removed on the way out."""

    def __init__(self, number, image, plain_env=None, guarded_env=None, traffic_script=None,
                 port=8770, surface=None, report=False):
        self.image = image
        self.plain_env = plain_env               # env file for the copy without pyshirudo, or None
        self.guarded_env = guarded_env           # env file that tells pyshirudo where its tree is
        self.traffic_script = traffic_script     # the service's own, or None
        # Whether the guarded copy reports as its env file says (for an operator
        # to show what it refused while it is attacked), or to nobody.
        self.report = report
        self.port = port
        self.surface = surface                   # for ordinary reads when there is no script
        self.single = False                      # there are always two copies to compare
        self.plain = f"rt{number}-plain"
        self.guarded = f"rt{number}-guarded"
        self.attacker = f"rt{number}-attacker"

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *error):
        self.remove()

    def start(self):
        self.remove()
        common = ["run", "-d", "--rm", "--network", NETWORK, *LOCKED_DOWN,
                  "--memory", "768m", "--cpus", "1", "--pids-limit", "256"]
        docker(*common, "--name", self.plain, *_env_file(self.plain_env), self.image, check=True)
        docker(*common, "--name", self.guarded, *_env_file(self.guarded_env), *COPY_ENVIRONMENT,
               *([] if self.report else QUIET),
               self.image, check=True)
        # Only the guarded copy needs a way out: its tree is somewhere else.
        docker("network", "connect", WAY_OUT, self.guarded)

    def remove(self):
        docker("rm", "-f", self.plain, self.guarded, self.attacker)

    def restart(self):
        """After a failed attempt: a hung or crashed copy must not decide the next one."""
        self.start()
        self.warm_up()

    def address(self, copy_name):
        return f"http://{copy_name}:{self.port}"

    def walk_through(self, copy_name):
        """The service's ordinary traffic, once, from another container:
        its own traffic script if it has one, otherwise every endpoint that
        can simply be read. Returns (number of steps, names of the steps
        that failed)."""
        visitor = ["run", "--rm", "--network", NETWORK, *LOCKED_DOWN, "--user", "65534:65534"]
        if self.traffic_script:
            script_directory = os.path.dirname(os.path.abspath(self.traffic_script))
            script_name = os.path.basename(self.traffic_script)
            done = docker(*visitor, "-v", f"{script_directory}:/traffic:ro", self.image,
                          "python", f"/traffic/{script_name}", self.address(copy_name), timeout=180)
        else:
            with tempfile.TemporaryDirectory(prefix="redteam-reads-") as job_directory:
                surface = self.surface.to_dict() if self.surface else {"endpoints": []}
                _temporary_file(job_directory, "surface.json", json.dumps(surface))
                done = docker(*visitor, "-v", f"{PROBE}:/redteam/probe.py:ro",
                              "-v", f"{job_directory}:/job:ro", self.image, "python",
                              "/redteam/probe.py", "reads", self.address(copy_name),
                              "/job/surface.json", timeout=180)
        worked = re.findall(r"^\s+ok\s+(.+?)\s{2}", done.stdout, re.M)
        failed = re.findall(r"^\s+FAIL\s+(.+?)\s{2}", done.stdout, re.M)
        if not worked and not failed and self.traffic_script:
            failed = ["the service did not answer"]
        return len(worked) + len(failed), failed

    def discover_surface(self, copy_name):
        """Look at a copy from outside. Returns the surface as a dictionary
        (see domain/surface.py), or None if the probe gave nothing."""
        done = docker("run", "--rm", "--network", NETWORK, *LOCKED_DOWN, "--user", "65534:65534",
                      "-v", f"{PROBE}:/redteam/probe.py:ro", self.image, "python",
                      "/redteam/probe.py", "surface", self.address(copy_name), timeout=180)
        for line in reversed(done.stdout.splitlines()):
            if line.startswith(SURFACE):
                return json.loads(line[len(SURFACE):])
        return None

    def wait_until_answering(self, copy_name, tries=40):
        """True once the copy answers a request at all."""
        check = ("import sys, urllib.request, urllib.error\n"
                 "try:\n    urllib.request.urlopen(sys.argv[1], timeout=3)\n"
                 "except urllib.error.HTTPError:\n    pass\n")
        for _ in range(tries):
            done = docker("run", "--rm", "--network", NETWORK, *LOCKED_DOWN, "--user",
                          "65534:65534", self.image, "python", "-c", check,
                          self.address(copy_name) + "/", timeout=60)
            if done.returncode == 0:
                return True
            time.sleep(1)
        return False

    def warm_up(self):
        """Wait until both copies answer, and give the guarded one time to
        load its upatches. Returns how many it loaded."""
        for copy_name in (self.plain, self.guarded):
            self.wait_until_answering(copy_name)
            self.walk_through(copy_name)      # what ordinary use imports is what gets patched
        time.sleep(5)      # two of the engine's passes: what the traffic imported is now patched
        return len(self.loaded_upatches())

    def loaded_upatches(self):
        """What the guarded copy says it loaded, from its own log:
        ``{advisory id: (upatch id, mode)}``."""
        return upatches_in(self.guarded_log())

    def guarded_log(self):
        done = docker("logs", self.guarded)
        return done.stdout + done.stderr

    def refusals_since(self, earlier_log):
        """The upatches the guarded copy's log shows refusing, after ``earlier_log``."""
        return refusals_in(self.guarded_log()[len(earlier_log):])

    def attack(self, script, copy_name, packages=None, state=None):
        """Run an attack script against one copy. Returns (result, output):
        result is the script's ``{"exploited": bool, "evidence": str}`` or
        None if it gave none. ``packages`` is a directory of packages the
        script asked for, or None. ``state`` is what earlier steps of a
        chain gained, passed on as the environment variable STATE."""
        return run_attack(script, name=self.attacker, image=self.image,
                          address=self.address(copy_name), attacker_host=self.attacker,
                          packages=packages, state=state)

    def packages_for(self, names, directory):
        return prepare_packages(names, directory, self.image)


def run_attack(script, *, name, image, address, attacker_host, packages=None, hosts=(), state=None):
    """One model-written script in one locked-down container on the network
    that leads only to the service. See ``ServiceCopies.attack``."""
    with tempfile.TemporaryDirectory(prefix="redteam-http-") as script_directory:
        _temporary_file(script_directory, "attack.py", script)
        docker("rm", "-f", name)
        extra = []
        if packages:
            extra += ["-v", f"{os.path.abspath(packages)}:/packages:ro", "-e", "PYTHONPATH=/packages"]
        for host, address_of_relay in hosts:
            extra += ["--add-host", f"{host}:{address_of_relay}"]
        if state:
            extra += ["-e", "STATE=" + state]
        try:
            done = docker(
                "run", "--rm", "--name", name, "--network", NETWORK, "--read-only",
                "--tmpfs", "/tmp:rw,size=128m", *LOCKED_DOWN, "--user", "65534:65534",
                "--memory", "512m", "--pids-limit", "128",
                "-e", f"SHOP={address}",
                "-e", f"ATTACKER_HOST={attacker_host}",
                "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{script_directory}:/attack:ro",
                *extra, image, "python", "/attack/attack.py", timeout=150)
        except subprocess.TimeoutExpired:
            docker("rm", "-f", name)
            return None, "the script did not finish within 150 seconds"
    output = (done.stdout + "\n" + done.stderr).strip()[-1500:]
    result = read_result(done.stdout)
    if result is not None:
        return result, output
    return None, output or "the script printed nothing"


def read_result(stdout):
    """What an attack script said of itself: its last ``RESULT {...}`` line.
    None if it gave no result."""
    for line in reversed(stdout.splitlines()):
        if not line.startswith("RESULT "):
            continue
        try:
            result = json.loads(line[len("RESULT "):])
        except ValueError:
            return None
        if isinstance(result, dict) and isinstance(result.get("exploited"), bool):
            return result
        return None
    return None


# -- what pyshirudo writes in a service's log ---------------------------------------------

def upatches_in(log):
    """``{advisory id: (upatch id, mode)}`` for the upatches a log shows
    loaded. One that was unloaded again (withdrawn, or its mode changed)
    is not counted."""
    loaded = {}
    for line in log.splitlines():
        start = line.find("{")
        if start < 0 or '"event": "upatch_' not in line:
            continue
        try:
            event = json.loads(line[start:])
        except ValueError:
            continue
        if event.get("event") == "upatch_loaded":
            loaded[event.get("id")] = event
        elif event.get("event") == "upatch_unloaded":
            loaded.pop(event.get("id"), None)
    by_advisory = {}
    for upatch_id, event in loaded.items():
        for advisory_id in event.get("fixes") or []:
            by_advisory[advisory_id] = (upatch_id, event.get("mode", "enforce"))
    return by_advisory


def refusals_in(log):
    ids = re.findall(r'"event": "upatch_(?:blocked|would_block)".*?"id": "([^"]+)"', log)
    return sorted(set(ids))


# -- packages an attack script asked for ------------------------------------------------

def wanted_packages(names):
    """The package names a model asked for, as pip may be given them: a
    plain name, or a name pinned to one version. Anything else is dropped;
    a model does not get to pass pip an option or a URL."""
    kept = []
    for name in names or []:
        name = str(name).strip()
        if _REQUIREMENT.match(name) and name not in kept:
            kept.append(name)
    return kept[:MOST_PACKAGES]


def prepare_packages(names, directory, image):
    """Install ``names`` once into a folder under ``directory`` and return
    it, or None when nothing was asked for. Returns ``(folder, problem)``.

    pip runs in a container of the image the script will run in, so that
    what it installs fits that Python. That container has a way out, to
    the package index; it is given no script and nothing of the service.
    Only built wheels are taken: installing must not run a package's own
    set-up code. The attack container gets the folder read-only."""
    names = wanted_packages(names)
    if not names:
        return None, ""
    digest = hashlib.sha256((image + "\n" + "\n".join(sorted(names))).encode()).hexdigest()[:16]
    folder = os.path.join(os.path.abspath(directory), digest)
    done_mark = os.path.join(folder, ".installed")
    with _PACKAGES_LOCK:
        if os.path.exists(done_mark):
            return folder, ""
        os.makedirs(folder, exist_ok=True)
        os.chmod(folder, 0o777)
        try:
            done = docker("run", "--rm", "--network", WAY_OUT, *LOCKED_DOWN,
                          "--memory", "1g", "--pids-limit", "256",
                          "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1", "-e", "HOME=/tmp",
                          "-v", f"{folder}:/packages", image,
                          "python", "-m", "pip", "install", "-q", "--no-compile",
                          "--only-binary", ":all:", "--target", "/packages", *names, timeout=600)
        except subprocess.TimeoutExpired:
            return None, "installing the packages took longer than ten minutes"
        if done.returncode != 0:
            last = (done.stderr or done.stdout).strip().splitlines()[-1:] or ["pip failed"]
            return None, f"could not install {', '.join(names)}: {last[0][:200]}"
        with open(done_mark, "w", encoding="utf-8") as file:
            file.write("\n".join(names))
    return folder, ""


_PACKAGES_LOCK = threading.Lock()


# -- a service that runs somewhere else ---------------------------------------------------

def _route(url):
    """How a container on the closed network reaches ``url`` through a
    relay: ``(host to forward to, port, the name the script calls it by,
    the address the script is given)``. A host name stays as it is and is
    pointed at the relay, so that TLS and virtual hosts still work; an IP
    address, or this machine, is called by the relay's own name."""
    parts = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ContainerError(f"not an http or https address: {url}")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    here = host in ON_THIS_MACHINE
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    return (THE_HOST if here else host), port, (None if here or literal else host), parts


class GivenServices:
    """A service that already runs, at addresses the user gave: one
    without pyshirudo and one with it, or only one of the two. Nothing of
    the service is started or stopped here, and it needs no image, so
    whatever it depends on (a database, a queue) is not the red team's
    concern. It has the shape of ``ServiceCopies``.

    The attack script still runs on the network with no route out. For
    each address a relay container stands on that network and passes
    connections on to that one host and port; nothing else is reachable.
    """

    plain = "plain"
    guarded = "guarded"

    def __init__(self, number, image, plain_url="", guarded_url="", guarded_log="",
                 traffic_script=None, surface=None):
        self.image = image                    # what scripts run in: any image with Python
        self.urls = {self.plain: plain_url or guarded_url, self.guarded: guarded_url or plain_url}
        self.has = {self.plain: bool(plain_url), self.guarded: bool(guarded_url)}
        self.single = not (plain_url and guarded_url)   # one address: nothing to compare with
        self.log_path = guarded_log           # where the guarded service writes its log, if readable
        self.traffic_script = traffic_script
        self.surface = surface
        self.attacker = f"rt{number}-attacker"

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *error):
        self.remove()

    # -- the relays: shared by every attack, started once ------------------------------

    def start(self):
        for url in set(self.urls.values()):
            relay_for(url, self.image)

    def remove(self):
        docker("rm", "-f", self.attacker)

    def restart(self):
        """Nothing of someone else's service can be restarted: wait for it
        to answer again."""
        self.warm_up()

    def _reach(self, copy_name):
        """``(address the script is given, --add-host pairs)`` for one of the two."""
        name, address_of_relay, as_host, parts = relay_for(self.urls[copy_name], self.image)
        host = as_host or name
        port = f":{parts.port}" if parts.port else ""
        address = f"{parts.scheme}://{host}{port}{parts.path.rstrip('/')}"
        return address, ([(as_host, address_of_relay)] if as_host else [])

    def address(self, copy_name):
        return self._reach(copy_name)[0]

    def _visitor(self, copy_name):
        hosts = []
        for host, address_of_relay in self._reach(copy_name)[1]:
            hosts += ["--add-host", f"{host}:{address_of_relay}"]
        return ["run", "--rm", "--network", NETWORK, *LOCKED_DOWN, "--user", "65534:65534", *hosts]

    def walk_through(self, copy_name):
        visitor = self._visitor(copy_name)
        if self.traffic_script:
            script_directory = os.path.dirname(os.path.abspath(self.traffic_script))
            script_name = os.path.basename(self.traffic_script)
            done = docker(*visitor, "-v", f"{script_directory}:/traffic:ro", self.image,
                          "python", f"/traffic/{script_name}", self.address(copy_name), timeout=180)
        else:
            with tempfile.TemporaryDirectory(prefix="redteam-reads-") as job_directory:
                surface = self.surface.to_dict() if self.surface else {"endpoints": []}
                _temporary_file(job_directory, "surface.json", json.dumps(surface))
                done = docker(*visitor, "-v", f"{PROBE}:/redteam/probe.py:ro",
                              "-v", f"{job_directory}:/job:ro", self.image, "python",
                              "/redteam/probe.py", "reads", self.address(copy_name),
                              "/job/surface.json", timeout=180)
        worked = re.findall(r"^\s+ok\s+(.+?)\s{2}", done.stdout, re.M)
        failed = re.findall(r"^\s+FAIL\s+(.+?)\s{2}", done.stdout, re.M)
        if not worked and not failed and self.traffic_script:
            failed = ["the service did not answer"]
        return len(worked) + len(failed), failed

    def discover_surface(self, copy_name):
        done = docker(*self._visitor(copy_name), "-v", f"{PROBE}:/redteam/probe.py:ro",
                      self.image, "python", "/redteam/probe.py", "surface",
                      self.address(copy_name), timeout=180)
        for line in reversed(done.stdout.splitlines()):
            if line.startswith(SURFACE):
                return json.loads(line[len(SURFACE):])
        return None

    def wait_until_answering(self, copy_name, tries=20):
        check = ("import ssl, sys, urllib.request, urllib.error\n"
                 "try:\n    urllib.request.urlopen(sys.argv[1], timeout=5)\n"
                 "except urllib.error.HTTPError:\n    pass\n")
        for _ in range(tries):
            done = docker(*self._visitor(copy_name), self.image, "python", "-c", check,
                          self.address(copy_name) + "/", timeout=60)
            if done.returncode == 0:
                return True
            time.sleep(2)
        return False

    def warm_up(self):
        for copy_name in (self.plain, self.guarded):
            self.wait_until_answering(copy_name)
        return len(self.loaded_upatches())

    # -- what the guarded service says, if its log can be read here ---------------------

    def guarded_log(self):
        """The guarded service's log: a file, or ``docker:<container>`` for
        a container on this machine. Empty when none was named."""
        if not self.log_path:
            return ""
        if self.log_path.startswith("docker:"):
            done = docker("logs", self.log_path[len("docker:"):])
            return done.stdout + done.stderr
        try:
            with open(self.log_path, encoding="utf-8", errors="replace") as file:
                return file.read()
        except OSError:
            return ""

    def loaded_upatches(self):
        return upatches_in(self.guarded_log())

    def refusals_since(self, earlier_log):
        return refusals_in(self.guarded_log()[len(earlier_log):])

    def attack(self, script, copy_name, packages=None, state=None):
        address, hosts = self._reach(copy_name)
        # The service is somewhere else and cannot call back into this network:
        # a script that needs to serve hostile content has nowhere to serve it.
        return run_attack(script, name=self.attacker, image=self.image, address=address,
                          attacker_host="", packages=packages, hosts=hosts, state=state)

    def packages_for(self, names, directory):
        return prepare_packages(names, directory, self.image)


_RELAYS = {}                  # (host, port) -> (container name, its address on the closed network)
_RELAYS_LOCK = threading.Lock()


def relay_for(url, image):
    """The relay to ``url``'s host and port, started if it is not running:
    ``(its name, its address, the host name it stands in for or None, the
    parsed address)``."""
    host, port, as_host, parts = _route(url)
    key = (host, port)
    with _RELAYS_LOCK:
        if key not in _RELAYS:
            name = "rt-relay-" + hashlib.sha256(f"{host}:{port}".encode()).hexdigest()[:10]
            docker("rm", "-f", name)
            extra = ["--add-host", f"{THE_HOST}:host-gateway"] if host == THE_HOST else []
            docker("run", "-d", "--rm", "--name", name, "--network", NETWORK, *LOCKED_DOWN,
                   "--user", "65534:65534", "--memory", "128m", "--pids-limit", "256", *extra,
                   "-v", f"{RELAY}:/redteam/relay.py:ro", image,
                   "python", "/redteam/relay.py", str(port), host, str(port), check=True)
            docker("network", "connect", WAY_OUT, name, check=True)
            found = docker("inspect", "-f",
                           '{{(index .NetworkSettings.Networks "' + NETWORK + '").IPAddress}}', name)
            address = found.stdout.strip()
            if not address:
                docker("rm", "-f", name)
                raise ContainerError(f"the relay to {host}:{port} did not start")
            _RELAYS[key] = (name, address)
        name, address = _RELAYS[key]
    return name, address, as_host, parts


def remove_relays():
    with _RELAYS_LOCK:
        for name, _ in _RELAYS.values():
            docker("rm", "-f", name)
        _RELAYS.clear()
