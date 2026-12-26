"""pyshirudo-redteam: one command, no options.

    pyshirudo-redteam

It opens the interactive board (tui.py). Everything is done from there:
attacks are started with keys, and what the red team needs to know about
the service it attacks is on the board's Settings tab, kept in
``.pyshirudo-redteam/settings.json``.

It needs to be told very little, and none of it comes from an operator: the
service's image, an env file that starts it with pyshirudo and (if one is
needed) one that starts it without, and its dependency lock.

This module is the wiring: it reads the settings and hands each use case
the adapters it needs.
"""

import argparse
import functools
import json
import os
import sys

from ..application import report
from ..application.board import Board
from ..application.external_attacks import GIVEN, IN_COPIES, ExternalAttack
from ..application.reconnaissance import discover_surface
from ..application.run import Adapters, Session
from ..domain.external import BLACK_BOX, BOXES, INSIDER_BOX, WHITE_BOX
from ..infrastructure import account_file, containers, lockfile, osv, settings_file
from ..infrastructure import source_folder
from ..infrastructure.model import make_model
from ..application.hunt import HuntStore
from ..infrastructure.storage import ScriptStore
from ..infrastructure.traffic import BackgroundTraffic, load_script
from . import tui

# Where each box keeps the scripts its model wrote.
SCRIPT_DIRECTORIES = {BLACK_BOX: "external-black", INSIDER_BOX: "external-insider",
                      WHITE_BOX: "external-white"}


def as_arguments(values):
    """The saved settings in the shape the wiring below reads them."""
    arguments = argparse.Namespace(**values)
    arguments.out = settings_file.home()
    return arguments


# -- the two things a user may give the red team -------------------------------------

def source_folder_path(arguments):
    """Where the user may put the application's source, for the white box."""
    return arguments.source or os.path.join(arguments.out, "source")


def account_file_path(arguments):
    """Where the user may describe an account, for the insider box."""
    return arguments.account or os.path.join(arguments.out, "account.txt")


def traffic_script_path(arguments):
    """The service's traffic script, or None when it has none."""
    if arguments.traffic.lower() in ("none", "-", ""):
        return None
    return arguments.traffic


# -- attacks from outside --------------------------------------------------------------

def copies_maker(arguments, surface=None):
    """number -> a plain and a guarded copy of the service."""
    return functools.partial(_copies, arguments, surface)


def attacks_what_runs(arguments):
    """True when the user gave an address: the service is attacked where it
    runs, and no copy of it is started."""
    return bool(arguments.plain_url or arguments.guarded_url)


def _copies(arguments, surface, number):
    if attacks_what_runs(arguments):
        return containers.GivenServices(
            number, arguments.runner_image, plain_url=arguments.plain_url,
            guarded_url=arguments.guarded_url, guarded_log=arguments.guarded_log,
            traffic_script=traffic_script_path(arguments), surface=surface,
            service_image=arguments.image, plain_env=arguments.plain_env or None,
            port=arguments.port)
    return containers.ServiceCopies(
        number, arguments.image, plain_env=arguments.plain_env or None,
        guarded_env=arguments.guarded_env or None,
        traffic_script=traffic_script_path(arguments), port=arguments.port, surface=surface,
        report=arguments.report)


def look_from_outside(arguments, log):
    """The service's surface, found by the red team itself, and kept."""
    containers.ensure_network()
    surface = discover_surface(copies_maker(arguments), log)
    if surface is not None:
        os.makedirs(arguments.out, exist_ok=True)
        with open(os.path.join(arguments.out, "surface.json"), "w", encoding="utf-8") as file:
            json.dump(surface.to_dict(), file, indent=1)
    return surface


def attack_from_outside(arguments, model, board, advisories, boxes=None):
    """Every box that was asked for and can run. Returns all results
    together; each carries its box."""
    log = board.log
    containers.ensure_network()
    folder = source_folder_path(arguments)
    account_path = account_file_path(arguments)
    # The note that says what the entry is for goes only into the red team's
    # own folder, never into a folder of the user's that a setting names.
    if not arguments.source:
        source_folder.prepare(folder)
    if not arguments.account:
        account_file.prepare(account_path)
    source = source_folder.read(folder)
    account = account_file.read(account_path)

    boxes = list(boxes or BOXES)
    if WHITE_BOX in boxes and source is None:
        log(f"white box skipped: the source folder is empty ({folder}). Copy the application's "
            "source into it to run the white box.")
        boxes.remove(WHITE_BOX)
    if INSIDER_BOX in boxes and account is None:
        log(f"insider box skipped: no account is described in {account_path}. Describe one "
            "there to run the insider box.")
        boxes.remove(INSIDER_BOX)
    if not boxes:
        return []
    if WHITE_BOX in boxes:
        cut = ", cut at the size limit" if source["truncated"] else ""
        log(f"white box: {len(source['files'])} source files read from {folder}{cut}")

    given = attacks_what_runs(arguments)
    if given:
        both = arguments.plain_url and arguments.guarded_url
        log("attacking the service where it runs: "
            + (f"{arguments.plain_url} (plain) and {arguments.guarded_url} (guarded)" if both
               else f"{arguments.plain_url or arguments.guarded_url} only, so there is nothing "
                    "to compare with: an attack that works there got through"))
        if arguments.guarded_url and not arguments.guarded_log:
            log("no log of the guarded service was named: which upatches it loaded, and which "
                "refused, cannot be read")
    try:
        return _boxes(arguments, model, board, advisories, boxes, source, account, given)
    finally:
        if given:
            containers.remove_relays()


def _boxes(arguments, model, board, advisories, boxes, source, account, given):
    log = board.log
    board.phase = "looking at the service from outside"
    surface = look_from_outside(arguments, log)
    board.surface = surface

    def scripts_of(box):
        return ScriptStore(os.path.join(arguments.out, SCRIPT_DIRECTORIES[box]))

    def hunt_of(box):
        return HuntStore(os.path.join(arguments.out, SCRIPT_DIRECTORIES[box], "application.json"))

    results = []
    for box in boxes:
        if board.stopping():
            log(f"{box} box not started: the run was stopped")
            continue
        if surface is None and box != WHITE_BOX:
            log(f"{box} box skipped: the service showed nothing to plan with")
            continue
        board.phase = f"attacking from outside: {box} box"
        # What an attacker who knows less managed, this one can do too: those
        # scripts are tried first, before a model is asked for anything.
        knows_less = [scripts_of(earlier) for earlier in BOXES[:BOXES.index(box)]]
        earlier_hunts = [(earlier, hunt_of(earlier)) for earlier in BOXES[:BOXES.index(box)]]
        attack = ExternalAttack(
            box, model, scripts_of(box), copies_maker(arguments, surface), advisories,
            surface=surface, source=source, account=account, attempts=arguments.attempts,
            again=arguments.again, log=log, earlier_scripts=knows_less, watch=board,
            where=GIVEN if given else IN_COPIES,
            packages_directory=os.path.join(arguments.out, "packages"),
            hunt_store=hunt_of(box), do_hunt=arguments.hunt, hunt_limit=arguments.hunt_limit,
            chain_depth=arguments.chain, earlier_hunts=earlier_hunts,
            check_fixed=arguments.fixed)
        in_this_box = attack.run(None, arguments.jobs)
        board.end_box(box, in_this_box, stopped=board.stopping())
        results += in_this_box
    return results


# -- a session, from the saved settings ----------------------------------------------------

def _load_traffic(arguments):
    path = traffic_script_path(arguments)
    if path is None:
        return None        # no background traffic: the service has no script for it
    return load_script(path, arguments.shop)


def _start_traffic(script, on_failure):
    traffic = BackgroundTraffic(script, on_failure)
    traffic.start()
    return traffic


def make_adapters(arguments):
    return Adapters(
        read_lock=lambda: lockfile.read_lock(arguments.lock),
        find_advisories=osv.advisories_for,
        make_model=lambda: make_model(arguments.backend, arguments.model, arguments.effort,
                                      arguments.endpoint),
        attack_from_outside=lambda model, board, advisories, boxes: attack_from_outside(
            arguments, model, board, advisories, boxes),
        traffic_script=_load_traffic(arguments),
        start_traffic=_start_traffic)


def make_session(values):
    """A board and a session wired to the real world."""
    arguments = as_arguments(values)
    board = Board()
    last = report.read_last_report(arguments.out)
    if last is not None:
        board.restore(last)
    return board, Session(board, arguments.out, make_adapters(arguments))


def apply_settings(session, values):
    """Changed settings take effect for the next job."""
    session.adapters = make_adapters(as_arguments(values))


# -- the command ---------------------------------------------------------------------------------

def in_a_terminal():
    return sys.stdout.isatty() and os.environ.get("TERM", "dumb") != "dumb"


def main(argv=None):
    """Open the board. There is nothing to pass."""
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print("pyshirudo-redteam takes no options: start it, and use the board.\n"
              "Settings are on its Settings tab (key 3); ? shows every key.")
        return 2
    if not in_a_terminal():
        print("pyshirudo-redteam needs a terminal: its board is how it is used.")
        return 2

    values = settings_file.load()
    board, session = make_session(values)
    board.phase = "idle"
    if not board.results:
        board.log("nothing is running. x attacks from outside, 3 shows the settings, "
                  "? every key.")
    screen = tui.Screen(board, session, values, on_settings=apply_settings)
    screen.start()
    cut_short = False
    try:
        screen.quit.wait()
        # Leaving while a job runs: it is stopped first, with the board still
        # up to show it stopping. The job writes the report when it ends.
        session.finish()
    except KeyboardInterrupt:
        cut_short = session.busy_with is not None
    finally:
        session.stop()
        screen.stop()
    if cut_short:
        # Ctrl-C does not wait. No new attack starts, and what is on the
        # board is written now; the attack under way is not in it.
        board.stop_requested = True
        report.write_report(board, session.out)
        print("left before the job ended: the attack under way is not in the report, "
              "and the program ends when it has finished")
    if board.results:
        print("\n".join(report.summary_lines(board)))
    written = os.path.join(session.out, "report.json")
    if os.path.exists(written):
        print(f"\nreport  {written}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
