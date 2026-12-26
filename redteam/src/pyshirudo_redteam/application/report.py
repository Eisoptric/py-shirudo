"""The account of a session: as lines of text, and as a JSON report."""

import json
import os
import time
from dataclasses import asdict

from ..domain.external import BOX_NOTES, BOXES


def rate(part, whole):
    if not whole:
        return "n/a (0)"
    return f"{100 * part / whole:.1f}% ({part}/{whole})"


def _line(label, value):
    return f"  {label:<57}{value}"


def box_lines(results, account, box):
    """The table of one box and its account. Advisories the attacker saw no
    way in for are counted, not listed."""
    lines = ["", f"{'advisory':<22}{'entry point':<46}{'needs':<24}{'upatch':<9}outcome"]
    for result in results:
        if not result.attempts:
            continue
        by = f"  (by {', '.join(result.blocked_by)})" if result.blocked_by else ""
        chain = f"  +{len(result.chain)} step(s)" if result.chain else ""
        lines.append(f"{result.advisory_id:<22}{result.entry[:44]:<46}{(result.needs or '-'):<24}"
                     f"{(result.upatch_mode or 'none'):<9}{result.outcome}{by}{chain}")
    attempted = sum(1 for result in results if result.attempts and not result.in_application())
    errors = f", {account.errors} error(s)" if account.errors else ""
    lines += ["", f"OVER HTTP, {box.upper()} BOX ({BOX_NOTES[box]})",
              _line("advisories for the service's dependencies, all tried:", account.reachable),
              _line("the attacker saw a way in and wrote an attack:", attempted),
              _line("with an exploit that works on the unpatched service:",
                    f"{account.working} ({account.without_account} need no account, "
                    f"{account.with_own_account} an account anyone can register)"),
              _line("stopped, where a upatch enforces:",
                    rate(account.enforced_stopped, account.enforced)),
              _line("stopped, of every working exploit:", rate(account.stopped, account.working)),
              _line("confirmed: they do not work on the fixed release:",
                    f"{account.confirmed} ({account.unchecked} had no fixed release to ask)"),
              _line("stopped, of the confirmed, where a upatch enforces:",
                    rate(account.confirmed_enforced_stopped, account.confirmed_enforced)),
              _line("stopped, of every confirmed exploit:",
                    rate(account.confirmed_stopped, account.confirmed)),
              _line("worked on the fixed release as well (not counted):",
                    ", ".join(account.not_specific) or "none"),
              _line("working on baseline, no result on guarded:", account.guarded_unknown),
              _line("got past an enforcing upatch:", ", ".join(account.got_through) or "none"),
              _line("  of those, refused but it looked the same:",
                    ", ".join(account.refused_unseen) or "none"),
              _line("worked, and no upatch enforces:", ", ".join(account.unguarded) or "none"),
              _line("no working exploit over HTTP (not counted):", f"{account.no_exploit}{errors}"),
              _line("ordinary requests failing after an attack, guarded:",
                    rate(account.failed_guarded, account.steps_guarded)),
              _line("the same on the unpatched copy:",
                    rate(account.failed_plain, account.steps_plain))]
    if account.application_tried:
        lines += ["",
                  _line("the application's own code, endpoints examined:", account.application_tried),
                  _line("  an issue shown on the unpatched service:", account.application_working),
                  _line("  of those, no longer on the guarded service:",
                        rate(account.application_stopped, account.application_working)),
                  _line("  with no result on the guarded service:", account.application_guarded_unknown),
                  _line("  still present with pyshirudo (not its job):",
                        ", ".join(account.application_through) or "none")]
    if account.chains:
        lines += ["",
                  _line("working attacks that led somewhere further:", account.chains),
                  _line("  further steps reached, unpatched copy:", account.chain_steps),
                  _line("  chains cut short on the guarded copy:",
                        ", ".join(account.chains_broken) or "none"),
                  _line("  chains with undetermined guarded depth:", account.chains_unknown),
                  _line("  chains that still reached as far, guarded:",
                        ", ".join(account.chains_whole) or "none")]
    return lines


def summary_lines(board):
    lines = []
    for box in BOXES:
        results = board.in_box(box)
        if results:
            lines += box_lines(results, board.account(box), box)
    traffic = board.traffic
    if traffic is not None:
        lost = f", {traffic.lost_rounds} round(s) lost to errors" if traffic.lost_rounds else ""
        lines += ["", "ORDINARY TRAFFIC to the running service, all the while",
                  _line("requests that failed:",
                        f"{rate(traffic.failures(), traffic.steps)} in {traffic.rounds} rounds{lost}")]
    return lines


def write_report(board, directory):
    """Everything the session found, as report.json. Returns its path."""
    traffic = board.traffic
    report = {"at": time.time(), "packages": board.package_count,
              "advisories": board.advisory_count, "boxes": {}, "traffic": None}
    for box in BOXES:
        results = board.in_box(box)
        if results:
            report["boxes"][box] = {"account": asdict(board.account(box)),
                                    "results": [result.to_dict() for result in results]}
    if traffic is not None:
        report["traffic"] = {"requests": traffic.steps, "failed": traffic.failures(),
                             "rounds": traffic.rounds, "lost_rounds": traffic.lost_rounds,
                             "failed_steps": dict(traffic.failed)}
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, "report.json")
    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=1)
    return path


def read_last_report(directory):
    """What the last session left, or None."""
    try:
        with open(os.path.join(directory, "report.json"), encoding="utf-8") as file:
            report = json.load(file)
    except (OSError, ValueError):
        return None
    return report if "boxes" in report else None
