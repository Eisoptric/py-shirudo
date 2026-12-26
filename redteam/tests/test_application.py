"""The use cases, the board and the screen drawn from it."""

import re
import threading
import time

from pyshirudo_redteam.application import external_attacks, report
from pyshirudo_redteam.application.board import Board
from pyshirudo_redteam.application.external_attacks import PLAN_BATCH, ExternalAttack
from pyshirudo_redteam.application.external_attacks import BLACK_SYSTEM, black_brief
from pyshirudo_redteam.application.external_attacks import insider_brief, outside_targets
from pyshirudo_redteam.application.external_attacks import planning_digest, white_brief
from pyshirudo_redteam.application.run import Adapters, Session
from pyshirudo_redteam.application.session import OUTSIDE
from pyshirudo_redteam.domain import external
from pyshirudo_redteam.domain.advisory import Advisory
from pyshirudo_redteam.domain.surface import Endpoint, Surface
from pyshirudo_redteam.infrastructure import account_file, settings_file
from pyshirudo_redteam.infrastructure.storage import ScriptStore
from pyshirudo_redteam.interface import tui


# -- stand-ins ------------------------------------------------------------------------

class PlanningModel:
    """Answers planning calls from a table, and counts every call."""

    name = "a-model"

    def __init__(self, feasible):
        self.feasible = set(feasible)
        self.calls = self.input_tokens = self.output_tokens = 0
        self.asked = []          # (kind, effort, advisory ids in the prompt)

    def ask(self, system, user, schema, effort=None):
        self.calls += 1
        if "plans" in schema["properties"]:
            ids = re.findall(r"^## Advisory (\S+)", user, re.M)
            self.asked.append(("plan", effort, ids))
            return {"plans": [{"advisory": advisory_id, "feasible": advisory_id in self.feasible,
                               "entry": "POST /upload" if advisory_id in self.feasible else "",
                               "reason": "an upload is parsed" if advisory_id in self.feasible
                               else "nothing takes such input"} for advisory_id in ids]}
        self.asked.append(("script", effort, []))
        return {"feasible": True, "reason": "upload a bad file", "entry": "POST /upload",
                "needs": "nothing", "own_server": False, "packages": [],
                "script": "print('attack')"}


class FakeCopies:
    """Two copies on which every script works plain and is stopped guarded.
    The guarded one says it loaded an enforcing upatch for GHSA-3."""

    plain, guarded = "plain", "guarded"
    started = 0

    def __enter__(self):
        FakeCopies.started += 1
        return self

    def __exit__(self, *error):
        pass

    def warm_up(self):
        return 1

    def loaded_upatches(self):
        return {"GHSA-3": ("lib-fix", "enforce")}

    single = False
    installed = []

    def packages_for(self, names, directory):
        if not names:
            return None, ""
        FakeCopies.installed.append(list(names))
        return "/packages/kept", ""

    def attack(self, script, copy_name, packages=None, state=None):
        return {"exploited": copy_name == "plain", "evidence": "seen"}, ""

    def guarded_log(self):
        return ""

    def refusals_since(self, earlier):
        return ["lib-fix"]

    def walk_through(self, copy_name):
        return 3, []

    def restart(self):
        pass


def ten_advisories():
    return [Advisory(f"GHSA-{number}", "lib", "1.0", summary="s", details="d",
                     names=[f"GHSA-{number}"]) for number in range(10)]


A_SURFACE = Surface(endpoints=[Endpoint("POST", "/upload", body_types=["multipart/form-data"]),
                               Endpoint("GET", "/admin", wants_credentials=True)],
                    found_by="api description", title="Shop")


def an_attack(tmp_path, model, box, earlier=()):
    store = ScriptStore(str(tmp_path / box))
    attack = ExternalAttack(box, model, store, lambda number: FakeCopies(), ten_advisories(),
                            surface=A_SURFACE, log=lambda line: None, earlier_scripts=earlier)
    return attack, store


def a_board_with_results():
    board = Board()
    board.package_count, board.advisory_count, board.surface = 29, 93, A_SURFACE
    board.replace_boxes([
        external.ExternalResult("GHSA-x", "p", "POST /in", box=external.BLACK_BOX,
                                upatch_mode="enforce", upatch_id="u", outcome=external.GOT_THROUGH,
                                attempts=2, plan="send a bad file", evidence="the secret came back",
                                traffic={"plain": {"steps": 20, "failed": []},
                                         "guarded": {"steps": 20, "failed": ["pay by card"]}}),
        external.ExternalResult("GHSA-y", "p", box=external.BLACK_BOX, plan="nothing takes it"),
        external.ExternalResult("GHSA-x", "p", "POST /in", box=external.WHITE_BOX,
                                upatch_mode="enforce", outcome=external.STOPPED, attempts=1,
                                blocked_by=["u"])])
    return board


class FakeSession:
    """Records what the keys asked for."""

    def __init__(self, board):
        self.board = board
        self.busy_with = None
        self.started = []

    def start(self, job, boxes=None):
        self.started.append((job, boxes))


# -- what each box is shown ---------------------------------------------------------------

def test_the_three_boxes_differ_only_in_what_the_attacker_is_shown():
    advisory = Advisory("GHSA-a", "lib", "1.0", summary="Bad parse", details="Details.",
                        names=["GHSA-a", "CVE-1"])
    (target,) = outside_targets([advisory], "digest")
    source = {"files": {"main.py": "PASSWORD = 'demo'\n"}, "sha256": "ab" * 32, "truncated": False}

    black = black_brief(target, advisory, A_SURFACE)
    assert "Bad parse" in black and "POST /upload" in black and "asks for credentials" in black
    insider = insider_brief(target, advisory, A_SURFACE, "A member of staff. Sign in at /login.")
    white = white_brief(target, advisory, A_SURFACE, source)
    assert black in insider and "A member of staff" in insider and "PASSWORD" not in insider
    assert black in white and "PASSWORD = 'demo'" in white
    # A member of the public may sign up; nothing more is granted.
    assert "make an account of your own" in BLACK_SYSTEM
    # A kept script is reused only while what the attacker was shown is unchanged.
    assert len({planning_digest(A_SURFACE), planning_digest(A_SURFACE, source),
                planning_digest(A_SURFACE, account="one"),
                planning_digest(A_SURFACE, account="two")}) == 4


# -- planning and reuse ---------------------------------------------------------------------

def test_planning_looks_at_a_package_once_and_only_what_has_a_way_in_gets_a_script(tmp_path):
    FakeCopies.started = 0
    model = PlanningModel(feasible=["GHSA-3"])
    attack, _ = an_attack(tmp_path, model, external.BLACK_BOX)
    results = attack.run(jobs=2)

    plans = [call for call in model.asked if call[0] == "plan"]
    scripts = [call for call in model.asked if call[0] == "script"]
    # Ten advisories: two planning calls and one script, not ten calls.
    assert sorted(len(ids) for _, _, ids in plans) == [2, PLAN_BATCH] and len(scripts) == 1
    assert {effort for _, effort, _ in plans} == {"low"}        # planning only reads
    assert scripts[0][1] is None                                # writing keeps the setting
    assert FakeCopies.started == 1                              # containers only where there is a way in
    by_id = {result.advisory_id: result for result in results}
    assert by_id["GHSA-3"].outcome == external.STOPPED
    # Which upatch answers it is what the guarded copy said, not what an operator said.
    assert (by_id["GHSA-3"].upatch_id, by_id["GHSA-3"].upatch_mode) == ("lib-fix", "enforce")
    assert by_id["GHSA-4"].outcome == external.NO_EXPLOIT and by_id["GHSA-4"].attempts == 0
    assert by_id["GHSA-4"].plan == "nothing takes such input"

    # Everything is kept: a second run asks no model at all.
    model.asked.clear()
    attack.run(jobs=2)
    assert model.asked == []


def test_what_worked_for_an_attacker_who_knew_less_is_tried_before_asking_a_model(tmp_path):
    black, black_store = an_attack(tmp_path, PlanningModel(feasible=["GHSA-3"]), external.BLACK_BOX)
    black.run(jobs=2)

    insider_model = PlanningModel(feasible=[])
    insider, _ = an_attack(tmp_path, insider_model, external.INSIDER_BOX, earlier=[black_store])
    by_id = {result.advisory_id: result for result in insider.run(jobs=2)}
    assert by_id["GHSA-3"].outcome == external.STOPPED and by_id["GHSA-3"].box == "insider"
    # The black box's script was reused: the insider's model wrote none, and
    # was not even asked to plan for that advisory.
    assert not [call for call in insider_model.asked if call[0] == "script"]
    planned = [advisory_id for _, _, ids in insider_model.asked for advisory_id in ids]
    assert "GHSA-3" not in planned and len(planned) == 9


# -- the session ----------------------------------------------------------------------------

def test_a_session_runs_one_job_at_a_time_and_keeps_the_other_boxes_results(tmp_path):
    release = threading.Event()
    asked = []

    def attack_from_outside(model, board, advisories, boxes):
        asked.append(boxes)
        release.wait(5)
        return [external.ExternalResult("GHSA-new", "p", box=boxes[0], attempts=1)]

    board = a_board_with_results()
    adapters = Adapters(read_lock=lambda: [], find_advisories=lambda packages: [],
                        make_model=lambda: "a model", attack_from_outside=attack_from_outside)
    session = Session(board, str(tmp_path), adapters)
    assert session.start(OUTSIDE, [external.BLACK_BOX])
    assert not session.start(OUTSIDE, [external.INSIDER_BOX])       # busy
    assert any("busy" in message for _, message in board.events)
    release.set()
    session.wait()
    assert session.busy_with is None and asked == [[external.BLACK_BOX]]
    # The black box was replaced; the white box's earlier result is still there.
    assert [result.advisory_id for result in board.in_box(external.BLACK_BOX)] == ["GHSA-new"]
    assert len(board.in_box(external.WHITE_BOX)) == 1

    # What the session found is there again the next time the board opens.
    again = Board()
    again.restore(report.read_last_report(str(tmp_path)))
    assert again.showing_last_run and len(again.results) == 2
    assert report.read_last_report(str(tmp_path / "nothing")) is None


# -- the account and the screen ---------------------------------------------------------------

def test_the_report_keeps_the_boxes_apart():
    board = a_board_with_results()
    black = board.account(external.BLACK_BOX)
    assert (black.reachable, black.working, black.no_exploit, black.got_through) == (2, 1, 1, ["GHSA-x"])
    assert (black.steps_guarded, black.failed_guarded) == (20, 1)
    assert board.account(external.WHITE_BOX).enforced_stopped == 1
    assert board.account(external.INSIDER_BOX) is None
    text = "\n".join(report.summary_lines(board))
    assert "BLACK BOX" in text and "WHITE BOX" in text and "INSIDER BOX" not in text


def test_a_frame_fits_the_terminal_whatever_its_size_on_every_tab():
    board = a_board_with_results()
    for tab in tui.TABS:
        for width, height in ((80, 24), (118, 36), (200, 60), (60, 12)):
            view = tui.View(tab=tab)
            view.cursor[tab] = 99                      # beyond the end: brought back in
            lines = tui.frame(board, width, height, view)
            assert len(lines) == height
            assert all(tui.visible(line) <= width for line in lines)
    text = "\n".join(tui.frame(board, 130, 40))
    assert "HTTP MITIGATION EVALUATION" in text
    assert "ORDINARY USE" in text and "nothing is running" in text
    assert "insider" in text and "none yet" in text
    assert "no way in" in text and "got through" in text and "▶" in text
    # The same board in Chinese: every line still fits, counting a Chinese character as two columns.
    for width in (80, 130):
        lines = tui.frame(board, width, 40, tui.View(), values={"language": "zh"})
        assert all(tui.visible(line) <= width for line in lines)
    text = "\n".join(lines)
    assert "HTTP 對照評估" in text and "內部人員" in text
    assert "沒有入口" in text and "仍可重現" in text


def test_the_board_shows_where_each_attack_is_while_it_runs(tmp_path):
    board = Board()
    seen = []

    class Watching:
        """The board, and a note of every stage an attack went through."""
        def begin_box(self, box, total):
            board.begin_box(box, total)

        def stopping(self):
            return board.stopping()

        def at(self, box, advisory_id, package, stage):
            seen.append((advisory_id, stage))
            board.at(box, advisory_id, package, stage)

        def put(self, result):
            board.put(result)

    store = ScriptStore(str(tmp_path / "black"))
    attack = ExternalAttack(external.BLACK_BOX, PlanningModel(feasible=["GHSA-3"]), store,
                            lambda number: FakeCopies(), ten_advisories(), surface=A_SURFACE,
                            log=lambda line: None, watch=Watching())
    attack.run(jobs=1)
    # The one advisory with a way in went through every stage, in order.
    stages = [stage for advisory_id, stage in seen if advisory_id == "GHSA-3"]
    assert stages == [external.PLANNING, external.QUEUED, external.WRITING, external.STARTING,
                      external.ON_PLAIN + " (try 1 of 3)", external.ON_GUARDED,
                      external.ORDINARY_USE]
    # Each result is on show the moment its attack is over, and nothing is left in hand.
    assert len(board.results) == 10 and board.in_hand() == []

    # While a box runs: a bar with what is done, and the attacks being made above the results.
    board.begin_box("insider", 12)
    board.at("insider", "GHSA-7", "lib", external.WRITING)
    board.at("insider", "GHSA-8", "lib", external.QUEUED)
    text = "\n".join(tui.frame(board, 140, 40))
    assert "0/12 done · 1 attacking · 1 waiting" in text
    assert "IN PROGRESS" in text and "a model writes the attack" in text
    text = "\n".join(tui.frame(board, 140, 40, values={"language": "zh"}))
    assert "完成 0/12" in text and "模型撰寫攻擊腳本" in text
    board.nothing_in_hand()
    assert "nothing is running" in "\n".join(tui.frame(board, 140, 40))


def test_a_running_box_shows_only_this_run_and_a_stop_keeps_what_it_did_not_reach(tmp_path):
    board = a_board_with_results()             # black: GHSA-x got through, GHSA-y no way in
    board.begin_box(external.BLACK_BOX, 10)
    assert board.in_box(external.BLACK_BOX) == []           # last run's results are put away
    assert len(board.in_box(external.WHITE_BOX)) == 1       # other boxes stay
    new = external.ExternalResult("GHSA-x", "p", box=external.BLACK_BOX, outcome=external.STOPPED,
                                  attempts=1, entry="POST /in")
    board.put(new)
    assert board.progress[external.BLACK_BOX]["done"] == 1
    board.stop_requested = True
    board.end_box(external.BLACK_BOX, [new], stopped=True)
    black = {result.advisory_id: result.outcome for result in board.in_box(external.BLACK_BOX)}
    assert black == {"GHSA-x": external.STOPPED, "GHSA-y": external.NO_EXPLOIT}
    assert board.progress == {}

    # Asked to stop, a run starts no new attack.
    store = ScriptStore(str(tmp_path / "black"))
    board = Board()
    board.stop_requested = True
    attack = ExternalAttack(external.BLACK_BOX, PlanningModel(feasible=["GHSA-3"]), store,
                            lambda number: FakeCopies(), ten_advisories(), surface=A_SURFACE,
                            log=lambda line: None, watch=board)
    assert attack.run(jobs=2) == []


def test_the_filter_and_the_colours_of_a_rate():
    board = a_board_with_results()
    view = tui.View()
    assert len(tui.attack_rows(board, view)) == 3
    tui.press("f", view, FakeSession(board))
    assert view.filter == "worked" and len(tui.attack_rows(board, view)) == 2
    tui.press("f", view, FakeSession(board))
    assert [result.advisory_id for result in tui.attack_rows(board, view)] == ["GHSA-x"]
    assert "showing what got through" in "\n".join(tui.frame(board, 140, 40, view))
    # 80% stopped is a warning, not an alarm; a few failed requests in a hundred are.
    assert "\x1b[33m" in tui.percent(80, 100) and "\x1b[32m" in tui.percent(96, 100)
    assert "\x1b[1;31m" in tui.percent(70, 100) and "\x1b[1;31m" in tui.percent(8, 100, False)


def test_stop_is_asked_once_and_only_while_a_job_runs(tmp_path):
    board = Board()
    adapters = Adapters(read_lock=lambda: [], find_advisories=lambda packages: [],
                        make_model=lambda: None, attack_from_outside=lambda *a: [])
    session = Session(board, str(tmp_path), adapters)
    assert not session.ask_to_stop()                         # nothing runs
    session.busy_with = OUTSIDE
    assert session.ask_to_stop() and board.stopping() and not session.ask_to_stop()


def test_leaving_in_the_middle_stops_the_job_and_its_report_is_written(tmp_path):
    under_way = threading.Event()

    def attack_from_outside(model, board, advisories, boxes):
        under_way.set()
        for _ in range(500):                     # the attack under way, until asked to stop
            if board.stopping():
                break
            time.sleep(0.01)
        result = external.ExternalResult("GHSA-done", "p", box=boxes[0], attempts=1)
        board.end_box(boxes[0], [result], stopped=board.stopping())
        return [result]

    board = Board()
    adapters = Adapters(read_lock=lambda: [], find_advisories=lambda packages: [],
                        make_model=lambda: None, attack_from_outside=attack_from_outside)
    session = Session(board, str(tmp_path), adapters)
    assert not session.finish()                              # nothing runs: nothing to wait for
    session.start(OUTSIDE, [external.BLACK_BOX])
    assert under_way.wait(5)
    assert session.finish() and session.busy_with is None
    # What was done before leaving is on the board and in the report.
    kept = report.read_last_report(str(tmp_path))
    assert [r["advisory_id"] for r in kept["boxes"][external.BLACK_BOX]["results"]] == ["GHSA-done"]
    assert any(message.startswith("stopping:") for _, message in board.events)


def test_chinese_takes_two_columns():
    assert tui.visible("黑箱") == 4 and tui.pad("黑箱", 6) == "黑箱  "
    assert tui.visible(tui.clip("內部人員的特權帳號", 7)) <= 7


def test_clip_keeps_colour_codes_whole():
    cut = tui.clip(tui.red("abcdef") + "ghij", 5)
    assert tui.visible(cut) == 5 and tui.clip("short", 10) == "short"


def test_keys_typed_together_are_told_apart():
    assert tui.split_keys("\x1b3") == ["\x1b", "3"]
    assert tui.split_keys("j\x1b[B\x1b[6~q") == ["j", "\x1b[B", "\x1b[6~", "q"]


def test_keys_move_open_and_start_attacks():
    board = a_board_with_results()
    session = FakeSession(board)
    view = tui.View()

    assert not tui.press("\r", view, session) and view.detail       # Enter opens the attack
    detail = "\n".join(tui.frame(board, 120, 40, view))
    assert "the attacker's plan" in detail and "the secret came back" in detail
    assert "failed: pay by card" in detail
    tui.press("\x1b", view, session)
    assert not view.detail                                           # Esc goes back
    tui.press("2", view, session)
    assert view.tab == tui.EVENTS
    tui.press("\t", view, session)
    assert view.tab == tui.SETTINGS

    tui.press("x", view, session)
    assert view.choosing_boxes and "attack from outside as" in tui.frame(board, 120, 40, view)[-1]
    tui.press("b", view, session)                                    # the menu's answer
    tui.press("x", view, session)
    tui.press("a", view, session)
    tui.press("x", view, session)
    tui.press("z", view, session)                                    # any other key cancels
    assert session.started == [("outside", [external.BLACK_BOX]), ("outside", list(external.BOXES))]

    tui.press("?", view, session)
    assert view.help and "What this board shows" in "\n".join(tui.frame(board, 120, 44, view))
    assert not tui.press("q", view, session) and not view.help       # q only closed the help
    assert tui.press("q", view, session)                             # now it quits


def test_settings_are_changed_on_the_board_and_kept(tmp_path, monkeypatch):
    monkeypatch.setenv("PYSHIRUDO_REDTEAM_HOME", str(tmp_path / "home"))
    values = settings_file.load()
    assert values["port"] == 8770 and values["again"] is False
    # What it has to be told comes from no operator: an image and env files.
    assert "data" not in values and values["guarded_env"].endswith("target.env")

    board = a_board_with_results()
    session = FakeSession(board)
    applied = []
    view = tui.View()
    tui.press("3", view, session, values)
    shown = "\n".join(tui.frame(board, 140, 44, view, values=values))
    assert values["language"] == "zh"                       # the board starts in Chinese
    assert "服務的 Docker 映像" in shown and "pyshirudo-shop" in shown
    values["language"] = "en"
    shown = "\n".join(tui.frame(board, 140, 44, view, values=values))
    assert "the service's Docker image" in shown

    for _ in range(settings_file.ORDER.index("port")):
        tui.press("j", view, session, values)
    tui.press("\r", view, session, values)                           # start typing
    for key in "80x":
        tui.press(key, view, session, values)
    tui.press("\r", view, session, values)
    assert view.typing == "80x" and "whole number" in view.typing_error
    tui.press("\x7f", view, session, values)                         # backspace
    tui.press("\r", view, session, values, lambda s, v: applied.append(dict(v)))
    assert view.typing is None and values["port"] == 80
    assert settings_file.load()["port"] == 80 and applied[-1]["port"] == 80
    tui.press("\r", view, session, values)
    tui.press("9", view, session, values)
    tui.press("\x1b", view, session, values)                         # Esc leaves it as it was
    assert values["port"] == 80 and view.typing is None


def test_starting_over_asks_first_and_keeps_what_the_user_gave(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("PYSHIRUDO_REDTEAM_HOME", str(home))
    (home / "source").mkdir(parents=True)
    (home / "source" / "app.py").write_text("APP = 1\n")
    (home / "account.txt").write_text("a staff account\n")
    (home / "external-black").mkdir()
    (home / "report.json").write_text("{}")
    settings_file.save(settings_file.load())

    board = a_board_with_results()
    session = FakeSession(board)
    view = tui.View()
    tui.press("D", view, session)
    assert view.confirming_start_over and "Remove generated evaluation scripts and reports?" in tui.frame(board, 140, 40, view)[-1]
    tui.press("n", view, session)                                    # any other key: no
    assert board.results and (home / "report.json").exists()
    tui.press("D", view, session)
    tui.press("y", view, session)
    assert not board.results
    assert sorted(path.name for path in home.iterdir()) == ["account.txt", "settings.json", "source"]


def test_the_account_file_counts_only_what_the_user_wrote(tmp_path):
    path = tmp_path / "out" / "account.txt"
    account_file.prepare(str(path))
    assert account_file.read(str(path)) is None                      # only the note
    assert oct(path.stat().st_mode)[-3:] == "600"                    # it may hold a password
    path.write_text(path.read_text() + "\nA member of staff.\n# a comment\nSign in at /login.\n")
    assert account_file.read(str(path)) == "A member of staff.\nSign in at /login."


def test_a_script_gets_the_packages_it_asked_for_and_they_are_kept_with_it(tmp_path):
    class Asks(PlanningModel):
        def ask(self, system, user, schema, effort=None):
            answer = super().ask(system, user, schema, effort)
            if "script" in answer:
                answer["packages"] = ["pyjwt==2.8.0", "pillow"]
            return answer

    FakeCopies.installed = []
    attack, store = an_attack(tmp_path, Asks({"GHSA-1", "GHSA-2"}), external.BLACK_BOX)
    results = attack.run(jobs=1)
    worked = [result for result in results if result.worked()]
    assert worked and FakeCopies.installed
    assert all(names == ["pyjwt==2.8.0", "pillow"] for names in FakeCopies.installed)
    assert store.working_script(worked[0].advisory_id)["packages"] == ["pyjwt==2.8.0", "pillow"]


def test_with_one_address_an_attack_that_works_there_got_through(tmp_path):
    class OnlyOne(FakeCopies):
        single = True

        def attack(self, script, copy_name, packages=None, state=None):
            return {"exploited": True, "evidence": "seen on the one address"}, ""

    store = ScriptStore(str(tmp_path / "black"))
    attack = ExternalAttack(external.BLACK_BOX, PlanningModel({"GHSA-1"}), store,
                            lambda number: OnlyOne(),
                            ten_advisories(), surface=A_SURFACE, log=lambda line: None,
                            where=external_attacks.GIVEN)
    worked = [result for result in attack.run(jobs=1) if result.worked()]
    assert worked and all(result.outcome == external.GOT_THROUGH for result in worked)
    assert set(worked[0].traffic) == {"guarded"}       # one service was walked through, once


# -- the fixed release -----------------------------------------------------------------------

class WithAFixedRelease(FakeCopies):
    """Three copies. ``works_on_fixed`` says, script by script, whether a
    script that works on the plain copy does so on the fixed release too."""

    fixed = "fixed"
    works_on_fixed = {}
    fixed_asked = []            # (package, version) each time the third copy was started
    attacked = []               # the copy of each attack, in order
    ordinary_on_fixed = (3, [])

    def fixed_copy(self, package, version):
        self.fixed_asked.append((package, version))
        return self.fixed, ""

    def wait_until_answering(self, copy_name):
        return True

    def walk_through(self, copy_name):
        return self.ordinary_on_fixed if copy_name == self.fixed else (3, [])

    def attack(self, script, copy_name, packages=None, state=None):
        self.attacked.append(copy_name)
        if copy_name == self.fixed:
            works = self.works_on_fixed.get(script, False)
            return {"exploited": works, "evidence": "seen on the fixed release" if works
                    else "the fixed release refused it"}, "its output"
        return {"exploited": copy_name == "plain", "evidence": "seen"}, ""


class Rewriting(PlanningModel):
    """Writes ``first`` and then, each time it is asked to correct, the next of ``later``."""

    def __init__(self, feasible, first, later=()):
        super().__init__(feasible)
        self.scripts = [first, *later]
        self.corrections = []          # what it was told with each request for a correction

    def ask(self, system, user, schema, effort=None):
        answer = super().ask(system, user, schema, effort)
        if "script" in answer:
            if "Your previous script" in user:
                self.corrections.append(user)
            answer["script"] = self.scripts.pop(0) if self.scripts else ""
            answer["feasible"] = bool(answer["script"])
        return answer


def with_a_fixed_release(tmp_path, model, copies=WithAFixedRelease, fixed="1.1", **settings):
    copies.fixed_asked, copies.attacked = [], []
    advisories = [Advisory("GHSA-3", "lib", "1.0", summary="s", details="d", names=["GHSA-3"],
                           fixed=fixed)]
    store = ScriptStore(str(tmp_path / "black"))
    stages = []

    class Watching(external_attacks.NobodyWatching):
        def at(self, box, advisory_id, package, stage):
            stages.append(stage)

    attack = ExternalAttack(external.BLACK_BOX, model, store, lambda number: copies(), advisories,
                            surface=A_SURFACE, log=lambda line: None, watch=Watching(), **settings)
    return attack, store, stages


def test_an_attack_that_does_not_work_on_the_fixed_release_is_confirmed(tmp_path):
    WithAFixedRelease.works_on_fixed = {}
    attack, _, stages = with_a_fixed_release(tmp_path, PlanningModel({"GHSA-3"}))
    (result,) = attack.run(jobs=1)
    # The third copy has that one dependency at the release that fixes the advisory.
    assert WithAFixedRelease.fixed_asked == [("lib", "1.1")]
    assert WithAFixedRelease.attacked == ["plain", "fixed", "guarded"]
    assert (result.outcome, result.on_fixed) == (external.STOPPED, external.FIXED_ABSENT)
    assert result.fixed_release == "lib 1.1" and result.confirmed()
    assert result.fixed_evidence == "the fixed release refused it"
    assert result.traffic["fixed"] == {"steps": 3, "failed": []}
    assert stages.index(external.ON_FIXED) < stages.index(external.ON_GUARDED)
    total = external.account([result])
    assert (total.working, total.confirmed, total.confirmed_stopped, total.unchecked) == (1, 1, 1, 0)
    assert (total.confirmed_enforced, total.confirmed_enforced_stopped) == (1, 1)
    # The attacker is told of the fixed release and of this check before it writes.
    assert "Fixed in: lib 1.1" in black_brief(attack.targets()[0], attack.advisories[0], A_SURFACE)
    assert "at that fixed release" in BLACK_SYSTEM


def test_a_script_that_works_on_the_fixed_release_too_is_not_this_advisory(tmp_path):
    WithAFixedRelease.works_on_fixed = {"first": True, "second": True}
    model = Rewriting({"GHSA-3"}, "first", ["second"])
    attack, store, _ = with_a_fixed_release(tmp_path, model, attempts=2)
    (result,) = attack.run(jobs=1)
    # The model was told why, and its second script was no better: nothing is
    # counted for this advisory, and the guarded copy was never attacked.
    assert len(model.corrections) == 1 and "lib 1.1, the release that fixes" in model.corrections[0]
    assert "guarded" not in WithAFixedRelease.attacked
    assert (result.outcome, result.on_fixed) == (external.NOT_SPECIFIC, external.FIXED_PRESENT)
    assert not result.worked() and result.attempts == 2
    assert result.evidence == "seen" and result.fixed_evidence == "seen on the fixed release"
    total = external.account([result])
    assert (total.working, total.no_exploit, total.not_specific) == (0, 0, ["GHSA-3"])
    text = "\n".join(report.box_lines([result], total, external.BLACK_BOX))
    assert "worked on the fixed release as well (not counted):" in text and "GHSA-3" in text

    # It is kept: a second run asks no model, starts nothing, and says the same.
    assert store.working_script("GHSA-3") is None
    model.asked.clear()
    started = FakeCopies.started
    (again,) = attack.run(jobs=1)
    assert model.asked == [] and FakeCopies.started == started
    assert (again.outcome, again.fixed_release, again.attempts) == (external.NOT_SPECIFIC, "lib 1.1", 2)
    # On the board, in both languages.
    board = Board()
    board.replace_boxes([again])
    assert "fixed too" in "\n".join(tui.frame(board, 140, 40))
    assert "修正版也成立" in "\n".join(tui.frame(board, 140, 40, values={"language": "zh"}))
    view = tui.View(detail=True)
    detail = "\n".join(tui.frame(board, 140, 40, view))
    assert "on the fixed release (lib 1.1)" in detail and "works there just the same" in detail


def test_a_corrected_script_that_the_fix_stops_is_confirmed(tmp_path):
    WithAFixedRelease.works_on_fixed = {"first": True}
    model = Rewriting({"GHSA-3"}, "first", ["second"])
    attack, store, _ = with_a_fixed_release(tmp_path, model)
    (result,) = attack.run(jobs=1)
    assert WithAFixedRelease.attacked == ["plain", "fixed", "plain", "fixed", "guarded"]
    assert (result.outcome, result.on_fixed, result.attempts) == (
        external.STOPPED, external.FIXED_ABSENT, 2)
    assert store.working_script("GHSA-3")["script"] == "second"


def test_a_fixed_copy_that_does_not_do_ordinary_work_says_nothing(tmp_path):
    class Broken(WithAFixedRelease):
        ordinary_on_fixed = (3, ["pay by card"])

    attack, _, _ = with_a_fixed_release(tmp_path, PlanningModel({"GHSA-3"}), copies=Broken)
    (result,) = attack.run(jobs=1)
    # The script was not run there: it would fail on a broken service whatever it is.
    assert Broken.attacked == ["plain", "guarded"]
    assert (result.outcome, result.on_fixed) == (external.STOPPED, external.FIXED_NO_RESULT)
    assert "does not do the service's ordinary work (pay by card)" in result.fixed_evidence
    total = external.account([result])
    assert (total.working, total.confirmed, total.unchecked) == (1, 0, 1)

    class NotBuilt(WithAFixedRelease):
        def fixed_copy(self, package, version):
            return None, "could not install lib 1.1: no matching distribution"

    attack, _, _ = with_a_fixed_release(tmp_path / "other", PlanningModel({"GHSA-3"}), copies=NotBuilt)
    (result,) = attack.run(jobs=1)
    assert (result.outcome, result.on_fixed) == (external.STOPPED, external.FIXED_NO_RESULT)
    assert result.fixed_evidence.startswith("could not install lib 1.1")


def test_without_a_fixed_release_or_with_the_check_off_no_third_copy_is_started(tmp_path):
    attack, _, stages = with_a_fixed_release(tmp_path / "a", PlanningModel({"GHSA-3"}), fixed="")
    (result,) = attack.run(jobs=1)
    assert WithAFixedRelease.fixed_asked == [] and external.ON_FIXED not in stages
    assert (result.outcome, result.fixed_release, result.on_fixed) == (external.STOPPED, "", "")

    attack, _, _ = with_a_fixed_release(tmp_path / "b", PlanningModel({"GHSA-3"}), check_fixed=False)
    (result,) = attack.run(jobs=1)
    assert WithAFixedRelease.fixed_asked == [] and result.outcome == external.STOPPED
    assert external.account([result]).unchecked == 1
