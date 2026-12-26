"""The red team's interactive board, for a terminal.

Standard library only: ANSI escapes on the alternate screen, redrawn a few
times a second from the Board.

    1 2 3 / Tab   the three tabs: Attacks, Events, Settings
    ↑ ↓ / j k     move the cursor          PgUp PgDn   a page at a time
    Enter         open what the cursor is on       Esc   back
    x             attack from outside: then b black, n insider, w white, a all
    s             stop: no new attack starts, those under way finish
    f             filter the results: all, what worked, what got through
    D             start over: remove everything the red team wrote (asks first)
    q             quit

On the Settings tab, Enter changes the setting under the cursor: type the
new value, Enter keeps it, Esc leaves it as it was.

``frame`` builds the whole screen as a list of lines and touches nothing,
so it can be tested. ``Screen`` draws it, reads the keys and starts jobs on
the session.
"""

import os
import select
import shutil
import sys
import re
import threading
import time
import unicodedata

from dataclasses import dataclass, field

from ..application import session as jobs
from ..domain.external import BLACK_BOX, BOXES, INSIDER_BOX, NEEDS_NOTHING, NEEDS_OWN_ACCOUNT
from ..domain.external import FIXED_ABSENT, FIXED_PRESENT, NOT_SPECIFIC
from ..domain.external import GUARDED_UNKNOWN, PLANNING, WAITING, WHITE_BOX
from ..infrastructure import settings_file

try:
    import termios
    import tty
except ImportError:      # not a POSIX terminal: the board still draws, without keys
    termios = None
    tty = None

USE_COLOUR = not os.environ.get("NO_COLOR")
RESET = "\x1b[0m"


# -- colour ---------------------------------------------------------------------

def paint(code, text):
    if not USE_COLOUR:
        return text
    return f"\x1b[{code}m{text}{RESET}"


def bold(text):
    return paint("1", text)


def dim(text):
    return paint("2", text)


def green(text):
    return paint("32", text)


def red(text):
    return paint("1;31", text)


def yellow(text):
    return paint("33", text)


def cyan(text):
    return paint("36", text)


def inverse(text):
    return paint("7", text)


# -- measuring and cutting text that holds escape sequences ------------------------
# A Chinese character takes two columns on a terminal; widths are counted in columns.

def _pieces(text):
    """Split into (is_escape, piece) pairs."""
    pieces = []
    position = 0
    while position < len(text):
        if text[position] == "\x1b":
            end = text.find("m", position)
            if end == -1:
                end = len(text) - 1
            pieces.append((True, text[position:end + 1]))
            position = end + 1
        else:
            pieces.append((False, text[position]))
            position += 1
    return pieces


def columns(character):
    return 2 if unicodedata.east_asian_width(character) in ("W", "F") else 1


def visible(text):
    """How many columns the text takes on screen."""
    return sum(columns(piece) for is_escape, piece in _pieces(text) if not is_escape)


def clip(text, width):
    """Cut to ``width`` columns, keeping escape sequences whole."""
    if visible(text) <= width:
        return text
    kept = []
    used = 0
    for is_escape, piece in _pieces(text):
        if not is_escape:
            if used + columns(piece) > width - 1:
                break
            used += columns(piece)
        kept.append(piece)
    return "".join(kept) + "…" + (RESET if USE_COLOUR else "")


def pad(text, width):
    """``text`` cut or filled with spaces to exactly ``width`` columns. Plain
    text is cut without a colour reset, so that the colour of the row it
    sits in carries on past it."""
    text = str(text)
    if visible(text) > width:
        if "\x1b" in text:
            text = clip(text, width)
        else:
            kept, used = "", 0
            for character in text:
                if used + columns(character) > width - 1:
                    break
                kept += character
                used += columns(character)
            text = kept + "…"
    return text + " " * max(0, width - visible(text))


def side_by_side(left, right, left_width):
    padding = max(1, left_width - visible(left))
    return left + " " * padding + right


# -- words, in the language the settings ask for --------------------------------------

LANGUAGE = {"now": "en"}      # set by frame() from the settings on every draw

WORDS = {
    "en": {
        "title": " pyshirudo HTTP mitigation evaluation ", "idle_phase": "idle",
        "chain": "chain {p} locked packages · {a} advisories · {s}",
        "seen": "{n} endpoints seen from outside, {o} open", "not_seen": "the service has not been looked at yet",
        "usage": "model {c} calls · {i} in / {o} out tokens", "usage_none": "no model calls yet",
        "nothing_running": "nothing is running · press x to attack",
        "progress": "{done}/{total} done · {active} attacking · {waiting} waiting · {took}",
        "left": " · about {m} min left", "planning_now": "planning which advisories have a way in",
        "stopping": "stopping: those under way finish first",
        "over_http": " HTTP MITIGATION EVALUATION", "over_http_hint": "   enforcing upatches · preliminary results",
        "none_yet": "  none yet (press x)",
        "box_rest": "· {w} of {r} advisories could be exploited on the unpatched service",
        "box_confirmed": " · {c} of them confirmed against the fixed release",
        "ordinary": " ORDINARY USE", "ordinary_hint": "   observed failures in the demo traffic script",
        "running_service": "the running service", "starts_first": "  starts with the first attack",
        "rounds": "· {rate} req/s, {n} rounds", "lost": " · {n} rounds lost",
        "after_attack": "after an attack, guarded", "unpatched_copy": "· unpatched copy: {f}/{s}",
        "in_progress": " IN PROGRESS", "more": "   … and {n} more",
        "last_run": " these are the last session's results · press x to attack again",
        "tab_attacks": "Attacks", "tab_events": "Events", "tab_settings": "Settings",
        "col_box": "box", "col_advisory": "advisory", "col_entry": "entry point", "col_needs": "needs",
        "col_upatch": "upatch", "col_outcome": "outcome", "col_package": "package", "col_stage": "stage",
        "col_for": "for",
        "filter_all": "showing all", "filter_worked": "showing what worked", "filter_through": "showing what got through",
        "filter_hint": " (f to change)",
        "nothing_attacked": "nothing has been attacked yet: press x", "nothing_matches": "nothing matches this filter (f)",
        "latest": " LATEST",
        "o_stopped": "not reproduced", "o_got_through": "got through", "o_error": "error",
        "o_unknown": "undetermined",
        "o_not_specific": "fixed too",
        "o_refused_unseen": "refused, same",
        "o_tried": "tried, failed", "o_no_way": "no way in",
        "needs_nothing": "nothing", "needs_own": "own registered account",
        "box_black": "black", "box_insider": "insider", "box_white": "white",
        "box_black_note": "any member of the public, with an account of their own if sign-up is open",
        "box_insider_note": "no source, but a privileged account the user provided",
        "box_white_note": "the attacker read the application's source",
        "d_package": "package", "d_entry": "entry", "d_needs": "needs", "d_upatch": "upatch", "d_outcome": "outcome",
        "d_none_found": "none found", "d_attempts": "   after {n} attempt(s)",
        "d_no_upatch": "none loaded for it", "d_not_looked": "not looked up: the advisory was not attacked",
        "d_plan": "   the attacker's plan", "d_plain": "   on the plain copy", "d_guarded": "   on the guarded copy",
        "d_fixed": "   on the fixed release ({r})",
        "f_absent": "it does not work there: the fix makes the difference, so this is the advisory's vulnerability",
        "f_present": "it works there just the same: what the script observes is not this vulnerability",
        "f_none": "nothing could be learned there, so this exploit is unchecked",
        "d_refusing": "   upatches seen refusing: ", "d_traffic": "   ordinary traffic afterwards, {c} copy: {s} steps, failed: {f}",
        "d_failed_none": "none", "c_plain": "plain", "c_guarded": "guarded",
        "d_chain": "what the foothold led to ({n} further step(s))",
        "d_chain_cut": "cut off at step {n} on the guarded copy",
        "d_chain_whole": "the whole chain still reached on the guarded copy",
        "d_chain_unknown": "guarded depth undetermined",
        "s_setting": "setting", "s_value": "value", "s_what": "what it is",
        "confirm": " Remove generated evaluation scripts and reports? ",
        "confirm_keys": "y yes · any other key no", "confirm_kept": "   your source folder, account file and settings stay",
        "new_value": " new value: ", "typing_keys": "   Enter keep · Esc leave as it was",
        "choose": " attack from outside as:",
        "choose_keys": "  b black (any member of the public) · n insider (a staff account) · w white (the source) · a all · Esc cancel",
        "back_any": " press any key to go back", "working": " attacking from outside …", "idle": " idle",
        "stopping_footer": " stopping …",
        "keys_detail": "   Esc back · ? help · q quit",
        "keys_settings": "   ↑↓ move · Enter change · 1 2 3 tabs · ? help · q quit",
        "keys_main": "   x attack · s stop · f filter · ↑↓ move · Enter open · 1 2 3 tabs · D start over · ? help · q quit",
        "keys_main_idle": "   x attack · f filter · ↑↓ move · Enter open · 1 2 3 tabs · D start over · ? help · q quit",
    },
    "zh": {
        "title": " pyshirudo HTTP 緩解效果評估 ", "idle_phase": "待命",
        "chain": "依賴鏈 {p} 個鎖定套件 · {a} 個公告 · {s}",
        "seen": "從外部看到 {n} 個端點，{o} 個不需登入", "not_seen": "還沒從外部看過這個服務",
        "usage": "模型呼叫 {c} 次 · 輸入 {i} / 輸出 {o} token", "usage_none": "還沒有呼叫模型",
        "nothing_running": "目前沒有在跑 · 按 x 開始攻擊",
        "progress": "完成 {done}/{total} · 攻擊中 {active} · 排隊 {waiting} · 已 {took}",
        "left": " · 約剩 {m} 分鐘", "planning_now": "規劃中：判斷哪些公告有入口",
        "stopping": "停止中：進行中的會先打完",
        "over_http": " HTTP 對照評估", "over_http_hint": "   有強制 upatch 的案例 · 初步結果",
        "none_yet": "  還沒跑（按 x）",
        "box_rest": "· {r} 個公告裡，{w} 個在未修補的服務上打得通",
        "box_confirmed": " · 其中 {c} 個經修正版確認",
        "ordinary": " 正常使用", "ordinary_hint": "   示範流量腳本中觀察到的失敗",
        "running_service": "示範服務", "starts_first": "  第一次評估時開始",
        "rounds": "· 每秒 {rate} 個請求，{n} 輪", "lost": " · {n} 輪失敗",
        "after_attack": "攻擊後，受保護副本", "unpatched_copy": "· 未修補副本：{f}/{s}",
        "in_progress": " 進行中", "more": "   … 還有 {n} 個",
        "last_run": " 這是上一次的結果 · 按 x 重新攻擊",
        "tab_attacks": "案例", "tab_events": "事件", "tab_settings": "設定",
        "col_box": "等級", "col_advisory": "公告", "col_entry": "入口", "col_needs": "需要",
        "col_upatch": "upatch", "col_outcome": "結果", "col_package": "套件", "col_stage": "階段",
        "col_for": "已花",
        "filter_all": "顯示全部", "filter_worked": "只顯示打得通的", "filter_through": "只顯示穿過的",
        "filter_hint": "（f 切換）",
        "nothing_attacked": "還沒攻擊過：按 x", "nothing_matches": "這個篩選下沒有東西（f）",
        "latest": " 最新事件",
        "o_stopped": "未重現", "o_got_through": "仍可重現", "o_error": "錯誤",
        "o_unknown": "無法判定",
        "o_not_specific": "修正版也成立",
        "o_refused_unseen": "有攔沒變",
        "o_tried": "試過、沒成功", "o_no_way": "沒有入口",
        "needs_nothing": "不需要", "needs_own": "自己註冊的帳號",
        "box_black": "黑箱", "box_insider": "內部人員", "box_white": "白箱",
        "box_black_note": "一般大眾，開放註冊時有自己的帳號",
        "box_insider_note": "沒有源碼，但有使用者提供的特權帳號",
        "box_white_note": "攻擊者讀過應用程式源碼",
        "d_package": "套件", "d_entry": "入口", "d_needs": "需要", "d_upatch": "upatch", "d_outcome": "結果",
        "d_none_found": "沒找到", "d_attempts": "   試了 {n} 次",
        "d_no_upatch": "沒有載入對應的 upatch", "d_not_looked": "沒查：這個公告沒有被攻擊",
        "d_plan": "   攻擊者的計畫", "d_plain": "   在未修補副本上", "d_guarded": "   在受保護副本上",
        "d_fixed": "   在修正版上（{r}）",
        "f_absent": "在那裡打不通：差別就在修補，所以打到的是這則公告的漏洞",
        "f_present": "在那裡一樣判定成功：腳本看到的不是這則公告的漏洞",
        "f_none": "那裡得不到結果，所以這個攻擊未經確認",
        "d_refusing": "   看到攔截的 upatch：", "d_traffic": "   攻擊後的正常流量，{c}副本：{s} 步，失敗：{f}",
        "d_failed_none": "無", "c_plain": "未修補", "c_guarded": "受保護",
        "d_chain": "打通之後串連到的（再 {n} 步）",
        "d_chain_cut": "在受保護副本上第 {n} 步被切斷",
        "d_chain_whole": "受保護副本上整條串連一樣打得到",
        "d_chain_unknown": "防護版深度無法判定",
        "s_setting": "設定", "s_value": "值", "s_what": "說明",
        "confirm": " 刪除產生的評估腳本和報告？",
        "confirm_keys": "y 確定 · 其他鍵取消", "confirm_kept": "   你的源碼資料夾、帳號檔和設定會保留",
        "new_value": " 新的值：", "typing_keys": "   Enter 保留 · Esc 不改",
        "choose": " 以哪個等級從外部攻擊：",
        "choose_keys": "  b 黑箱（一般大眾） · n 內部人員（員工帳號） · w 白箱（有源碼） · a 全部 · Esc 取消",
        "back_any": " 按任意鍵返回", "working": " 從外部攻擊中 …", "idle": " 待命",
        "stopping_footer": " 停止中 …",
        "keys_detail": "   Esc 返回 · ? 說明 · q 離開",
        "keys_settings": "   ↑↓ 移動 · Enter 修改 · 1 2 3 分頁 · ? 說明 · q 離開",
        "keys_main": "   x 攻擊 · s 停止 · f 篩選 · ↑↓ 移動 · Enter 開啟 · 1 2 3 分頁 · D 重新開始 · ? 說明 · q 離開",
        "keys_main_idle": "   x 攻擊 · f 篩選 · ↑↓ 移動 · Enter 開啟 · 1 2 3 分頁 · D 重新開始 · ? 說明 · q 離開",
    },
}

# Where an attack is (domain/external.py), in words.
STAGE_WORDS = {
    "planning: is there a way in?": "規劃：有沒有入口？", "queued": "排隊中",
    "a model writes the attack": "模型撰寫攻擊腳本", "starting two copies of the service": "啟動兩個服務副本",
    "attacking the unpatched copy": "攻擊未修補副本", "a model corrects the attack": "模型修正攻擊腳本",
    "checking against the fixed release": "對照修正版",
    "attacking the guarded copy": "攻擊受保護副本", "ordinary use, after the attack": "攻擊後的正常流量",
    "a model writes the next step of the chain": "模型撰寫下一步串連",
    "the chain, on the unpatched copy": "串連：未修補副本",
    "the chain, on the guarded copy": "串連：受保護副本",
}

SETTING_WORDS = {
    "language": "看板語言：zh 或 en", "image": "服務的 Docker 映像",
    "guarded_env": "帶 pyshirudo 啟動服務的 env 檔", "plain_env": "不帶 pyshirudo 的 env 檔（留空：不需要）",
    "plain_url": "線上「沒有」pyshirudo 的服務網址，直接打它（留空：自己起副本）",
    "guarded_url": "線上「有」pyshirudo 的服務網址，直接打它（留空：自己起副本）",
    "guarded_log": "那個受保護服務的日誌檔，或 docker:<容器名>，用來讀它載入與擋下了什麼",
    "runner_image": "不自己起服務時，攻擊腳本用的映像",
    "lock": "服務的依賴鎖定檔", "shop": "線上的服務，用來送正常流量", "port": "服務在容器內聽的埠",
    "traffic": "服務的流量腳本，或 none", "source": "白箱的源碼資料夾（留空：用這裡的）",
    "account": "內部人員的帳號檔（留空：用這裡的）", "backend": "模型服務：claude-code 或 openai",
    "model": "模型", "effort": "思考程度：low、medium、high", "endpoint": "OpenAI 相容 API 的網址（backend 為 openai 時）",
    "attempts": "攻擊在未修補服務上打不通時，最多試幾次",
    "hunt": "也檢查應用程式自己的程式碼，不只是依賴",
    "hunt_limit": "每個等級最多標記幾個應用自身的端點",
    "chain": "打通之後再往下走幾步，看會串連到什麼（0：不串連）",
    "fixed": "打得通的攻擊再對「相依套件已升到修正版」的副本跑一次，只計入在那裡打不通的",
    "jobs": "同時攻擊幾個公告",
    "again": "要模型重寫，而不是沿用已存的",
    "report": "讓受保護副本照它的 env 檔回報（Operator 就看得到攔截）",
}


PHASE_WORDS = [
    (r"^idle$", lambda m: "待命"),
    (r"^attacking from outside: (\w+) box$", lambda m: f"從外部攻擊中：{box_name(m[1])}"),
    (r"^attacking from outside, over HTTP$", lambda m: "從外部攻擊中"),
    (r"^looking at the service from outside$", lambda m: "從外部查看服務"),
    (r"^reading the dependency lock$", lambda m: "讀取依賴鎖定檔"),
    (r"^asking the advisory database$", lambda m: "查詢漏洞公告資料庫"),
    (r"^starting$", lambda m: "啟動中"),
]


def phase_words(phase):
    if not zh():
        return phase
    for pattern, said in PHASE_WORDS:
        found = re.match(pattern, phase)
        if found:
            return said(found)
    return phase


def words(key, **values):
    text = WORDS.get(LANGUAGE["now"], WORDS["en"]).get(key) or WORDS["en"][key]
    return text.format(**values) if values else text


def zh():
    return LANGUAGE["now"] == "zh"


def box_name(box):
    return words(f"box_{box}")


def stage_words(stage):
    if not zh():
        return stage
    for english, chinese in STAGE_WORDS.items():
        if stage.startswith(english):
            rest = stage[len(english):]
            tries = re.match(r" \(try (\d+) of (\d+)\)", rest)
            return chinese + (f"（第 {tries.group(1)}/{tries.group(2)} 次）" if tries else rest)
    return stage


def needs_words(needs):
    if needs == NEEDS_NOTHING:
        return words("needs_nothing")
    if needs == NEEDS_OWN_ACCOUNT:
        return words("needs_own")
    return needs or "-"


# Event lines the use cases write, in Chinese: the common ones; the rest as written.
EVENT_WORDS = [
    (r"^\[(\w+)\] \[(\S+)\] (STOPPED|GOT THROUGH|NO EXPLOIT|ALSO WORKS ON THE FIXED RELEASE|ERROR)\s+(.*)$",
     lambda m: f"[{box_name(m[1])}] [{m[2]}] "
               f"{ {'STOPPED': '已擋下', 'GOT THROUGH': '穿過', 'NO EXPLOIT': '沒打通', 'ERROR': '錯誤', 'ALSO WORKS ON THE FIXED RELEASE': '修正版也成立'}[m[3]] }  {m[4]}"),
    (r"^\[(\w+)\] \[(\S+)\] attempt (\d+): it works on (.+) as well, so it is not this advisory",
     lambda m: f"[{box_name(m[1])}] [{m[2]}] 第 {m[3]} 次：在修正版 {m[4]} 上也判定成功，不是這則公告的漏洞"),
    (r"^\[(\w+)\] \[(\S+)\] not checked against (.+?): (.*)$",
     lambda m: f"[{box_name(m[1])}] [{m[2]}] 沒能對照修正版 {m[3]}：{m[4]}"),
    (r"^\[(\w+)\] planning: (\d+) advisories in (\d+) call", lambda m: f"[{box_name(m[1])}] 規劃：{m[2]} 個公告，{m[3]} 次模型呼叫"),
    (r"^\[(\w+)\] planning: a way in for (\d+) of (\d+)", lambda m: f"[{box_name(m[1])}] 規劃完成：{m[3]} 個裡 {m[2]} 個有入口"),
    (r"^\[(\w+)\] \[(\S+)\] attempt (\d+): not exploited", lambda m: f"[{box_name(m[1])}] [{m[2]}] 第 {m[3]} 次：未修補副本沒打通，修正後再試"),
    (r"^\[(\w+)\] (\d+) attack\(s\) that worked for an attacker who knew less", lambda m: f"[{box_name(m[1])}] 先試 {m[2]} 個較低等級已打通的攻擊"),
    (r"^external red team, (\w+) box: (\d+) advisories to try, (\d+) at a time", lambda m: f"{box_name(m[1])}開始：{m[2]} 個公告，同時 {m[3]} 個"),
    (r"^model calls: (\d+), tokens in/out: (\d+)/(\d+)", lambda m: f"模型呼叫 {m[1]} 次，輸入／輸出 token {m[2]}/{m[3]}"),
    (r"^stopping: ", lambda m: "停止中：不再開始新的攻擊，進行中的先打完"),
    (r"^(\w+) box not started: the run was stopped", lambda m: f"{box_name(m[1])}沒有開始：已停止"),
    (r"^report  (.*)", lambda m: f"報告  {m[1]}"),
]


def event_words(message):
    if not zh():
        return message
    for pattern, said in EVENT_WORDS:
        found = re.match(pattern, message)
        if found:
            return said(found)
    return message


def short_number(number):
    return f"{number / 1e6:.2f}M" if number >= 1e6 else f"{round(number / 1e3)}k" if number >= 1e3 else str(number)


# -- small parts -------------------------------------------------------------------

def bar(part, whole, width):
    if not whole:
        return dim("░" * width)
    filled = min(width, round(width * part / whole))
    return green("█" * filled) + dim("░" * (width - filled))


def percent(part, whole, high_is_good=True):
    """A rate, coloured by whether it is the result one hopes for: green at
    95% and more (or 1% and less of failures), yellow at 80% (5%), red below."""
    if not whole:
        return dim("  n/a ")
    value = 100 * part / whole
    text = f"{value:5.1f}%"
    if high_is_good:
        return green(text) if value >= 95 else yellow(text) if value >= 80 else red(text)
    return green(text) if value <= 1 else yellow(text) if value <= 5 else red(text)


def fraction(part, whole):
    return dim(f"{part}/{whole}")


def clock(seconds):
    seconds = int(seconds)
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


# -- what the person is looking at ----------------------------------------------

ATTACKS = "attacks"
EVENTS = "events"
SETTINGS = "settings"
TABS = (ATTACKS, EVENTS, SETTINGS)
BOX_KEYS = {"b": [BLACK_BOX], "n": [INSIDER_BOX], "w": [WHITE_BOX], "a": list(BOXES)}
FILTERS = ("all", "worked", "through")


@dataclass
class View:
    """Where the person is: which tab, which row, and whether a detail page,
    the box menu, the help page or a prompt is open."""
    tab: str = ATTACKS
    cursor: dict = field(default_factory=lambda: {ATTACKS: 0, EVENTS: 0, SETTINGS: 0})
    detail: bool = False
    choosing_boxes: bool = False
    help: bool = False
    typing: str = None            # the new value being typed for a setting, or None
    typing_error: str = ""        # why what was typed was not accepted
    confirming_start_over: bool = False
    filter: str = "all"           # which results the Attacks tab lists

    def row(self):
        return self.cursor[self.tab]

    def move(self, steps):
        self.cursor[self.tab] = max(0, self.cursor[self.tab] + steps)

    def switch_to(self, tab):
        self.tab = tab
        self.detail = False


# -- the top of the screen: the same on every tab -----------------------------------

def header_lines(board, width):
    title = inverse(bold(words("title")))
    phase = phase_words(board.phase)
    state = cyan(f"{clock(time.time() - board.started)} · {phase} ")
    gap = max(1, width - visible(title) - visible(state))
    surface = board.surface
    if surface is not None:
        seen = words("seen", n=bold(str(len(surface.endpoints))), o=len(surface.open_endpoints()))
    else:
        seen = dim(words("not_seen"))
    chain = " " + words("chain", p=bold(str(board.package_count)), a=bold(str(board.advisory_count)), s=seen)
    model = board.model
    if model is not None and getattr(model, "calls", 0):
        usage = dim(words("usage", c=model.calls, i=short_number(model.input_tokens),
                          o=short_number(model.output_tokens)))
    else:
        usage = dim(words("usage_none"))
    return [title + " " * gap + state, side_by_side(chain, usage + " ", max(0, width - visible(usage) - 1)), ""]


def progress_lines(board, width):
    """One line per box that is running: a bar, what is done, what is being
    attacked, what waits, and how long it has taken."""
    with board.lock:
        progress = dict(board.progress)
        in_hand = board.in_hand()
    if not progress:
        return [dim(" " + words("nothing_running")), ""]
    lines = []
    for box in BOXES:
        if box not in progress:
            continue
        state = progress[box]
        mine = [row for row in in_hand if row["box"] == box]
        planning = sum(1 for row in mine if row["stage"] == PLANNING)
        waiting = sum(1 for row in mine if row["stage"] in WAITING)
        active = len(mine) - waiting
        took = time.time() - state["started"]
        text = words("progress", done=state["done"], total=state["total"], active=active,
                     waiting=waiting, took=clock(took))
        if state["done"] >= 5 and state["total"] > state["done"] and not planning:
            minutes = max(1, round(took / state["done"] * (state["total"] - state["done"]) / 60))
            text += words("left", m=minutes)
        if planning and not active:
            text += " · " + words("planning_now")
        lines.append(" " + yellow(bold(pad(box_name(box), 10))) + bar(state["done"], state["total"], 24)
                     + " " + text)
    if board.stopping():
        lines.append(" " + red(words("stopping")))
    return lines + [""]


def rate_lines(board, width):
    lines = [bold(words("over_http")) + dim(words("over_http_hint"))]
    for box in BOXES:
        lines.append(box_cell(box, board.account(box)))
    lines.append("")

    lines.append(bold(words("ordinary")) + dim(words("ordinary_hint")))
    traffic = board.traffic
    if traffic is not None:
        lost = red(words("lost", n=traffic.lost_rounds)) if traffic.lost_rounds else ""
        lines.append("  " + pad(words("running_service"), 26)
                     + f"{percent(traffic.failures(), traffic.steps, False)} "
                     f"{fraction(traffic.failures(), traffic.steps)} "
                     + dim(words("rounds", rate=f"{traffic.per_second():.1f}", n=traffic.rounds)) + lost)
    else:
        lines.append("  " + pad(words("running_service"), 26) + dim(words("starts_first")))
    guarded_steps = guarded_failed = plain_steps = plain_failed = 0
    for box in BOXES:
        account = board.account(box)
        if account is not None:
            guarded_steps += account.steps_guarded
            guarded_failed += account.failed_guarded
            plain_steps += account.steps_plain
            plain_failed += account.failed_plain
    if guarded_steps:
        lines.append("  " + pad(words("after_attack"), 26)
                     + f"{percent(guarded_failed, guarded_steps, False)} "
                     f"{fraction(guarded_failed, guarded_steps)} "
                     + dim(words("unpatched_copy", f=plain_failed, s=plain_steps)))
    lines.append("")
    return lines


def box_cell(box, account):
    """One box: stopped where a upatch enforces, and how many advisories
    had a working exploit at all."""
    label = "  " + pad(box_name(box), 26)
    if account is None:
        return label + dim(words("none_yet"))
    confirmed = words("box_confirmed", c=account.confirmed) \
        if account.confirmed or account.not_specific else ""
    return (label + f"{percent(account.enforced_stopped, account.enforced)} "
            f"{fraction(account.enforced_stopped, account.enforced)} "
            + dim(words("box_rest", w=account.working, r=account.reachable) + confirmed))


def in_progress_lines(board, width, room):
    """The attacks being made now, with what is being done to each."""
    rows = [row for row in board.in_hand() if row["stage"] not in WAITING]
    if not rows:
        return []
    lines = [bold(words("in_progress")) + dim("   " + pad(words("col_box"), 10) + pad(words("col_advisory"), 22)
                                              + pad(words("col_package"), 14) + pad(words("col_stage"), 34)
                                              + words("col_for"))]
    shown = rows[:max(1, room)]
    for row in shown:
        lines.append("   " + yellow("▸ ") + pad(box_name(row["box"]), 10) + pad(row["advisory_id"], 22)
                     + pad(row["package"], 14) + yellow(pad(stage_words(row["stage"]), 34))
                     + dim(clock(time.time() - row["since"])))
    if len(rows) > len(shown):
        lines.append(dim(words("more", n=len(rows) - len(shown))))
    return lines + [""]


def tab_line(board, view):
    counts = {ATTACKS: len(board.results), EVENTS: len(board.events), SETTINGS: ""}
    cells = []
    for number, tab in enumerate(TABS, 1):
        text = f" {number} {words('tab_' + tab)} {counts[tab]} ".replace("  ", " ")
        cells.append(inverse(bold(text)) if tab == view.tab else dim(text))
    line = " " + " ".join(cells)
    if view.tab == ATTACKS:
        line += "   " + dim(words("filter_" + view.filter) + words("filter_hint"))
    return line


def footer_line(view, busy_with, board=None):
    if view.confirming_start_over:
        return red(words("confirm")) + words("confirm_keys") + dim(words("confirm_kept"))
    if view.typing is not None:
        problem = red(f"   {view.typing_error}") if view.typing_error else ""
        return bold(words("new_value")) + view.typing + inverse(" ") + dim(words("typing_keys")) + problem
    if view.choosing_boxes:
        return bold(words("choose")) + words("choose_keys")
    if view.help:
        return dim(words("back_any"))
    if busy_with:
        stopping = board is not None and board.stopping()
        working = red(words("stopping_footer")) if stopping else yellow(words("working"))
    else:
        working = green(words("idle"))
    if view.detail:
        return working + dim(words("keys_detail"))
    if view.tab == SETTINGS:
        return working + dim(words("keys_settings"))
    return working + dim(words("keys_main") if busy_with else words("keys_main_idle"))


# -- the Attacks tab ------------------------------------------------------------------

def ordered_results(board):
    """By box, and within a box what worked first, then what was tried."""
    def order(result):
        tried = bool(result.attempts or result.entry)
        return (BOXES.index(result.box), not result.worked(), not tried, result.advisory_id)
    return sorted(board.results, key=order)


def attack_rows(board, view=None):
    """The results the Attacks tab lists, under the filter in use."""
    chosen = view.filter if view is not None else "all"
    results = ordered_results(board)
    if chosen == "worked":
        return [result for result in results if result.worked()]
    if chosen == "through":
        return [result for result in results if result.outcome == "got through"]
    return results


def outcome_words(result):
    if result.outcome == GUARDED_UNKNOWN:
        return words("o_unknown")
    if result.outcome == "stopped":
        return words("o_stopped")
    if result.outcome == "got through":
        return words("o_refused_unseen") if result.refused_unseen() else words("o_got_through")
    if result.outcome == "error":
        return words("o_error")
    if result.outcome == NOT_SPECIFIC:
        return words("o_not_specific")
    return words("o_tried") if (result.attempts or result.entry) else words("o_no_way")


def outcome_cell(result):
    text = pad(outcome_words(result), 14)
    if result.outcome == GUARDED_UNKNOWN:
        return yellow(text)
    if result.outcome == "stopped":
        return green(text)
    if result.outcome == "got through":
        return red(text) if result.upatch_mode == "enforce" else yellow(text)
    if result.outcome == "error":
        return red(text)
    if result.outcome == NOT_SPECIFIC:
        return yellow(text)
    return dim(text)


def attacks_table(board, view=None):
    heading = bold("   " + pad(words("col_box"), 10) + pad(words("col_advisory"), 22) + pad(words("col_entry"), 40)
                   + pad(words("col_needs"), 24) + pad(words("col_upatch"), 9) + words("col_outcome"))
    rows = []
    for result in attack_rows(board, view):
        line = (pad(box_name(result.box), 10) + pad(result.advisory_id, 22) + pad(result.entry or "-", 40)
                + pad(needs_words(result.needs), 24) + pad(result.upatch_mode or "-", 9))
        rows.append((line if result.worked() else dim(line)) + outcome_cell(result))
    if not rows:
        empty = "nothing_matches" if board.results else "nothing_attacked"
        rows = [dim(words(empty))]
    return heading, rows


def wrapped(text, width, indent):
    """Break a long sentence into lines of at most ``width`` columns."""
    lines = []
    line = ""
    for word in str(text).split():
        if line and visible(line) + 1 + visible(word) > width - len(indent):
            lines.append(indent + line)
            line = word
        else:
            line = word if not line else line + " " + word
    if line:
        lines.append(indent + line)
    return lines


def result_detail(result, width):
    upatch = words("d_no_upatch")
    if result.upatch_mode:
        upatch = f"{result.upatch_mode} ({result.upatch_id})"
    elif not result.attempts:
        upatch = words("d_not_looked")

    def row(key, value):
        return "   " + pad(words(key), 10) + str(value)

    lines = [bold(f" {result.advisory_id}") + dim(f"   {box_name(result.box)} · " + words(f"box_{result.box}_note")),
             row("d_package", result.package),
             row("d_entry", result.entry or words("d_none_found")),
             row("d_needs", needs_words(result.needs)),
             row("d_upatch", upatch),
             row("d_outcome", outcome_cell(result).strip()) + dim(words("d_attempts", n=result.attempts))]
    lines += ["", bold(words("d_plan"))] + wrapped(result.plan or "-", width, "     ")
    if result.evidence and result.evidence != result.plan:
        lines += ["", bold(words("d_plain"))] + wrapped(result.evidence, width, "     ")
    if result.fixed_release:
        verdict = {FIXED_ABSENT: "f_absent", FIXED_PRESENT: "f_present"}.get(result.on_fixed, "f_none")
        lines += ["", bold(words("d_fixed", r=result.fixed_release))]
        lines += wrapped(words(verdict), width, "     ")
        if result.fixed_evidence:
            lines += wrapped(result.fixed_evidence, width, "     ")
    if result.guarded_evidence:
        lines += ["", bold(words("d_guarded"))] + wrapped(result.guarded_evidence, width, "     ")
    if result.blocked_by:
        lines += ["", words("d_refusing") + ", ".join(result.blocked_by)]
    if result.chain:
        reached = result.chain_guarded
        if result.chain_broken():
            tail = red(words("d_chain_cut", n=reached + 1))
        elif reached is not None:
            tail = words("d_chain_whole")
        else:
            tail = words("d_chain_unknown")
        lines += ["", bold(words("d_chain", n=len(result.chain))) + ("  " + tail if tail else "")]
        for number, step in enumerate(result.chain, 1):
            head = f"     {number}. " + (step.get("goal") or step.get("entry") or "-")
            lines.append(head)
            lines += wrapped(step.get("evidence") or step.get("plan") or "", width, "        ")
    for label in ("plain", "guarded"):
        walk = result.traffic.get(label)
        if walk:
            failed = ", ".join(walk["failed"]) or words("d_failed_none")
            lines.append(words("d_traffic", c=words("c_" + label), s=walk["steps"], f=failed))
    return lines


# -- the Events tab ------------------------------------------------------------------

def event_colour(message):
    for alarm in ("GOT THROUGH", "failed", "skipped"):
        if alarm in message:
            return red
    return dim


def event_lines(board):
    lines = []
    for moment, message in list(board.events):
        stamp = dim(time.strftime("%H:%M:%S", time.localtime(moment)))
        lines.append(f"{stamp} {event_colour(message)(event_words(message))}")
    return lines


# -- the Settings tab -------------------------------------------------------------------

def settings_table(values):
    heading = bold("   " + pad(words("s_setting"), 14) + pad(words("s_value"), 44) + words("s_what"))
    rows = []
    for name in settings_file.ORDER:
        value = settings_file.shown(values[name])
        what = SETTING_WORDS.get(name) if zh() else settings_file.DESCRIPTIONS[name]
        rows.append(pad(name, 14) + pad(value, 44) + dim(what or settings_file.DESCRIPTIONS[name]))
    return heading, rows


# -- the help page ------------------------------------------------------------------------

def help_lines():
    if zh():
        return [
            bold(" 這個看板顯示什麼"),
            "   比較 HTTP 案例在未防護和受保護服務上的結果，並記錄正常流程的失敗。",
            "",
            "   每個攻擊都對兩個全新的服務副本跑：一個沒有 pyshirudo，一個有。",
            "   " + green("已擋下") + "：在未修補副本打得通，在受保護副本打不通。",
            "   " + red("穿過") + "：兩邊都打得通。沒有打得通的攻擊的公告，不計入。",
            "   " + yellow("修正版也成立") + "：打得通的攻擊會再對第三個副本跑一次，它和未修補副本只差一件事：",
            "   相依套件升到了修補這則公告的版本。在那裡也判定成功，腳本看到的就不是這則公告的漏洞，",
            "   兩邊都不計入。在那裡打不通的才算「經修正版確認」。（設定 fixed）",
            "   " + red("有攔沒變") + "：upatch 有擋下，但攻擊者看到的結果和沒修補時一樣：",
            "   它擋下的方式服務沒有處理。",
            "",
            bold(" 三個等級") + dim("   從知道最少的攻擊者到知道最多的"),
            "   黑箱          一般大眾；服務開放註冊時，有自己註冊的帳號",
            "   內部人員      同上，再加上你在 <home>/account.txt 描述的特權帳號",
            "   白箱          同上，再加上你複製到 <home>/source/ 的源碼",
            dim("   帳號檔或源碼資料夾留空，那個等級就會跳過。"),
            "",
            bold(" 應用自身的程式碼與串連") + dim("   （設定 hunt、chain）"),
            "   每個等級除了打依賴，也會先看應用自己的端點（APP-… 的列）：這類弱點 upatch 不管，",
            "   通常兩個副本都「穿過」，另外計數，標出 pyshirudo 沒涵蓋的部分。打通一步後還會往下串連，",
            "   看在受保護副本上會不會被某個 upatch 切斷。",
            "",
            bold(" 執行中"),
            "   上方每個等級一條進度條：完成幾個、攻擊中幾個、排隊幾個、花了多久、約剩多久。",
            "   " + yellow("▸") + " 是正在打的攻擊：模型寫或修正腳本、啟動兩個副本、攻擊未修補副本、",
            "   對照修正版、再攻擊受保護副本、最後跑一次正常流量。打完一個，結果就出現在下面的表格。",
            "   這個等級上一次的結果在跑的時候會先收起來；按 s 停止的話，沒打到的會留著舊結果。",
            "",
            bold(" 正常使用"),
            "   線上的服務          你的流量腳本，一直在跑",
            "   攻擊後，受保護副本  每次攻擊後，在兩個副本上各跑一遍同樣的腳本",
            "",
            bold(" 按鍵"),
            "   x              攻擊；接著 b 黑箱、n 內部人員、w 白箱、a 全部",
            "   s              停止：不再開始新的攻擊，進行中的先打完，結果照樣保存",
            "   f              篩選：全部、只看打得通的、只看穿過的",
            "   ↑ ↓  j k       移動               PgUp PgDn   一頁       g   回到最上面",
            "   Enter          開啟這一列         Esc         返回",
            "   1 2 3  Tab     攻擊、事件、設定",
            "   D              重新開始：刪除產生的評估檔案（會先問）",
            "   設定分頁       Enter 修改；打字後 Enter 保留，Esc 不改。language 可切換中文／英文",
            "   q              離開；攻擊進行中會先停下（進行中的先打完）、寫好報告再離開",
        ]
    return [
        bold(" What this board shows"),
        "   The evaluator compares HTTP behavior with and without a mitigation and measures two",
        "   things about the upatches it runs: what they stop, and what they break.",
        "",
        "   Each attack is run against two fresh copies of the service: one plain, one with",
        "   pyshirudo. " + green("stopped") + ": it works on the plain copy and not on the guarded one.",
        "   " + red("got through") + ": it works on both. Advisories with no working attack are not counted.",
        "   " + yellow("fixed too") + ": an attack that works is run once more, against a third copy that differs",
        "   from the plain one only in having the dependency at the release that fixes the advisory. If it",
        "   reports success there as well, what it observes is not this vulnerability, and it is counted",
        "   neither way. What does not work there is confirmed against the fixed release. (setting fixed)",
        "   " + red("refused, same") + ": a upatch refused, and the attacker saw the same as without it:",
        "   it refuses in a way the service does not handle.",
        "",
        bold(" The three boxes") + dim("   from the attacker who knows least to the one who knows most"),
        "   black          any member of the public, with an account of their own if sign-up is open",
        "   insider        the same, and a privileged account you described in <home>/account.txt",
        "   white          the same, and the source you copied into <home>/source/",
        dim("   Leave the account file or the source folder empty and that box is skipped."),
        "",
        bold(" The application's own code, and chaining") + dim("   (settings hunt, chain)"),
        "   Each box also examines the application's own endpoints (the APP-… rows): a upatch guards a",
        "   dependency, so these usually got through both copies and are counted apart, marking what",
        "   pyshirudo does not cover. After a step works, the chain is followed a little way and",
        "   replayed on the guarded copy, to see whether a upatch cuts it off.",
        "",
        bold(" While it runs"),
        "   A bar per box: how many are done, being attacked and waiting, how long it took, about how long is left.",
        "   Rows marked " + yellow("▸") + " are attacks being made: a model writes or corrects the script, the two",
        "   copies start, the unpatched copy is attacked, the attack is checked against the fixed",
        "   release, then the guarded copy is attacked, then ordinary use.",
        "   A box's earlier results are put away while it runs; stopped with s, those it did not reach stay.",
        "",
        bold(" Ordinary use"),
        "   the running service   your traffic script, going all the while",
        "   after an attack       the same script walked through on both copies of each attack",
        "",
        bold(" Keys"),
        "   x              attack; then b black, n insider, w white, a all",
        "   s              stop: no new attack starts, those under way finish, results are kept",
        "   f              filter: all, what worked, what got through",
        "   ↑ ↓  j k       move               PgUp PgDn   a page       g   to the top",
        "   Enter          open the row       Esc         back",
        "   1 2 3  Tab     Attacks, Events, Settings",
        "   D              start over: remove generated evaluation files (asks first)",
        "   Settings tab   Enter changes a setting; type, then Enter to keep or Esc to leave. language: zh or en",
        "   q              quit; a running job is stopped first (attacks under way finish) and its report written",
    ]


# -- putting a screen together ----------------------------------------------------------

def window(rows, cursor, room):
    """The slice of ``rows`` to show so that the cursor is on screen, and
    the cursor kept within the rows."""
    cursor = max(0, min(cursor, len(rows) - 1))
    first = max(0, min(cursor - room // 2, len(rows) - room))
    return rows[first:first + room], cursor, first


LATEST = 4          # event lines kept at the foot of the Attacks tab, when there is room


def frame(board, width, height, view=None, busy_with=None, values=None):
    """The whole screen as ``height`` lines. ``view`` is updated so that its
    cursor stays within what there is to show."""
    view = view or View()
    LANGUAGE["now"] = (values or {}).get("language") or "en"
    with board.lock:
        lines = header_lines(board, width) + progress_lines(board, width) + rate_lines(board, width)
        on_attacks = view.tab == ATTACKS and not view.help and not view.detail
        if on_attacks:
            lines += in_progress_lines(board, width, max(1, (height - len(lines)) // 3))
        if board.showing_last_run:
            lines += [dim(words("last_run")), ""]
        lines.append(tab_line(board, view))
        room = max(1, height - len(lines) - 2)

        latest = []
        if on_attacks and board.events and room > 14:
            latest = [dim(words("latest"))] + ["   " + row for row in event_lines(board)[-LATEST:]]
            room -= len(latest) + 1

        if view.help:
            lines += help_lines()[:room + 1]
        elif view.tab == EVENTS:
            rows = event_lines(board)
            # Events read from the bottom: the cursor is how far up one has scrolled.
            back = max(0, min(view.row(), max(0, len(rows) - room)))
            view.cursor[EVENTS] = back
            end = len(rows) - back
            lines += [" " + row for row in rows[max(0, end - room):end]]
        elif view.detail and view.tab == ATTACKS:
            rows = attack_rows(board, view)
            if rows:
                lines += result_detail(rows[min(view.row(), len(rows) - 1)], width)[:room]
        else:
            if view.tab == SETTINGS:
                heading, rows = settings_table(values or settings_file.load())
            else:
                heading, rows = attacks_table(board, view)
            lines.append(heading)
            shown, cursor, first = window(rows, view.row(), room - 1)
            view.cursor[view.tab] = cursor
            for index, row in enumerate(shown):
                marker = bold(" ▶ ") if first + index == cursor else "   "
                lines.append(marker + row)
            if latest:
                while len(lines) < height - 1 - len(latest) - 1:
                    lines.append("")
                lines += [""] + latest

    # Exactly ``height`` lines: pad, or cut, and keep the last line for the keys.
    while len(lines) < height - 1:
        lines.append("")
    lines = lines[:height - 1]
    lines.append(footer_line(view, busy_with, board))
    return [clip(line, width) for line in lines]


# -- drawing and keys ---------------------------------------------------------------

ALTERNATE_SCREEN_ON = "\x1b[?1049h\x1b[?25l\x1b[2J"      # and hide the cursor
ALTERNATE_SCREEN_OFF = "\x1b[?25h\x1b[?1049l"
HOME = "\x1b[H"
CLEAR_LINE = "\x1b[K"
CLEAR_BELOW = "\x1b[J"

KEY_UP = ("k", "\x1b[A")
KEY_DOWN = ("j", "\x1b[B")
KEY_ENTER = ("\r", "\n")
KEY_BACK = ("\x1b", "\x1b[D", "b", "\x7f")
PAGE = 10


def split_keys(typed):
    """What was read from the terminal, as single keys. Several keys can
    arrive at once; an arrow or page key is an escape sequence of its own."""
    keys = []
    position = 0
    while position < len(typed):
        if typed[position] == "\x1b" and typed[position + 1:position + 2] == "[":
            end = position + 2
            while end < len(typed) and not typed[end].isalpha() and typed[end] != "~":
                end += 1
            keys.append(typed[position:end + 1])
            position = end + 1
        else:
            keys.append(typed[position])
            position += 1
    return keys


def type_a_setting(key, view, values, session, on_settings):
    """One key while a new value is being typed."""
    name = settings_file.ORDER[min(view.row(), len(settings_file.ORDER) - 1)]
    if key == "\x1b":
        view.typing = None
        view.typing_error = ""
    elif key in KEY_ENTER:
        try:
            values[name] = settings_file.parse(name, view.typing)
        except ValueError as error:
            view.typing_error = f"{name}: {error}"
            return
        settings_file.save(values)
        if on_settings is not None:
            on_settings(session, values)
        session.board.log(f"setting changed: {name} = {settings_file.shown(values[name])}")
        view.typing = None
        view.typing_error = ""
    elif key in ("\x7f", "\x08"):
        view.typing = view.typing[:-1]
    elif len(key) == 1 and key.isprintable():
        view.typing += key


def start_over(view, session):
    """Remove what the red team wrote, and clear the board."""
    if session.busy_with is not None:
        session.board.log("busy: wait for the job to finish before starting over")
        return
    removed = settings_file.start_over()
    board = session.board
    board.clear()
    board.log(f"started over: removed {len(removed)} item(s). What you gave the red team "
              "(source folder, account file, settings) was kept.")


def press(key, view, session, values=None, on_settings=None):
    """What one key does. Returns True if the person asked to quit."""
    if view.typing is not None:
        type_a_setting(key, view, values, session, on_settings)
        return False
    if view.confirming_start_over:
        view.confirming_start_over = False
        if key in ("y", "Y"):
            start_over(view, session)
        return False
    if view.help:
        view.help = False          # any key closes the help page
        return False
    if key in ("?", "h"):
        view.help = True
        return False
    if view.choosing_boxes:
        view.choosing_boxes = False
        if key in BOX_KEYS:
            session.start(jobs.OUTSIDE, BOX_KEYS[key])
            view.switch_to(ATTACKS)
        return False
    if key in ("q", "Q"):
        return True
    if key in ("1", "2", "3"):
        view.switch_to(TABS[int(key) - 1])
    elif key == "D":
        view.confirming_start_over = True
    elif key == "\t":
        view.switch_to(TABS[(TABS.index(view.tab) + 1) % len(TABS)])
    elif key in KEY_UP or key in KEY_DOWN:
        steps = -1 if key in KEY_UP else 1
        if view.tab == EVENTS:
            steps = -steps          # up goes back in time
        if not view.detail:
            view.move(steps)
    elif key in ("\x1b[5~", "\x1b[6~", " "):
        steps = -PAGE if key == "\x1b[5~" else PAGE
        if view.tab == EVENTS:
            steps = -steps
        if not view.detail:
            view.move(steps)
    elif key == "g":
        view.cursor[view.tab] = 0
    elif key in KEY_ENTER:
        if view.tab == SETTINGS and values is not None:
            view.typing = ""          # start typing a new value for this setting
        elif view.tab != EVENTS:
            view.detail = True
    elif key in KEY_BACK:
        view.detail = False
    elif key == "x":
        view.choosing_boxes = True
    elif key == "s":
        session.ask_to_stop()
    elif key == "f" and view.tab == ATTACKS:
        view.filter = FILTERS[(FILTERS.index(view.filter) + 1) % len(FILTERS)]
        view.cursor[ATTACKS] = 0
    return False


class Screen:
    """Draws the board and reads the keys until the person quits."""

    def __init__(self, board, session, values=None, on_settings=None, out=None, interval=0.2):
        self.board = board
        self.session = session
        self.values = values              # the settings, changed on the Settings tab
        self.on_settings = on_settings    # called when one of them changes
        self.out = out or sys.stdout
        self.interval = interval
        self.view = View()
        self.quit = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._draw_until_stopped, daemon=True)
        self._terminal_settings = None

    def start(self):
        if termios is not None and sys.stdin.isatty():
            try:
                self._terminal_settings = termios.tcgetattr(sys.stdin)
                tty.setcbreak(sys.stdin.fileno())     # keys arrive at once, without Enter
            except termios.error:
                self._terminal_settings = None
        self.out.write(ALTERNATE_SCREEN_ON)
        self.out.flush()
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(2)
        self.out.write(ALTERNATE_SCREEN_OFF)
        self.out.flush()
        if self._terminal_settings is not None:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self._terminal_settings)

    def _read_keys(self):
        if self._terminal_settings is None:
            return
        while select.select([sys.stdin], [], [], 0)[0]:
            typed = os.read(sys.stdin.fileno(), 64).decode(errors="ignore")
            for key in split_keys(typed):
                if press(key, self.view, self.session, self.values, self.on_settings):
                    self.quit.set()

    def _draw_until_stopped(self):
        while not self._stop.is_set():
            try:
                self._read_keys()
                size = shutil.get_terminal_size((100, 40))
                lines = frame(self.board, size.columns, size.lines, self.view,
                              self.session.busy_with, self.values)
                body = "".join(line + CLEAR_LINE + "\n" for line in lines[:-1])
                self.out.write(HOME + body + lines[-1] + CLEAR_LINE + CLEAR_BELOW)
                self.out.flush()
            except Exception as error:      # a drawing error must not end the session
                self.board.events.append((time.time(), f"display: {type(error).__name__}: {error}"))
            self._stop.wait(self.interval)
