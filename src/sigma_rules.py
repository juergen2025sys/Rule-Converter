# -*- coding: utf-8 -*-
"""Converts SigmaHQ rules into Wazuh 5 rules.

All rules for Windows and Linux are read. The field names follow the decoders that ship with Wazuh 5.0.
A rule that cannot be converted exactly is left out and counted with the reason.
"""
import base64, collections, csv, io, json, os, re, shutil, urllib.request, uuid, zipfile

SOURCE = "https://codeload.github.com/SigmaHQ/sigma/zip/"; MB = 1 << 20


NO_FIELD = "Needs a field that Wazuh 5 does not have"


class NotConvertible(Exception):
    """The rule cannot be converted exactly; the message is the reason"""


# ---------------------------------------------------------------- Fields (Wazuh 5.0, decoders windows-* and auditd-syscall)
_P = {"Image": "process.executable", "ProcessId": "process.pid", "ProcessGuid": "process.entity_id"}
_PE = {"OriginalFileName": "process.pe.original_file_name", "Description": "process.pe.description", "Product": "process.pe.product", "Company": "process.pe.company", "FileVersion": "process.pe.file_version"}
_SIG = {"Signature": "file.code_signature.subject_name", "SignatureStatus": "file.code_signature.status", "Signed": "file.code_signature.valid"}
_H_P = {"MD5": "process.hash.md5", "SHA1": "process.hash.sha1", "SHA256": "process.hash.sha256", "IMPHASH": "process.pe.imphash"}
_H_F = {"MD5": "file.hash.md5", "SHA1": "file.hash.sha1", "SHA256": "file.hash.sha256", "IMPHASH": "file.pe.imphash"}
_FILE = dict(_P, TargetFilename="file.path"); _REG = dict(_P, TargetObject="registry.path", Details="registry.data.strings")
_NET = dict(_P, DestinationHostname="destination.domain", DestinationIp="destination.ip", DestinationPort="destination.port", SourceIp="source.ip", SourcePort="source.port", SourceHostname="source.domain", Protocol="network.transport", Initiated="network.direction")
SYSMON = {      # category: (event IDs, fields, hashes)
    "process_creation": (["1"], dict(_P, CommandLine="process.command_line", ParentImage="process.parent.executable", ParentCommandLine="process.parent.command_line", CurrentDirectory="process.working_directory", ParentUser="process.parent.user.name", **_PE), _H_P),
    "file_change": (["2"], _FILE, {}), "network_connection": (["3"], _NET, {}), "process_termination": (["5"], _P, {}),
    "driver_load": (["6"], dict(_SIG, ImageLoaded="file.path"), _H_F),
    "image_load": (["7"], dict(_P, ImageLoaded="file.path", **_PE, **_SIG), _H_F),
    "create_remote_thread": (["8"], {"SourceImage": "process.executable", "TargetImage": "file.path"}, {}),
    "raw_access_thread": (["9"], dict(_P, Device="file.path"), {}),
    "process_access": (["10"], {"SourceImage": "process.executable", "TargetImage": "file.path", "GrantedAccess": "event.reason"}, {}),
    "file_event": (["11"], _FILE, {}), "registry_add": (["12 created"], _REG, {}), "registry_delete": (["12"], _REG, {}), "registry_set": (["13"], _REG, {}), "registry_rename": (["14"], _REG, {}),
    "registry_event": (["12", "13", "14"], _REG, {}), "create_stream_hash": (["15"], _FILE, {}), "pipe_created": (["17", "18"], dict(_P, PipeName="file.name"), {}),
    "wmi_event": (["19", "20", "21"], {}, {}), "dns_query": (["22"], dict(_P, QueryName="dns.question.name"), {}), "file_delete": (["23", "26"], _FILE, _H_P),
    "process_tampering": (["25"], _P, {}), "file_executable_detected": (["29"], _FILE, {}),
}
SERVICE = {      # service: (dataset, fields)
    "security": ("security", {"ProcessName": "process.executable", "TargetUserName": "user.target.name", "TargetUserSid": "user.target.id", "SubjectUserName": "user.name", "SubjectDomainName": "user.domain", "SubjectUserSid": "user.id", "IpAddress": "source.ip", "WorkstationName": "source.domain"}),
    "windefend": ("defender", {}), "bits-client": ("bits-client", {}), "taskscheduler": ("microsoft-windows-taskscheduler/operational", {}), "firewall-as": ("windows-firewall", {}), "sysmon": ("sysmon", {}),
}
LINUX = {"Image": "process.executable", "CommandLine": "process.command_line", "CurrentDirectory": "process.working_directory"}
# Some values do not have a field of their own, Wazuh 5 writes them into the text of another one, for example "IntegrityLevel=High LogonId=0x3e7 ...".
# text: how the value is written there, {} stands for the value. names: names Wazuh uses instead of the value. codes: event IDs that have it, None for all.
Inside = collections.namedtuple("Inside", "field text names codes")
Only = collections.namedtuple("Only", "field codes")            # a field that Wazuh fills only for these event IDs
LOGON_TYPE = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive", "12": "CachedRemoteInteractive", "13": "CachedUnlock"}
SOURCES = "Provider_Name"                # the source of an event in the system log is not kept; these event IDs belong to one source only
SYSTEM_SOURCE = {"Service Control Manager": {"7000", "7009", "7023", "7031", "7034", "7035", "7036", "7040", "7045"}}
MORE_FIELDS = False                      # convert.py switches this on. The community rules do not use it.
MORE = {      # (dataset, event ID or None): fields
    ("sysmon", "1"): {"IntegrityLevel": Inside("event.reason", "IntegrityLevel={}", None, None), "LogonId": Inside("event.reason", "* LogonId={}", None, None)},
    ("sysmon", "15"): {"Contents": "event.reason", "Hash": "event.hash"},
    ("security", None): {"ObjectName": ("file.path", "registry.path"), "LogonType": Inside("event.reason", "{}", LOGON_TYPE, {"4624"}), "AccessMask": Inside("event.reason", "*AccessMask={}", None, {"4661", "4662", "4663"}),
                         "ServiceName": "service.name", "ServiceFileName": Only("process.executable", {"4697"}), "TaskName": Only("event.reason", {"4698"}), "RelativeTargetName": Only("file.name", {"5140", "5145"})},
    ("windows-firewall", None): {"ModifyingApplication": "process.executable"},
}
NUMERIC = {"destination.port", "source.port", "process.pid"}; IP = {"destination.ip", "source.ip"}


# ---------------------------------------------------------------- Patterns
# The detector does not accept spaces, '/', '\\', '$', '^' and '"' in patterns. A narrow class is used instead of '.' (any character).
NARROW = {" ": "[^!-~]", "\t": "[^!-~]", "\n": "[^!-~]", "\r": "[^!-~]", "\\": "[^!-Z_-~]", "[": "[^!-Z_-~]", "]": "[^!-Z_-~]", "^": "[^!-Z_-~]", "/": "[^!-.0-~]", "$": "[^!-#%-~]", '"': "[^!#-~]"}


def char_pattern(c, ignore_case=True):
    if c in NARROW: return NARROW[c]
    if c.isascii() and c.isdigit() or c in "_:=,;!%'`-": return c
    if c.isalpha():
        a, b = c.upper(), c.lower()
        return "[%s%s]" % (a, b) if ignore_case and a != b and len(a) == len(b) == 1 else c
    if c in ".?+*|{}()#@&<>~": return "[%s]" % c
    if c.isprintable() and not c.isspace(): return c
    raise NotConvertible("Special characters in the search text")


def text_pattern(v):
    """Sigma text with * and ? -> pattern; \\* \\? and \\\\ are literal"""
    out, i = [], 0
    while i < len(v):
        c = v[i]
        if c == "\\" and v[i + 1:i + 2] in ("*", "?", "\\"): c = v[i + 1]; i += 1; out.append(char_pattern(c))
        elif c == "*": out.append(".*")
        elif c == "?": out.append(".")
        else: out.append(char_pattern(c))
        i += 1
    return "".join(out)


def regex_patterns(v, ignore_case):
    from rmig.translate import patterns as P
    if v.startswith("(?i)"): v, ignore_case = v[4:], True
    if not getattr(P, "_eng", None):
        original = P._sigma_char
        P._sigma_char = lambda c, ci: (NARROW[c], True, None) if c in NARROW else original(c, ci); P._eng = True
        for k in ("s", "ps", "t"): P._SIGMA_CLASS[k] = ("[^!-~]", True)
    try: p = P.parse("pcre2", v)
    except Exception: raise NotConvertible("Search pattern too complex")
    out = []
    for a in p.alts:
        try: m, exact, _ = P._sigma_alt(a, ignore_case or p.ci)
        except Exception: raise NotConvertible("Search pattern too complex")
        if not exact: raise NotConvertible("Search pattern too complex")
        out.append(m)
    return out


# Second way for search patterns the converter of Wazuh gives up on: word boundaries, [\\\\/] and "start or space" at the edges
_WORD = frozenset(c for c in range(33, 127) if chr(c).isalnum() or c == 95); _ALL = frozenset(range(33, 127)); _GAP = -1      # _GAP: space, control characters and everything outside ASCII
_PLAIN = frozenset(c for c in range(33, 127) if chr(c) not in '/\\$^"[]')                                           # these characters may stand in a class or at the end of a range


def _runs(chars):
    """Ranges for a class -> (text, characters that could not be written)"""
    out, lost, l = [], set(), sorted(chars)
    while l:
        run = [l.pop(0)]
        while l and l[0] == run[-1] + 1: run.append(l.pop(0))
        while run and run[0] not in _PLAIN: lost.add(run.pop(0))
        while run and run[-1] not in _PLAIN: lost.add(run.pop())
        if len(run) > 1 and run[0] == 45: out.insert(0, "-"); run = run[1:]
        if len(run) > 1 and run[-1] == 45: out.insert(0, "-"); run = run[:-1]
        while run and run[0] not in _PLAIN: lost.add(run.pop(0))
        if run == [45]: out.insert(0, "-")
        elif run: out.append(chr(run[0]) if len(run) == 1 else "%s-%s" % (chr(run[0]), chr(run[-1])) if len(run) > 2 else chr(run[0]) + chr(run[1]))
    return "".join(out), lost


def _class(s):
    if len(s) == 1 and next(iter(s)) in _PLAIN: return char_pattern(chr(next(iter(s))), False)
    if _GAP not in s:
        text, lost = _runs(s)
        if not lost: return "[%s]" % text
    text, lost = _runs(_ALL - s)
    if not text or lost and len(s) > 40: raise NotConvertible("Search pattern too complex")          # lost: like NARROW, only the neighbors of the backslash match too
    return "[^%s]" % text


def _chars(op, arg, ci):
    """Characters one element of a pattern stands for, or None if it is not a single character"""
    import re._constants as K
    if op is K.LITERAL:
        if arg > 126: raise NotConvertible("Search pattern too complex")
        s = {arg if arg > 32 else _GAP}
    elif op is K.NOT_LITERAL: s = (_ALL | {_GAP}) - {arg}
    elif op is K.RANGE:
        if arg[0] < 33 or arg[1] > 126: raise NotConvertible("Search pattern too complex")
        s = set(range(arg[0], arg[1] + 1))
    elif op is K.CATEGORY:
        s = {K.CATEGORY_DIGIT: set(range(48, 58)), K.CATEGORY_WORD: set(_WORD), K.CATEGORY_SPACE: {_GAP}, K.CATEGORY_NOT_DIGIT: (_ALL | {_GAP}) - set(range(48, 58)), K.CATEGORY_NOT_WORD: (_ALL | {_GAP}) - _WORD}.get(arg)
        if s is None: raise NotConvertible("Search pattern too complex")
    elif op is K.IN:
        parts = [x for x in arg if x[0] is not K.NEGATE]; s = set().union(*(_chars(o, a, ci) for o, a in parts))
        if ci: s |= {ord(chr(c).swapcase()) for c in s if c > 0}
        if len(parts) < len(arg): s = (_ALL | {_GAP}) - s | (set() if any(x == (K.LITERAL, 32) or x == (K.CATEGORY, K.CATEGORY_SPACE) for x in parts) else {_GAP})      # [^\\n] still allows a space
    else: return None
    return s | {ord(chr(c).swapcase()) for c in s if c > 0} if ci else s


def _edge(items, ci, last=False):
    """-> (characters a part of a pattern can start or end with, can it be empty?)"""
    import re._constants as K
    out = set()
    for op, arg in (reversed(items) if last else items):
        if op is K.ANY: out |= _ALL | {_GAP}; return out, False
        s = _chars(op, arg, ci)
        if s is not None: return out | s, False
        if op is K.SUBPATTERN: a, empty = _edge(list(arg[3]), ci or bool(arg[1] & re.I), last)
        elif op is K.BRANCH: l = [_edge(list(x), ci, last) for x in arg[1]]; a, empty = set().union(*(x[0] for x in l)), any(x[1] for x in l)
        elif op in (K.MAX_REPEAT, K.MIN_REPEAT): a, empty = _edge(list(arg[2]), ci, last); empty = empty or arg[0] == 0
        else: raise NotConvertible("Search pattern too complex")
        out |= a
        if not empty: return out, False
    return out, True


def _write(items, ci):
    import re._constants as K
    out = []
    for op, arg in items:
        s = _chars(op, arg, ci)
        if s is not None: out.append(_class(s))
        elif op is K.ANY: out.append(".")
        elif op is K.SUBPATTERN: out.append("(%s)" % _write(list(arg[3]), ci or bool(arg[1] & re.I)))
        elif op is K.BRANCH: l = [_write(list(x), ci) for x in arg[1]]; out.append("(%s)%s" % ("|".join(x for x in l if x), "" if all(l) else "?"))
        elif op in (K.MAX_REPEAT, K.MIN_REPEAT):
            a, b, x = arg; x = list(x); body = _write(x, ci); body = body if len(x) == 1 else "(%s)" % body
            out.append(body + ({(0, 1): "?", (0, K.MAXREPEAT): "*", (1, K.MAXREPEAT): "+"}.get((a, b)) or ("{%d,}" % a if b is K.MAXREPEAT else "{%d}" % a if a == b else "{%d,%d}" % (a, b))))
        else: raise NotConvertible("Search pattern too complex")                                    # look-around, back references, anchors in the middle
    return "".join(out)


def _spread(items, last):
    """Splits "start or space" at an edge into two patterns"""
    import re._constants as K
    if not items: return [items]
    op, arg = items[-1 if last else 0]; rest = items[:-1] if last else items[1:]
    if op is K.SUBPATTERN and not arg[1] and not arg[2]: inner = [list(arg[3])]
    elif op is K.BRANCH: inner = [list(x) for x in arg[1]]
    else: return [items]
    if not any(o is K.AT for x in inner for o, _ in x) and not any(o in (K.BRANCH, K.SUBPATTERN) and "AT" in str(a) for x in inner for o, a in x): return [items]
    return [y for x in inner for y in _spread(rest + x if last else x + rest, last)]


def edge_patterns(v, ignore_case):
    import re._constants as K, re._parser as Q
    try: tree = Q.parse(v)
    except Exception: raise NotConvertible("Search pattern too complex")
    ci = ignore_case or bool(tree.state.flags & re.I); out = []; boundary = "[^0-9A-Za-z_]"
    alts = [z for y in _spread(list(tree), False) for z in _spread(y, True)]
    if len(alts) > 40: raise NotConvertible("Search pattern too complex")
    for a in alts:
        begin = end = [".*"]
        if a and a[0] == (K.AT, K.AT_BEGINNING): a = a[1:]; begin = [""]
        elif a and a[0] == (K.AT, K.AT_BOUNDARY):
            a = a[1:]; s, empty = _edge(a, ci)
            if empty or not s <= _WORD: raise NotConvertible("Search pattern too complex")
            begin = ["", ".*" + boundary]
        if a and a[-1] == (K.AT, K.AT_END): a = a[:-1]; end = [""]
        elif a and a[-1] == (K.AT, K.AT_BOUNDARY):
            a = a[:-1]; s, empty = _edge(a, ci, True)
            if empty or not s <= _WORD: raise NotConvertible("Search pattern too complex")
            end = ["", boundary + ".*"]
        i = 0
        while i < len(a):                                       # a boundary in the middle is only fine where it always holds
            if a[i] == (K.AT, K.AT_BOUNDARY):
                (l, e1), (r, e2) = _edge(a[:i], ci, True), _edge(a[i + 1:], ci)
                if e1 or e2 or not (l <= _WORD and not r & _WORD or r <= _WORD and not l & _WORD): raise NotConvertible("Search pattern too complex")
                a = a[:i] + a[i + 1:]
            else: i += 1
        if not a: raise NotConvertible("Search pattern too complex")
        body = _write(a, ci); out += [re.sub(r"(?:\.\*){2,}", ".*", b + body + c) for b in begin for c in end]
    return list(dict.fromkeys(out))


# Third way: word boundaries, ^ and $ anywhere in the pattern, and \S. The pattern becomes a small tree. Every place with a condition is split into the cases that fulfil it,
# for example "ends with a letter, then no letter follows". Own nodes: ("set", characters), ("seq", [..]), ("alt", [..]), ("rep", least, most or None, node), ("at", kind)
_ANY = _ALL | {_GAP}; _KIND = {True: _WORD, False: _ANY - _WORD}; MANY = 48


def _tree(items, ci):
    import re._constants as K
    out = []
    for op, arg in items:
        if op is K.LITERAL and arg in (10, 13): raise NotConvertible("Search pattern too complex")      # a line break looks like a space to Wazuh
        s = frozenset(_ALL) if op is K.IN and arg == [(K.CATEGORY, K.CATEGORY_NOT_SPACE)] or op is K.NOT_LITERAL and arg == 32 else _ANY if op is K.ANY else _chars(op, arg, ci)
        if s is not None: out.append(("set", frozenset(s)))
        elif op is K.SUBPATTERN: out.append(_tree(arg[3], (ci or bool(arg[1] & re.I)) and not arg[2] & re.I))
        elif op is K.BRANCH: out.append(("alt", [_tree(x, ci) for x in arg[1]]))
        elif op in (K.MAX_REPEAT, K.MIN_REPEAT): out.append(("rep", arg[0], None if arg[1] is K.MAXREPEAT else arg[1], _tree(arg[2], ci)))
        elif op is K.AT and arg in (K.AT_BEGINNING, K.AT_BEGINNING_STRING, K.AT_END, K.AT_END_STRING, K.AT_BOUNDARY): out.append(("at", "^" if "BEGIN" in str(arg) else "b" if "BOUND" in str(arg) else "$"))
        else: raise NotConvertible("Search pattern too complex")                                    # look-around, back references
    return ("seq", out)


def _asks(n): return n[0] == "at" or n[0] in ("seq", "alt") and any(map(_asks, n[1])) or n[0] == "rep" and _asks(n[3])


def _flat(n):
    """Alternatives without a condition inside a group: [[node, ..], ..]"""
    if not _asks(n): return [[n]]
    if n[0] == "at": return [[n]]
    if n[0] == "alt": out = [y for x in n[1] for y in _flat(x)]
    elif n[0] == "rep":
        if n[1:3] not in ((0, 1), (1, 1)): raise NotConvertible("Search pattern too complex")
        out = ([[]] if n[1] == 0 else []) + _flat(n[3])
    else:
        out = [[]]
        for x in n[1]:
            out = [a + b for a in out for b in _flat(x)]
            if len(out) > MANY: raise NotConvertible("Search pattern too complex")
    if len(out) > MANY: raise NotConvertible("Search pattern too complex")
    return out


def _empty(n): return n[0] == "seq" and all(map(_empty, n[1])) or n[0] == "alt" and any(map(_empty, n[1])) or n[0] == "rep" and (n[1] == 0 or _empty(n[3]))


def _only(n, word, last):
    """The texts of a node that are not empty and start (or end) with a letter (word) or with anything else -> node or None"""
    if n[0] == "set": s = n[1] & _KIND[word]; return ("set", s) if s else None
    if n[0] == "alt": l = [x for x in (_only(x, word, last) for x in n[1]) if x]; return ("alt", l) if l else None
    if n[0] == "rep":
        x = _only(n[3], word, last) if n[2] != 0 else None
        if not x: return None
        rest = ("rep", max(n[1] - 1, 0), None if n[2] is None else n[2] - 1, n[3]); return x if n[2] == 1 else ("seq", [rest, x] if last else [x, rest])
    l = []; items = n[1][::-1] if last else n[1]
    for i, x in enumerate(items):
        y = _only(x, word, last)
        if y: z = [y] + items[i + 1:]; l.append(("seq", z[::-1] if last else z))
        if not _empty(x): break
    return ("alt", l) if len(l) > 1 else l[0] if l else None


def _letters(s):
    """Class for a set of characters. '"', '$' and '/' cannot stand at the end of a range, there both neighbors match too"""
    if s == _ANY: return "."
    if len(s) == 1 and not s & {34, 36, 47}: return _class(s)
    for a, form in ((s, "[%s]"), (_ANY - s, "[^%s]")):
        if _GAP not in a:
            text, lost = _runs(a)
            if text and not lost: return form % text
    wide = s | {n for c in (34, 36, 47) if c in s for n in (c - 1, c + 1)}
    text, lost = _runs(wide - {_GAP})
    if not text or lost - set(b"[]^") or lost and (92 in s or len(s) <= 40): return _class(s)
    return "([%s]|[^!-~])" % text if _GAP in s else "[%s]" % text


def _print(n):
    if n[0] == "set": return _letters(n[1])
    if n[0] == "seq": return "".join("(%s)" % _print(x) if x[0] == "alt" else _print(x) for x in n[1])
    if n[0] == "alt": l = list(dict.fromkeys(map(_print, n[1]))); full = [x for x in l if x]; return "(%s)%s" % ("|".join(full), "" if len(full) == len(l) else "?") if full else ""
    a, b, x = n[1:]
    if b == 0 or not (body := _print(x)): return ""
    return (body if x[0] == "set" or x[0] == "seq" and len(x[1]) == 1 and x[1][0][0] == "set" else "(%s)" % body) + ({(0, 1): "?", (0, None): "*", (1, None): "+", (1, 1): ""}[a, b] if (a, b) in ((0, 1), (0, None), (1, None), (1, 1)) else "{%d,}" % a if b is None else "{%d}" % a if a == b else "{%d,%d}" % (a, b))


def effort(pattern, limit):
    """How much work the database of Wazuh has with a pattern. It turns it into a table of states and refuses patterns that need too much (determinize work limit of Lucene)."""
    import re._parser as Q
    steps, free = [], []                                        # steps[i]: (characters, next state), free[i]: states that are reached without a character

    def state(): steps.append(None); free.append([]); return len(free) - 1

    def build(n, a):
        """Adds a node behind state a -> last state"""
        if len(free) > 6000: raise NotConvertible("Search pattern too complex")
        if n[0] == "set": steps[a] = (n[1], b := state()); free[b] = []; c = state(); free[b].append(c); return c
        if n[0] == "seq":
            for x in n[1]: a = build(x, a)
            return a
        if n[0] == "alt":
            end = state()
            for x in n[1]: s = state(); free[a].append(s); free[build(x, s)].append(end)
            return end
        for _ in range(n[1]): a = build(n[3], a)
        if n[2] is None:
            s = state(); free[a].append(s); body = state(); free[s].append(body); free[build(n[3], body)].append(s); end = state(); free[s].append(end); return end
        end = state(); free[a].append(end)
        for _ in range(n[2] - n[1]): s = state(); free[a].append(s); a = build(n[3], s); free[a].append(end)
        return end
    build(_tree(list(Q.parse(pattern)), False), state()); near = {}

    def reach(i):
        if i not in near:
            seen, todo = {i}, [i]
            while todo:
                for x in free[todo.pop()]:
                    if x not in seen: seen.add(x); todo.append(x)
            near[i] = frozenset(x for x in seen if steps[x])
        return near[i]
    kinds = {}                                                  # characters that no part of the pattern tells apart count as one
    sets = list({s[0] for s in steps if s})
    for c in _ANY: kinds.setdefault(tuple(c in s for s in sets), c)
    first = reach(0); known, todo, work = {first}, [first], 0
    while todo:
        now = todo.pop(); work += len(now) + 1
        if work > limit: return work
        for c in kinds.values():
            new = frozenset().union(*(reach(steps[i][1]) for i in now if c in steps[i][0]))
            if new and new not in known: known.add(new); todo.append(new)
    return work


EFFORT = 20000


def split_patterns(v, ignore_case):
    import re._parser as Q
    try: tree = Q.parse(v)
    except Exception: raise NotConvertible("Search pattern too complex")
    some = ("rep", 0, None, ("set", _ANY)); out = []
    for alt in _flat(_tree(list(tree), ignore_case or bool(tree.state.flags & re.I))):
        parts, asks = [[some]], []                              # text, condition, text, condition, text
        for x in alt + [some]:
            if x[0] == "at": asks.append(x[1]); parts.append([])
            else: parts[-1].append(x)

        def go(i, text, before, need):
            """before: last character so far (None: nothing yet, True: a letter). need: what has to follow (None: anything, True: a letter, False: no letter, "end": nothing)"""
            if len(out) > MANY: raise NotConvertible("Search pattern too complex")
            if i == len(parts):
                if need is not True: out.append(text)
                return
            node = ("seq", parts[i]); ask = asks[i] if i < len(asks) else None
            cases = [(text, before, need)] if _empty(node) else []
            if need != "end" and ask != "^":
                start = node if need is None else _only(node, need, False)
                if ask == "b" and start: cases += [(text + "(%s)" % _print(x), k, None) for k in (True, False) for x in [_only(start, k, True)] if x]
                elif start:
                    if need is None: cases = []                 # the text may also be empty here, that is the same case
                    cases.append((text + ("(%s)" % _print(start) if start[0] == "alt" else _print(start)), False, None))
            for text2, last, follow in cases:
                if ask == "^":
                    if last is None: go(i + 1, text2, last, follow)
                elif ask == "$": go(i + 1, text2, last, "end") if follow is not True else None
                elif ask == "b":
                    want = not last
                    if follow in (None, want) or follow == "end" and not want: go(i + 1, text2, last, "end" if follow == "end" else want)
                else: go(i + 1, text2, last, follow)
        go(0, "", None, None)
    out = list(dict.fromkeys(re.sub(r"(?:\.\*){2,}", ".*", x) for x in out))
    if not out or any(x in (".*", "") for x in out) or any(len(x) < 951 and effort(x, EFFORT) > EFFORT for x in out): raise NotConvertible("Search pattern too complex")
    return out


def windash(v):
    m = re.search(r"(^|[\s\"'])([-/])(?=\w)", v)
    return [v] if not m else [v[:m.start(2)] + c + v[m.end(2):] for c in "-/\u2013\u2014\u2015"]


def b64_offsets(v):
    d = v.encode(); return [base64.b64encode(b" " * i + d)[(0, 2, 3)[i]:(None, -3, -2)[(len(d) + i) % 3]].decode() for i in range(3)]


# ---------------------------------------------------------------- Condition: ("sel", {field: value}), ("and"/"or", [..]), ("not", x), TRUE, FALSE
TRUE, FALSE = ("true",), ("false",)


def all_of(l):
    l = [x for x in l if x != TRUE]
    return FALSE if FALSE in l else TRUE if not l else l[0] if len(l) == 1 else ("and", l)


def any_of(l):
    l = [x for x in l if x != FALSE]
    return TRUE if TRUE in l else FALSE if not l else l[0] if len(l) == 1 else ("or", l)


def negate(x): return FALSE if x == TRUE else TRUE if x == FALSE else ("not", x)


class Converter:
    def __init__(self, fields, hashes, by_event_id=False, codes=()):
        self.fields, self.hashes, self.by_event_id, self.seen, self.missing = fields, hashes, by_event_id, set(), set()
        self.codes = [c for c in codes or () if c.isdigit()]                         # event IDs of the category
        self.here, self.open = None, []                                             # event IDs of the current block; fields that only some event IDs have

    def item(self, key, value, negated):
        field, *mod = key.split("|"); values = value if isinstance(value, list) else [value]; every = "all" in mod; mod = [m for m in mod if m not in ("all", "any")]
        if not field: raise NotConvertible("Searches the whole event instead of a field")
        if field == "EventID" and self.codes and not mod:
            mine = [c for c in self.codes if c in {"1" if str(x) == "4688" and self.codes == ["1"] else str(x) for x in values}]      # 4688 and Sysmon 1 both mean: a program was started
            if mine: return TRUE if len(mine) == len(self.codes) else ("sel", {"event.code": mine if len(mine) > 1 else mine[0]})
        if field == "EventID":
            if not self.by_event_id or negated or mod: raise NotConvertible("Unusual use of the event ID")
            self.seen |= {str(x) for x in values}; return ("sel", {"event.code": [str(x) for x in values] if len(values) > 1 else str(values[0])})
        if field == "EventType" and self.fields is _REG and not mod and values == ["SetValue"]: return TRUE
        if field.lower() in ("hashes", "imphash", "md5", "sha1", "sha256") and self.hashes: return self.hash_item(field, mod, values)
        if field == "User" and mod == ["contains"] and set(map(str, values)) <= {"AUTHORI", "AUTORI"}: target = "user.domain"
        else: target = self.fields.get(field)
        if field == "User" and not target and MORE_FIELDS and self.codes:
            try: return (all_of if every else any_of)([self.user(mod, str(v)) for v in values])
            except NotConvertible: pass                                 # counts as a missing field
        if isinstance(target, Only):                                            # other event IDs may use the same field for something else
            own = [] if self.here and self.here <= target.codes else [("sel", {"event.code": sorted(target.codes) if len(target.codes) > 1 else min(target.codes)})]
            return all_of(own + [(all_of if every else any_of)([self.value(target.field, mod, v) for v in values])])
        if isinstance(target, Inside): target = self.inside(target, mod, values)
        elif field == SOURCES and target: target = self.source(target, mod, values, negated)
        if isinstance(target, tuple) and target and target[0] in ("sel", "or", "true"): return target
        if isinstance(target, tuple) and target: return any_of([(all_of if every else any_of)([self.value(x, mod, v) for v in values]) for x in target])
        if not target:
            self.missing.add(field)
            if negated: raise NotConvertible(NO_FIELD)
            return FALSE
        parts = [self.value(target, mod, v) for v in values]
        if every: return all_of(parts)
        same = {}; rest = []          # merge equal fields into one list
        for t in parts:
            if t[0] == "sel" and len(t[1]) == 1: k, v = next(iter(t[1].items())); same.setdefault(k, []).extend(v if isinstance(v, list) else [v])
            else: rest.append(t)
        return any_of([("sel", {k: list(dict.fromkeys(v)) if len(set(v)) > 1 else v[0]}) for k, v in same.items()] + rest)

    def only_for(self, codes):
        """Does this event have the field? If the block does not name its event ID, all event IDs of the rule are checked at the end."""
        if self.here is None: self.open.append(codes); return True
        return self.here <= codes

    def user(self, mod, v):
        """Sysmon writes DOMAIN\\name, Wazuh 5 splits it into two fields"""
        name, domain = "user.name", "user.domain"; parts = v.replace("\\\\", "\\").split("\\")
        if mod not in ([], ["contains"], ["startswith"], ["endswith"]) or len(parts) > 2 or not v or "?" in v: raise NotConvertible("Unusual use of the user name")
        if len(parts) == 1:
            if "*" in v or not mod: raise NotConvertible("Unusual use of the user name")
            return any_of([self.value(x, mod, v) for x in (name, domain)]) if mod == ["contains"] else self.value(domain if mod == ["startswith"] else name, mod, v)
        left = self.value(domain, ["endswith"] if mod in (["contains"], ["endswith"]) else [], parts[0]) if parts[0] not in ("", "*") else TRUE
        right = self.value(name, ["startswith"] if mod in (["contains"], ["startswith"]) else [], parts[1]) if parts[1] not in ("", "*") else TRUE
        return all_of([left, right])

    def inside(self, target, mod, values):
        """Whole value inside the text of another field, or None if the rule looks for a part of it"""
        if mod or not all(isinstance(v, (str, int)) and not isinstance(v, bool) and re.fullmatch(r"[\w-]+", str(v)) for v in values): return None
        if target.names and not all(str(v) in target.names for v in values) or target.codes and not self.only_for(target.codes): return None
        found = [text_pattern(target.text.replace("{}", target.names[str(v)] if target.names else str(v))) + "([^!-~].*)?" for v in values]
        return self.finish(target.field, found)

    def source(self, known, mod, values, negated):
        """The source of the event: nothing to check if the event ID already belongs to it"""
        return TRUE if not mod and not negated and len(values) == 1 and values[0] in known and self.only_for(known[values[0]]) else None

    def hash_item(self, field, mod, values):
        out = {}
        for v in values:
            m = re.fullmatch(r"(?:(MD5|SHA1|SHA256|IMPHASH)=)?([0-9a-f]{32,64})", str(v), re.I)
            if not m: raise NotConvertible("Hash in an unusual form")
            kind = (m[1] or (field if field.lower() != "hashes" else {32: "MD5", 40: "SHA1", 64: "SHA256"}.get(len(m[2]), "?"))).upper()
            if kind not in self.hashes: raise NotConvertible("Hash in an unusual form")
            out.setdefault(self.hashes[kind], []).append(m[2].upper())
        return any_of([("sel", {k: v if len(v) > 1 else v[0]}) for k, v in out.items()])

    def value(self, target, mod, v):
        if target == "network.direction":
            if str(v).lower() not in ("true", "false") or mod: raise NotConvertible("Unusual use of the connection direction")
            return ("sel", {target: "egress" if str(v).lower() == "true" else "ingress"})
        if v is None or v == "" and not mod: return negate(("sel", {target + "|exists": True}))
        if mod == ["exists"]: n = ("sel", {target + "|exists": True}); return n if v else negate(n)
        if target == "file.code_signature.valid":
            if mod or str(v).lower() not in ("true", "false"): raise NotConvertible("Unusual use of the signature")
            return ("sel", {target: str(v).lower() == "true"})
        if target in IP or target in NUMERIC:
            if target in IP and mod == ["cidr"]: return ("sel", {target + "|cidr": str(v)})
            if target in IP and mod == ["startswith"] and re.fullmatch(r"(\d{1,3}\.){1,3}", str(v)): n = str(v).count("."); return ("sel", {target + "|cidr": "%s/%d" % (".".join((str(v).split(".")[:-1] + ["0"] * 4)[:4]), 8 * n)})
            if mod or not re.fullmatch(r"[0-9a-fA-F.:]+", str(v)): raise NotConvertible("Matches an address or port as a text fragment")
            return ("sel", {target: int(v) if target in NUMERIC else str(v)})
        if not isinstance(v, (str, int, float)) or isinstance(v, bool): v = str(v).lower()
        v = str(v)
        if mod and mod[0] == "re":
            if set(mod[1:]) - {"i"}: raise NotConvertible("Search pattern too complex")
            try: return self.finish(target, regex_patterns(v, "i" in mod))
            except NotConvertible as problem:
                for way in (edge_patterns, split_patterns):
                    try: return self.finish(target, way(v, "i" in mod))
                    except NotConvertible: pass
                raise problem
        variants, narrow = [v], False
        if "windash" in mod: variants = windash(v); mod = [x for x in mod if x != "windash"]
        if mod[:1] == ["base64offset"]: variants = b64_offsets(v); mod = mod[1:]; narrow = True
        if mod not in ([], ["contains"], ["startswith"], ["endswith"]): raise NotConvertible("Modifier %s is not supported" % "/".join(mod))
        before, after = mod[:1] in (["contains"], ["endswith"]), mod[:1] in (["contains"], ["startswith"]); out = []
        for x in variants:
            m = "".join(char_pattern(c, False) for c in x) if narrow else text_pattern(x)
            out.append(re.sub(r"(?:\.\*){2,}", ".*", (".*" if before else "") + m + (".*" if after else "")))
        return self.finish(target, out)

    @staticmethod
    def finish(target, pattern):
        from rmig.translate import re_dialect
        for m in pattern:
            if len(m) > 950: raise NotConvertible("Search text too long")
            if re_dialect.problems(m): raise NotConvertible("Search pattern too complex")
        return ("sel", {target + "|re": pattern if len(pattern) > 1 else pattern[0]})

    def block(self, b, negated):
        if isinstance(b, dict):
            v = b.get("EventID"); self.here = None if v is None else {str(x) for x in (v if isinstance(v, list) else [v])}
            return all_of([self.item(k, v, negated) for k, v in b.items()])
        if isinstance(b, list) and b and all(isinstance(x, dict) for x in b): return any_of([self.block(x, negated) for x in b])
        raise NotConvertible("Searches the whole event instead of a field")

    def parse_condition(self, detection):
        c = detection.get("condition")
        if isinstance(c, list): return any_of([self.parse_condition(dict(detection, condition=x)) for x in c])
        if not isinstance(c, str) or "|" in c: raise NotConvertible("Counts or correlates several events")
        t = re.findall(r"\(|\)|[^\s()]+", c); names = [k for k in detection if k not in ("condition", "timeframe")]; i = 0
        if "timeframe" in detection: raise NotConvertible("Counts or correlates several events")

        def select(pattern):
            if pattern == "them": return [n for n in names if not n.startswith("_")]
            r = re.compile(re.escape(pattern).replace(r"\*", ".*") + r"\Z"); l = [n for n in names if r.match(n)]
            if not l: raise NotConvertible("Condition could not be parsed")
            return l

        def parse_or(negated):
            nonlocal i; l = [parse_and(negated)]
            while i < len(t) and t[i].lower() == "or": i += 1; l.append(parse_and(negated))
            return any_of(l)

        def parse_and(negated):
            nonlocal i; l = [parse_not(negated)]
            while i < len(t) and t[i].lower() == "and": i += 1; l.append(parse_not(negated))
            return all_of(l)

        def parse_not(negated):
            nonlocal i
            if i >= len(t): raise NotConvertible("Condition could not be parsed")
            x = t[i]; i += 1
            if x.lower() == "not": return negate(parse_not(not negated))
            if x == "(":
                n = parse_or(negated)
                if i >= len(t) or t[i] != ")": raise NotConvertible("Condition could not be parsed")
                i += 1; return n
            if x.lower() in ("1", "any", "all") and t[i:i + 1] and t[i].lower() == "of":
                l = [self.block(detection[n], negated) for n in select(t[i + 1])]; i += 2; return (all_of if x.lower() == "all" else any_of)(l)
            if x not in detection: raise NotConvertible("Condition could not be parsed")
            return self.block(detection[x], negated)
        n = parse_or(False)
        if i != len(t): raise NotConvertible("Condition could not be parsed")
        return n


STARTS = dict(SYSMON["process_creation"][1], NewProcessName="process.executable", ParentProcessName="process.parent.executable", ProcessCommandLine="process.command_line")
SYSMON["process_creation"] = (["1"], STARTS, _H_P)
SAME_EVENT = {c: k for k in ("process_creation", "file_change", "network_connection", "driver_load", "image_load", "create_remote_thread", "raw_access_thread", "process_access", "file_event", "registry_event", "create_stream_hash", "pipe_created", "dns_query", "file_delete", "process_tampering") for c in SYSMON[k][0]}


def event_category(y):
    """Category of a rule that names the event by its ID, if every way to match it asks for that ID. Otherwise None."""
    service, d = y["logsource"].get("service"), y.get("detection"); names = set()

    def ids(b):
        """All event IDs of a block, or None if a part of it has none"""
        if isinstance(b, list): l = [ids(x) for x in b]; return None if not l or None in l else set().union(*l)
        if not isinstance(b, dict): return None
        names.update(str(k).split("|")[0] for k in b)
        v = b.get("EventID"); return None if v is None else {str(x) for x in (v if isinstance(v, list) else [v])}
    if not isinstance(d, dict): return None
    blocks = {k: ids(v) for k, v in d.items() if k not in ("condition", "timeframe")}; found = set().union(*(v for v in blocks.values() if v))
    if not found: return None
    if service == "security": category = "process_creation" if found == {"4688"} and names & {"NewProcessName", "CommandLine", "ProcessCommandLine", "ParentProcessName"} else None
    else: category = {SAME_EVENT.get(c) for c in found}; category = category.pop() if len(category) == 1 else None
    if not category or not names & set(SYSMON[category][1]): return None
    ok = ("sel", {"id": 1}); other = ("sel", {})

    class Shape(Converter):
        def block(self, b, negated): return ok if ids(b) else other

    def asks(n): return n == ok or n[0] == "and" and any(asks(x) for x in n[1]) or n[0] == "or" and all(asks(x) for x in n[1])
    try: return category if asks(Shape({}, {}).parse_condition(d)) else None
    except NotConvertible: return None


def map_source(y):
    """Log source -> (integration, dataset, event IDs or None, fields, hashes)"""
    q = y.get("logsource") or {}; k, d = q.get("category"), q.get("service")
    if q.get("product") == "windows" and not k and d in ("sysmon", "security"): k, d = event_category(y), d; d = None if k else d
    if k in SYSMON and d == "sysmon": d = None
    if q.get("product") == "linux":
        if k == "process_creation": return "auditd", "auditd", ["SYSCALL"], LINUX, {}
        raise NotConvertible("Log source does not reach Wazuh 5 in a usable form")
    if k in SYSMON and not d: c, f, s = SYSMON[k]; return "windows", "sysmon", c, f, s
    if (k or "").startswith("ps_") or (d or "").startswith("powershell"): raise NotConvertible("Searches PowerShell script text, which Wazuh 5 only matches word by word")
    if MORE_FIELDS and d == "system" and not k: return "windows", "system", None, {"ImagePath": "process.executable", "ServiceName": "service.name", SOURCES: SYSTEM_SOURCE}, {}
    if d in SERVICE and not k: a, f = SERVICE[d]; return "windows", a, None, f, {}
    raise NotConvertible("Log source does not reach Wazuh 5 in a usable form")


def iso_date(x):
    m = re.match(r"(\d{4})[-/](\d{2})[-/](\d{2})", str(x)); return "%s-%s-%sT00:00:00Z" % m.groups() if m else "2026-01-01T00:00:00Z"


def convert(path, y, link=None, license_text="Detection Rule License 1.1: https://github.com/SigmaHQ/Detection-Rule-License"):
    """-> dict(id, title, level, kind, codes, rule) or NotConvertible"""
    from rmig.translate import sigma as S
    integration, dataset, codes, fields, hashes = map_source(y)
    more = MORE.get((dataset, codes[0] if codes and len(codes) == 1 else None)) if MORE_FIELDS else None
    if more: fields = dict(fields, **more)
    w = Converter(fields, hashes, codes is None, codes)
    n = w.parse_condition(y["detection"])
    if n == FALSE: raise NotConvertible(NO_FIELD)
    if n == TRUE: raise NotConvertible("Condition would always match")
    fixed = {"wazuh.integration.name": integration}
    if integration == "windows": fixed["event.dataset"] = dataset
    if codes is None:
        if not w.seen: raise NotConvertible("No event ID")
        codes = sorted(w.seen)
        if not all(w.seen <= x for x in w.open): raise NotConvertible(NO_FIELD)
    else: c = [x.split()[0] for x in codes]; fixed["event.code"] = c if len(c) > 1 else c[0]
    n = ("and", [("sel", fixed), n])
    detection = S.render(n)
    if S._masse(S.simplify(n)) > 1 and S._masse(S._klammern(S.simplify(n))) > 1: raise NotConvertible("Rule is too large for Wazuh 5")
    rule_id = str(y.get("id")); title = str(y.get("title") or rule_id); link = link or "https://github.com/SigmaHQ/sigma/blob/master/" + path
    text = str(y.get("description") or "").strip()[:900]
    if w.missing: text += "\nDropped during conversion because Wazuh 5 has no such field: " + ", ".join(sorted(w.missing))
    cond = detection.pop("condition")
    rule = {"title": title, "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "sigma:" + rule_id)), "status": "experimental", "description": text, "author": str(y.get("author") or "SigmaHQ"), "references": [link, "Sigma rule " + rule_id, license_text] + [str(x) for x in (y.get("references") or [])[:5]],
             "level": y["level"], "enabled": True, "logsource": {"product": "wazuh4-on-" + integration}, "detection": dict(detection, condition=cond), "tags": ["sigma." + rule_id] + [str(x) for x in y.get("tags") or []]}
    return dict(id=rule_id, title=title, level=y["level"], status=y.get("status"), kind=dataset, codes=codes, rule=rule, path=path, iso_date=iso_date(y.get("date")), source=(y.get("logsource") or {}).get("category") or (y.get("logsource") or {}).get("service"))


# ---------------------------------------------------------------- Run
def download(commit):
    a = urllib.request.Request(SOURCE + commit, headers={"User-Agent": "rule-converter"})
    with urllib.request.urlopen(a, timeout=120) as x: d = x.read(100 * MB + 1)
    if len(d) > 100 * MB: raise ValueError("SigmaHQ is larger than expected")
    return d


def read_rules(data):
    import yaml
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.infolist():
            p = n.filename.split("/", 1)[-1]
            if re.fullmatch(r"rules(-emerging-threats|-threat-hunting|-compliance|-dfir)?/.+\.yml", p) and n.file_size < MB:
                try: l = [y for y in yaml.safe_load_all(z.read(n)) if y]
                except yaml.YAMLError: l = []
                yield p, l


LEVELS = ("critical", "high", "medium", "low", "informational")


def convert_all(data):
    """-> (converted rules, {reason: count}, number of all rules)"""
    converted, skipped, total = [], {}, 0
    def skip(g): skipped[g] = skipped.get(g, 0) + 1
    for p, l in read_rules(data):
        total += 1
        if len(l) != 1 or not isinstance(l[0], dict) or not isinstance(l[0].get("detection"), dict): skip("Counts or correlates several events"); continue
        y = l[0]
        if (y.get("logsource") or {}).get("product") not in ("windows", "linux"): skip("Not for Windows or Linux"); continue
        if y.get("level") not in LEVELS: skip("No level"); continue
        if y.get("status") in ("deprecated", "unsupported"): skip("Deprecated or unsupported by Sigma"); continue
        try: converted.append(convert(p, y))
        except NotConvertible as f: skip(str(f))
    return converted, skipped, total


def yaml_text(x, t=0):
    """Small YAML writer: strings are always written as JSON strings, which is valid YAML"""
    e = "  " * t
    def k(s): return s if re.fullmatch(r"[A-Za-z_][\w.|-]*", s) and s.lower() not in ("null", "true", "false", "yes", "no", "on", "off", "y", "n") else json.dumps(s, ensure_ascii=False)
    def w(v): return json.dumps(v, ensure_ascii=False)
    out = []
    if isinstance(x, dict):
        for a, b in x.items():
            if isinstance(b, (dict, list)) and b: out += [e + k(a) + ":", yaml_text(b, t + 1)]
            else: out.append(e + k(a) + ": " + w(b))
    else:
        for b in x:
            if isinstance(b, (dict, list)) and b: out += [e + "-", yaml_text(b, t + 1)]
            else: out.append(e + "- " + w(b))
    return "\n".join(out)


def file_name(s): return re.sub(r'[^\w.-]+', "_", s)[:80].strip("._") or "x"


# ---------------------------------------------------------------- Public download
def api_form(r):
    """The rule as the Wazuh 5 Content Manager API expects it"""
    g = r["rule"]
    return {"metadata": {"title": g["title"], "author": g["author"][:250], "date": r["iso_date"], "modified": r["iso_date"], "description": g["description"], "references": g["references"], "documentation": "", "supports": []},
            "level": g["level"], "status": g["status"], "enabled": True, "logsource": g["logsource"], "detection": g["detection"], "tags": [x for x in g["tags"] if re.fullmatch(r"[a-z0-9_-]+\.[a-z0-9_.-]+", x)]}


def write_download(converted, skipped, total, commit, target, drivers, drivers_commit):
    """Writes the public download. Contains nothing but converted rules of SigmaHQ and LOLDrivers."""
    shutil.rmtree(target, ignore_errors=True); os.makedirs(target); here = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); files = {}
    for n, q in (("README.md", "src/SIGMA-README.md"), ("LICENSE.md", "licenses/LICENSE-SIGMA.md"), ("LICENSE-LOLDRIVERS.md", "licenses/LICENSE-LOLDRIVERS.md")):
        with open(os.path.join(here, q), encoding="utf-8") as f: files[n] = f.read()
    table = io.StringIO(); c = csv.writer(table, lineterminator="\n"); c.writerow(["level", "log source", "title", "author", "sigma id", "file", "original"])
    for r in sorted(converted, key=lambda r: (LEVELS.index(r["level"]), r["source"] or "", r["title"], r["id"])):
        files["rules/" + r["name"]] = r["text"]; files["api/" + r["name"][:-4] + ".json"] = json.dumps(api_form(r), ensure_ascii=False, indent=1) + "\n"
        c.writerow(["'" + x if x[:1] in "=+-@" and x else x for x in (r["level"], r["source"] or "", r["title"], r["rule"]["author"], r["id"], r["name"], r["rule"]["references"][0])])
    files["rules.csv"] = table.getvalue()
    with zipfile.ZipFile(os.path.join(target, "sigma-rules-wazuh5.zip"), "w", zipfile.ZIP_DEFLATED) as a:      # fixed dates: same rules, same file
        for n in sorted(files): i = zipfile.ZipInfo("sigma-rules-wazuh5/" + n, (2026, 1, 1, 0, 0, 0)); i.compress_type = zipfile.ZIP_DEFLATED; i.external_attr = 0o644 << 16; a.writestr(i, files[n].encode("utf-8"))
    levels = ", ".join("%d %s" % (sum(r["level"] == x for r in converted), x) for x in LEVELS); win = sum(r["rule"]["logsource"]["product"].endswith("windows") for r in converted)
    write_text(os.path.join(target, "notes.md"), """**[Download sigma-rules-wazuh5.zip](https://github.com/%s/releases/download/sigma-rules/sigma-rules-wazuh5.zip)**

%d detection rules, converted for Wazuh 5 (%s; %d for Windows and %d for Linux). %d come from [SigmaHQ](https://github.com/SigmaHQ/sigma) and %d from [LOLDrivers](https://github.com/magicsword-io/LOLDrivers), a list of drivers that attackers abuse. Updated automatically when one of them changes.

Test the rules before you rely on them. How to use them is explained in the README inside the zip.

Based on LOLDrivers commit [%s](https://github.com/magicsword-io/LOLDrivers/tree/%s) and SigmaHQ commit [%s](https://github.com/SigmaHQ/sigma/tree/%s). %d SigmaHQ rules were checked. Not converted:

| Reason | Rules |
|---|---|
%s

The rules belong to their authors. SigmaHQ rules are licensed under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), the LOLDrivers lists under the [Apache License 2.0](https://github.com/magicsword-io/LOLDrivers/blob/main/LICENSE). Each rule names its author and links to the original. They were modified by this converter. This is not a project of SigmaHQ, LOLDrivers or Wazuh Inc.
""" % (os.environ.get("GITHUB_REPOSITORY") or "juergen2025sys/Rule-Converter", len(converted), levels, win, len(converted) - win, len(converted) - drivers, drivers, drivers_commit[:7], drivers_commit, commit[:7], commit, total, "\n".join("| %s | %d |" % (g, n) for g, n in sorted(skipped.items(), key=lambda t: -t[1]))))


def run(commit, target, drivers, drivers_commit):
    """Writes the download and notes.md to target. drivers: converted rules of LOLDrivers. -> (number of all rules, {level: converted rules}, converted rules for Windows)"""
    converted, skipped, total = convert_all(download(commit))
    if total < 1000 or len(converted) < 1500: raise ValueError("SigmaHQ looks different than expected: %d rules, %d converted" % (total, len(converted)))
    converted += drivers
    for r in converted: r["text"] = yaml_text(r["rule"]) + "\n"; r["name"] = file_name(r["title"])[:60] + "-" + r["id"][:8] + ".yml"
    write_download(converted, skipped, total, commit, target, len(drivers), drivers_commit)
    return total + len(drivers), {x: sum(r["level"] == x for r in converted) for x in LEVELS}, sum(r["rule"]["logsource"]["product"].endswith("windows") for r in converted)


def write_text(p, t):
    with open(p, "w", encoding="utf-8", newline="\n") as f: f.write(t)
