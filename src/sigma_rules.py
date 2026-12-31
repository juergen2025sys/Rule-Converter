# -*- coding: utf-8 -*-
"""Converts SigmaHQ rules into Wazuh 5 rules.

All rules for Windows and Linux are read. The field names follow the decoders that ship with Wazuh 5.0.
A rule that cannot be converted exactly is left out and counted with the reason.
"""
import base64, csv, io, json, os, re, shutil, urllib.request, uuid, zipfile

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
    def __init__(self, fields, hashes, by_event_id=False): self.fields, self.hashes, self.by_event_id, self.seen, self.missing = fields, hashes, by_event_id, set(), set()

    def item(self, key, value, negated):
        field, *mod = key.split("|"); values = value if isinstance(value, list) else [value]; every = "all" in mod; mod = [m for m in mod if m != "all"]
        if not field: raise NotConvertible("Searches the whole event instead of a field")
        if field == "EventID":
            if not self.by_event_id or negated or mod: raise NotConvertible("Unusual use of the event ID")
            self.seen |= {str(x) for x in values}; return ("sel", {"event.code": [str(x) for x in values] if len(values) > 1 else str(values[0])})
        if field == "EventType" and self.fields is _REG and not mod and values == ["SetValue"]: return TRUE
        if field.lower() in ("hashes", "imphash", "md5", "sha1", "sha256") and self.hashes: return self.hash_item(field, mod, values)
        if field == "User" and mod == ["contains"] and set(map(str, values)) <= {"AUTHORI", "AUTORI"}: target = "user.domain"
        else: target = self.fields.get(field)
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
            m = regex_patterns(v, "i" in mod); return self.finish(target, m)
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
        if isinstance(b, dict): return all_of([self.item(k, v, negated) for k, v in b.items()])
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


def map_source(y):
    """Log source -> (integration, dataset, event IDs or None, fields, hashes)"""
    q = y.get("logsource") or {}; k, d = q.get("category"), q.get("service")
    if q.get("product") == "linux":
        if k == "process_creation": return "auditd", "auditd", ["SYSCALL"], LINUX, {}
        raise NotConvertible("Log source does not reach Wazuh 5 in a usable form")
    if k in SYSMON and not d: c, f, s = SYSMON[k]; return "windows", "sysmon", c, f, s
    if (k or "").startswith("ps_") or (d or "").startswith("powershell"): raise NotConvertible("Searches PowerShell script text, which Wazuh 5 only matches word by word")
    if d in SERVICE and not k: a, f = SERVICE[d]; return "windows", a, None, f, {}
    raise NotConvertible("Log source does not reach Wazuh 5 in a usable form")


def iso_date(x):
    m = re.match(r"(\d{4})[-/](\d{2})[-/](\d{2})", str(x)); return "%s-%s-%sT00:00:00Z" % m.groups() if m else "2026-01-01T00:00:00Z"


def convert(path, y, link=None, license_text="Detection Rule License 1.1: https://github.com/SigmaHQ/Detection-Rule-License"):
    """-> dict(id, title, level, kind, codes, rule) or NotConvertible"""
    from rmig.translate import sigma as S
    integration, dataset, codes, fields, hashes = map_source(y); w = Converter(fields, hashes, codes is None)
    n = w.parse_condition(y["detection"])
    if n == FALSE: raise NotConvertible(NO_FIELD)
    if n == TRUE: raise NotConvertible("Condition would always match")
    fixed = {"wazuh.integration.name": integration}
    if integration == "windows": fixed["event.dataset"] = dataset
    if codes is None:
        if not w.seen: raise NotConvertible("No event ID")
        codes = sorted(w.seen)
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
