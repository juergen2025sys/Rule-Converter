# -*- coding: utf-8 -*-
"""Finds Sigma rules for Windows, Windows Server and Linux outside of SigmaHQ, filters them strictly and converts the rest for Wazuh 5.

Writes one zip per list (see LISTS) and the page of the release: public/community-rules*.zip, public/community-notes.md and data/community.json. Everything read here was written by strangers:
it is only parsed, never executed, and every text is cleaned before it is written anywhere.
"""
import base64, calendar, collections, concurrent.futures, copy, csv, datetime, hashlib, http.client, io, json, math, os, re, sys, tempfile, threading, time, unicodedata
import urllib.error, urllib.parse, urllib.request, uuid, zipfile

sys.dont_write_bytecode = True
SRC = os.path.dirname(os.path.abspath(__file__)); HERE = os.path.dirname(SRC)      # HERE: main folder of the repository
sys.path.insert(0, SRC)
import normal_events  # noqa: E402
import sigma_rules  # noqa: E402

API, RAW, ARCHIVE, START = "https://api.github.com", "https://raw.githubusercontent.com", "https://codeload.github.com", time.time()
MAX_SECONDS, MAX_REPOS, MAX_FILES, MAX_BYTES = 2400, 750, 2000, 200000       # per run, per run, per repository, per file
READERS, FILE_READERS = 16, 16       # repositories and single files that are read at the same time
MANY_FILES, MAX_ARCHIVE, MAX_REPO_SECONDS = 40, 60 << 20, 300       # from this many files on, a repository is read as one archive; largest archive; longest time for one repository
WAIT_DAYS = 0.9            # a rule has to be unchanged for about a day. GitHub's own time of the last push to its collection counts too.
AGAIN_DAYS = 7             # New collections are searched once a day, and more often while some are still unread. Repositories without usable rules are read again after a week. All other runs only read the known collections.
KEEP_DAYS = 45             # how long a rule that disappeared is remembered
LISTS = {"windows": ("community-rules-wazuh5", "Windows", "Windows PCs"), "server": ("community-rules-server-wazuh5", "Windows Server", "Windows servers, for example Active Directory, Exchange and IIS. Use them together with the Windows list"), "linux": ("community-rules-linux-wazuh5", "Linux", "Linux, based on started programs (auditd)")}      # list: (file, name, what for)
RECENT, RECENT_DAYS = "community-rules-recent-wazuh5", 183      # extra download: only the rules of the Windows list that their authors wrote or changed in the last 6 months
SINCE = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=730)).strftime("%Y-%m-%d")
SEARCHES = ["topic:sigma-rules", "topic:sigma-rule", '"sigma rules" in:name,description', '"sigma-rules" in:name', '"sigma rule" in:description',
            "sigma detection in:name,description", "sigma sysmon in:name,description,topics", "sigma hunting in:name,description,topics",
            "topic:detection-engineering sigma", "topic:detection-as-code sigma", "topic:threat-hunting sigma",
            '"sigma-detection" in:name', '"detection-rules" in:name', '"detection rules" sigma in:name,description,readme', "sigma windows malware in:name,description,topics", "sigma ransomware in:name,description,topics",
            "sigma mitre attack in:name,description,topics", "sigma siem rules in:name,description,topics", "sigma edr in:name,description,topics", "sigma yara in:name,description,topics", "sigma lolbas in:name,description,topics",
            "topic:sysmon sigma", "topic:blue-team sigma", "topic:dfir sigma", "topic:mitre-attack sigma"]
CONTENT = ["winword.exe excel.exe windows", "outlook.exe windows", "onenote.exe windows", "category driver_load windows", "category image_load windows", "category process_access windows", "category registry_set windows",
           "category file_event windows", "category create_remote_thread windows", "category pipe_created windows", "category dns_query windows", "nvidia windows", "amd driver windows", "infostealer browser windows", "ransomware windows",
           "javaw.exe windows", "discord windows", "telegram windows", "clickfix windows", "npm node.exe windows", "python.exe windows", "rundll32.exe windows", "mshta.exe windows", "schtasks.exe windows", "msbuild.exe windows",
           "defender tampering windows", "uac bypass windows", "keylogger windows", "remote access tool windows", "credential access windows", "linux process_creation", "linux persistence"]      # words inside of the rules
DONE_ELSEWHERE = {"sigmahq", "magicsword-io"}      # already part of the main download
BLOCKED = {"redezvous2004/opsis"}      # never read: these rules need data of their own project and match everything without it
FREE = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC0-1.0", "Unlicense", "0BSD"}
DRL = "Detection Rule License"
SKIP_PATH = re.compile(r"(^|/)(\.github|node_modules|vendor|dist|tests?|testdata|fixtures|samples?|examples?|templates?|deprecated)/", re.I)
SERVER = re.compile(r"\b(exchange|proxy(logon|shell)|sharepoint|toolshell|iis|w3wp|web ?shells?|web ?servers?|ad ?fs|ad ?cs|certighost|active ?directory|"
                    r"domain controllers?|dcsync|dcshadow|kerbero\w*|krbtgt|(golden|silver) ticket|netlogon|zerologon|ntds\w*|gpo|group policy|veeam|moveit|"
                    r"mssql|sql ?server|sqlservr|confluence|atlassian|tomcat|php\w*|wordpress|joomla|mediawiki|hyper ?v|vmswitch|wsus|sccm|configuration manager|"
                    r"citrix|netscaler|dhcp|dns ?server|vcenter|esxi?|azure\w*|entra|aws|gcp|o365|m365|office ?365|sitecore|crushftp|wing ?ftp|gladinet|n ?able|ncentral|"
                    r"solarwinds|manageengine|goanywhere|telerik|coldfusion|weblogic|ivanti|forti\w*|palo ?alto|landscope|langflow|docker|kubernetes|rras|geoserver|java (application server|servlet)|servlet|mysql|postgres\w*|adobe campaign|catdv|papercut|hfs|saml|aadinternals|hybrid identity|domain (trust|federation|controller|credentials?)|as rep|sid history|dedicated server|web module|web service|jenkins|gitlab|teamcity|screenconnect server|billing)\b", re.I)
SERVER_PROGRAM = re.compile(r"(w3wp|sqlservr|umworkerprocess|msexchange\w*|php-cgi|httpd|nginx|tomcat\d*|dns|ntdsutil|vmms|ccmexec|smsexec)\.exe$", re.I)
READS = re.compile(r"\b(access(es|ed|ing)?|reads?|reading|steal(s|ing|er)?|infostealer|harvest\w*)\b", re.I)
WRITES = re.compile(r"\b(creat\w*|writ\w*|wrote|drop\w*|plant\w*|stag(ed|ing)|modif\w*|saved?)\b", re.I)
UNREAD = set()             # not read because time or requests ran out
LEFT = ["?"]                # requests GitHub still allows in this hour
LOCK, NOTES, ARCHIVES, COUNT, FILES = threading.Lock(), [], threading.Semaphore(3), collections.Counter(), concurrent.futures.ThreadPoolExecutor(FILE_READERS)      # only three archives in memory at the same time


def note(text):
    with LOCK:
        if text not in NOTES: NOTES.append(text)


def progress(text):
    """Shows at once in the log of GitHub where the run is"""
    s = int(time.time() - START); print("[%d:%02d] %s" % (s // 60, s % 60, text), flush=True)


def late(reserve=0): return time.time() - START > MAX_SECONDS - reserve


# ---------------------------------------------------------------- GitHub, read only
class NoDetour(urllib.request.HTTPRedirectHandler):
    """Follows redirects only inside api.github.com, so the token never goes to another server"""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, newurl) if newurl.startswith(API + "/") else None


OPENER = urllib.request.build_opener(NoDetour)


def fetch(url, limit=20 << 20):
    api = url.startswith(API + "/")
    if not api and not url.startswith((RAW + "/", ARCHIVE + "/")): raise ValueError("Unexpected address")
    for attempt in range(3):
        if late(): note("The time ran out, not everything was read"); return None
        head = {"User-Agent": "rule-converter"}
        if api:
            head.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
            key = "/search/code" in url and os.environ.get("SEARCH_TOKEN", "").strip() or os.environ.get("GH_TOKEN")      # GitHub hardly allows content searches with the token of a workflow
            if key: head["Authorization"] = "Bearer " + key
        try:
            with OPENER.open(urllib.request.Request(url, headers=head), timeout=20) as r:
                data = r.read(limit + 1)
                if api and "/search/" not in url: LEFT[0] = r.headers.get("X-RateLimit-Remaining", "?")
            return data if len(data) <= limit else None
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                wait = int(e.headers.get("Retry-After") or 0) if str(e.headers.get("Retry-After") or "0").isdigit() else 30
                if not wait and e.headers.get("X-RateLimit-Remaining") == "0": wait = int(e.headers.get("X-RateLimit-Reset") or 0) - int(time.time()) + 1
                if e.code == 403 and not wait: return None
                if wait > 70:
                    note("GitHub allowed fewer searches than planned" if "/search/" in url else "GitHub's request limit was reached, not everything was read"); return None
                if wait > 30: progress("GitHub asks for a pause of %d seconds" % wait)
                time.sleep(max(1, wait or 20 * (attempt + 1))); continue
            if e.code == 401 and "/search/code" in url: note("The search token was rejected, it has probably expired")
            if e.code < 500: return None
        except (OSError, ValueError, http.client.HTTPException): pass
        time.sleep(2 + 2 * attempt)
    note("Some requests failed, a few rules can be missing"); return None


def api(path):
    data = fetch(API + path)
    try: return json.loads(data) if data else None
    except ValueError: return None


def search():
    """-> {repository: what GitHub knows about it} for everything that could contain Sigma rules"""
    found, own = {}, (os.environ.get("GITHUB_REPOSITORY_OWNER") or "").lower()
    for i, q in enumerate(SEARCHES, 1):
        progress("Step 2 of 4: search %d of %d, %d repositories so far" % (i, len(SEARCHES), len(found)))
        for page in range(1, 6):
            if late(480): note("The time ran short, not every search was made"); return found
            d = api("/search/repositories?per_page=100&sort=updated&page=%d&q=%s" % (page, urllib.parse.quote("%s pushed:>%s" % (q, SINCE))))
            items = d.get("items") if isinstance(d, dict) else None
            if not isinstance(items, list): note("A search gave no answer"); break
            for x in items:
                n = x.get("full_name")
                if isinstance(n, str) and re.fullmatch(r"[\w.-]+/[\w.-]+", n) and n.split("/")[0].lower() not in DONE_ELSEWHERE | {own} and not x.get("archived"): found.setdefault(n, x)
            time.sleep(2.2)
            if len(items) < 100: break
    return found


def content_queries(now):
    """Searches for the text of rules: those of the last 6 months by their date, and all topics. Every search uses the same list."""
    d = datetime.datetime.fromtimestamp(now, datetime.timezone.utc); months = [divmod(d.year * 12 + d.month - 1 - i, 12) for i in range(6)]
    return ['"date: %d-%02d" windows' % (y, m + 1) for y, m in months] + ["%s %d" % (q, months[3][0]) for q in CONTENT]      # the year of three months ago, because a new year has hardly any rules yet


def search_content(found):
    """Adds repositories that contain Sigma rules although neither their name nor their description says so. GitHub allows only 10 of these searches in a minute."""
    own, queries, missed = (os.environ.get("GITHUB_REPOSITORY_OWNER") or "").lower(), content_queries(time.time()), 0
    for i, q in enumerate(queries, 1):
        progress("Step 2 of 4: content search %d of %d, %d repositories so far" % (i, len(queries), len(found)))
        for page in range(1, 4 if q.startswith('"date:') else 2):                 # new rules matter most
            if late(800): note("The time ran short, not every content search was made"); return
            d = api("/search/code?per_page=100&page=%d&q=%s" % (page, urllib.parse.quote(q + " logsource detection extension:yml"))); time.sleep(6.5)
            items = d.get("items") if isinstance(d, dict) else None
            if not isinstance(items, list):
                missed += 1; progress("This content search gave no answer")
                if missed >= 2: note("GitHub stopped the content search after %d of %d searches%s" % (i, len(queries), "" if os.environ.get("SEARCH_TOKEN", "").strip() else ", there is no search token")); return
                break
            missed = 0
            for x in items:
                r = x.get("repository") or {}; n = r.get("full_name")
                if isinstance(n, str) and re.fullmatch(r"[\w.-]+/[\w.-]+", n) and n.split("/")[0].lower() not in DONE_ELSEWHERE | {own} and not r.get("fork"): found.setdefault(n, None)      # read_repo asks for the rest
            if len(items) < 100: break


# ---------------------------------------------------------------- Parsing
def yaml_loader():
    import yaml

    class NoAliases(yaml.SafeLoader):
        """Without aliases a small file cannot blow up to gigabytes"""
        def compose_node(self, parent, index):
            if self.check_event(yaml.events.AliasEvent): raise yaml.YAMLError("alias")
            return super().compose_node(parent, index)
    return yaml, NoAliases


def clean(text, limit):
    """Text of a stranger: no control or invisible characters, limited length"""
    text = "".join(" " if c in "\r\n\t" else c for c in str(text) if c in "\r\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"))
    return re.sub(r" {2,}", " ", text).strip()[:limit]


def is_rule(d):
    return isinstance(d, dict) and isinstance(d.get("title"), str) and isinstance(d.get("logsource"), dict) and isinstance(d.get("detection"), dict) and "condition" in d["detection"]


ALIKE = {"originalfilename": "image", "newprocessname": "image", "parentprocessname": "parentimage", "processcommandline": "commandline"}


def features(d, field="", depth=0):
    """What a rule looks for: field and value, regardless of spelling and order"""
    if depth > 6: return
    if isinstance(d, dict):
        for k, v in d.items():
            if depth or k not in ("condition", "timeframe"): yield from features(v, str(k).split("|")[0].lower() if depth else "", depth + 1)
    elif isinstance(d, list):
        for x in d[:3000]: yield from features(x, field, depth + 1)
    elif d is not None: yield "%s=%s" % (ALIKE.get(field, field), re.sub(r"\.exe$", "", re.sub(r"\s+", " ", str(d).lower()).strip("\\* -/\"'"))[:200])


class Known:
    """Rules that are already there: same ID, same title or mostly the same features. Rare features count more than common ones such as cmd.exe."""
    def __init__(self): self.files, self.ids, self.titles, self.rules, self.index = set(), set(), set(), [], collections.defaultdict(list)

    def weight(self, features): return sum(math.log(1 + (len(self.rules) + 1) / (len(self.index.get(x, ())) + 1)) for x in features)

    def add(self, y):
        f = set(features(y["detection"])); self.ids.add(identity("", y)); self.titles.add(y["title"].strip().lower())
        for x in f: self.index[x].append(len(self.rules))
        self.rules.append(f)

    def has(self, y, slack=0.0):
        """slack: how much more a rule has to be alike. Keeps published rules from falling out because the weights moved a little."""
        if identity("", y) in self.ids - {"path:"} or y["title"].strip().lower() in self.titles: return True
        f = set(features(y["detection"])); n = collections.Counter(i for x in f for i in self.index.get(x, ()))
        mine = self.weight(f)
        for i in n:
            both, other = self.weight(f & self.rules[i]), self.weight(self.rules[i])
            if both >= (0.7 + slack) * mine or both >= (0.8 + slack) * other and both >= (0.4 + slack) * mine: return True       # covered by a known rule, or contains one
        return False


def read_sigmahq(data):
    import yaml
    known, loader = Known(), getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.infolist():
            if not n.filename.endswith((".yml", ".yaml")) or n.file_size > 1 << 20: continue
            raw = z.read(n); known.files.add(hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest())      # the name git uses for this content
            try: docs = list(yaml.load_all(raw.decode("utf-8", "replace"), Loader=loader))
            except Exception: continue
            for y in docs:
                if is_rule(y): known.add(y)
    if len(known.rules) < 2000: raise ValueError("SigmaHQ looks different than expected: %d rules" % len(known.rules))
    return known


def unpack(data, paths):
    """-> {path: content} of the wanted files. Everything stays in memory, nothing is written to the disk."""
    out, wanted = {}, set(paths)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.infolist():
            path = n.filename.partition("/")[2]                   # the first folder is the name of the repository
            if path in wanted and n.file_size <= MAX_BYTES:
                with z.open(n) as f: out[path] = f.read(MAX_BYTES + 1)
    return {p: d for p, d in out.items() if len(d) <= MAX_BYTES}


def archive(name, sha, paths, size):
    """All wanted files of a large repository with one request instead of thousands. Files that are missing here are read one by one."""
    if len(paths) < MANY_FILES or size > 4 * MAX_ARCHIVE >> 10: return {}
    with ARCHIVES:
        data = fetch("%s/%s/zip/%s" % (ARCHIVE, name, sha), MAX_ARCHIVE)
        try: return unpack(data, paths) if data else {}
        except Exception: return {}


def in_blocks(paths, load, here):
    """-> (number, path, content) in the given order. Files that still have to be fetched are fetched together, 25 first and then 100 at a time."""
    start = 0
    while start < len(paths):
        block = paths[start:start + (100 if start else 25)]; jobs = {p: FILES.submit(load, p) for p in block if not here(p)}
        for i, p in enumerate(block, start): yield i, p, jobs[p].result() if p in jobs else load(p)
        start += len(block)


def read_repo(name, known_files, info=None):
    """-> dict with all Sigma rules of a repository, or None"""
    if late(150): UNREAD.add(name); note("The time ran out, not every repository was read"); return None
    info = info or api("/repos/" + name)             # the search already delivers the same data, that saves half of the requests
    if info is None and any("request limit" in x for x in NOTES): UNREAD.add(name)
    if not isinstance(info, dict) or info.get("private") or info.get("archived") or info.get("fork") or not info.get("size") or str(info.get("pushed_at"))[:10] < SINCE: return None
    name, branch = str(info.get("full_name")), str(info.get("default_branch"))
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", name): return None
    tree = api("/repos/%s/git/trees/%s?recursive=1" % (name, urllib.parse.quote(branch, safe="")))
    if tree is None and any("request limit" in x for x in NOTES): UNREAD.add(name)
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list) or not re.fullmatch(r"[0-9a-f]{40}", str(tree.get("sha"))): return None
    paths = [x["path"] for x in tree["tree"] if x.get("type") == "blob" and str(x.get("path")).endswith((".yml", ".yaml")) and x.get("size", 0) <= MAX_BYTES
             and x.get("sha") not in known_files and not SKIP_PATH.search(x["path"]) and not {"", ".", ".."} & set(x["path"].split("/"))]
    paths.sort(key=lambda p: ("win" not in p.lower(), "sigma" not in p.lower(), "rule" not in p.lower(), p))
    if len(paths) > MAX_FILES: note("%s: only the first %d files were read" % (name, MAX_FILES))
    yaml, loader = yaml_loader(); rules, begin = [], time.time(); files = archive(name, tree["sha"], paths[:MAX_FILES], int(info.get("size") or 0))
    def load(p): return files[p] if p in files else fetch("%s/%s/%s/%s" % (RAW, name, tree["sha"], urllib.parse.quote(p)), MAX_BYTES)
    for i, p, raw in in_blocks(paths[:MAX_FILES], load, lambda p: p in files):
        COUNT["files"] += 1
        if p not in files and time.time() - begin > MAX_REPO_SECONDS: note("%s: took too long, only a part was read" % name); break
        if i == 25 and not rules or late(130): break                       # 25 files without a single Sigma rule: not a rule collection
        if not raw or b"detection" not in raw: continue
        try: docs = [y for y in yaml.load_all(raw.decode("utf-8", "replace"), Loader=loader) if y]
        except Exception: continue
        if docs and all(is_rule(y) for y in docs) and (len(docs) == 1 or len({identity("", y) for y in docs} - {"path:"}) == len(docs) <= 100): rules += [(p, y) for y in docs]      # several rules in one file need an ID each
    if not rules: return None
    terms = min((x["path"] for x in tree["tree"] if x.get("type") == "blob" and re.fullmatch(r"(licen[cs]e|copying)(\.(md|txt|rst))?", str(x.get("path")), re.I)), default=None)
    lic = info.get("license") if isinstance(info.get("license"), dict) else {}
    return dict(name=name, branch=branch, sha=tree["sha"], terms=terms, pushed=calendar.timegm(time.strptime(str(info["pushed_at"]), "%Y-%m-%dT%H:%M:%SZ")), created=str(info.get("created_at"))[:10], license=str(lic.get("spdx_id") or ""), stars=int(info.get("stargazers_count") or 0), rules=rules)


def license_of(repo):
    """-> (name, text) if the rules may be passed on, else None"""
    if repo["license"] not in FREE | {"NOASSERTION"}: return None
    raw = fetch("%s/%s/%s/%s" % (RAW, repo["name"], repo["sha"], urllib.parse.quote(repo["terms"])), MAX_BYTES) if repo.get("terms") else None      # does not count as a request to the API
    d = {"content": base64.b64encode(raw)} if raw else api("/repos/%s/license" % repo["name"])
    try:
        text = base64.b64decode(d["content"]).decode("utf-8", "replace")[:40000]
    except (TypeError, KeyError, ValueError): return None
    text = "\n".join(clean(x, 500) for x in text.splitlines())
    if repo["license"] in FREE: return repo["license"], text
    return (DRL, text) if DRL.lower() in text[:3000].lower() else None


# ---------------------------------------------------------------- Filter
def reject_early(path, y):
    """Reason why a rule does not fit at all, or None"""
    source, title = y["logsource"], y["title"]
    if str(source.get("product")).lower() not in ("windows", "linux"): return "Not for Windows or Linux"
    if str(y.get("level")).lower() not in ("high", "critical"): return "Level below high"
    if re.match(r"\W*(template|example|sample|test|demo)\b", title, re.I): return "Only a template or a test"
    if str(y.get("status")).lower() in ("deprecated", "unsupported"): return "Withdrawn by its author"


def list_of(path, y):
    """Which download a rule belongs to: linux, server or windows"""
    source = y["logsource"]
    if str(source.get("product")).lower() == "linux": return "linux"
    parents = [str(x) for v in y["detection"].values() for b in (v if isinstance(v, list) else [v]) if isinstance(b, dict)
               for k, w in b.items() if str(k).split("|")[0] == "ParentImage" for x in (w if isinstance(w, list) else [w])]
    words = re.sub(r"[_\-./]+", " ", "%s %s %s" % (y["title"], path, source.get("service") or ""))
    return "server" if SERVER.search(words) or parents and all(SERVER_PROGRAM.search(x) for x in parents) else "windows"


def identity(path, y):
    """The ID of the author, or one made from the path. Rules without a valid ID are otherwise fine."""
    try: return str(uuid.UUID(str(y.get("id"))))
    except ValueError: return "path:" + path


def positive(node, negated=False):
    """All fields a rule looks for, without its exceptions"""
    if node[0] == "sel": return set() if negated else {k.split("|")[0] for k in node[1]}
    if node[0] == "not": return positive(node[1], not negated)
    if node[0] in ("and", "or"): return set().union(*(positive(x, negated) for x in node[1]))
    return set()


COMMON = {"1", "3", "5", "7", "10", "11", "12", "13", "15", "17", "18", "22", "23", "26"}                                                     # Sysmon events that every computer writes all day
COMMON_SECURITY = {"4103", "4104", "4624", "4634", "4648", "4656", "4658", "4663", "4672", "4688", "4689", "5140", "5145", "5156", "5158"}   # the same for Windows itself


def only_common_event(r):
    """Does a converted rule match every event of a common kind? Happens when the real condition sits in a field that Sigma does not know."""
    blocks = [b for n, v in r["detection"].items() if n != "condition" for b in (v if isinstance(v, list) else [v]) if isinstance(b, dict)]
    if not blocks or {k.split("|")[0] for b in blocks for k in b} - {"event.code", "event.dataset", "wazuh.integration.name"}: return False
    values = lambda field: {str(x) for b in blocks for x in (b.get(field) if isinstance(b.get(field), list) else [b.get(field)])}
    return bool(values("event.code") & (COMMON if "sysmon" in values("event.dataset") else COMMON_SECURITY)) or values("event.code") == {"None"}

def reject_quality(y):
    """Reason why a rule is not built well enough, or None. Works on the converted condition, the way Wazuh sees it."""
    _, _, codes, fields, hashes = sigma_rules.map_source(y); w = sigma_rules.Converter(fields, hashes, codes is None, codes); n = w.parse_condition(y["detection"])
    if w.missing: return sigma_rules.NO_FIELD
    if n in (sigma_rules.TRUE, sigma_rules.FALSE): return "Condition can never or always match"
    category, found = str(y["logsource"].get("category") or sigma_rules.event_category(y) or y["logsource"].get("service")), positive(n)
    if not found: return "Too broad: only has exceptions"
    if found <= {"destination.ip", "destination.domain", "destination.port", "dns.question.name", "source.ip"}: return "Only lists addresses, which change quickly"
    text = "%s %s" % (y["title"], y.get("description") or "")
    if category.startswith("file_event") and READS.search(y["title"]) and not WRITES.search(text): return "Wants to see files being read, but the event only shows new files"
    if normal_events.matches(category, n, y["logsource"].get("product") == "linux"): return "Too broad: matches normal activity"


def last_edit(y, now):
    """Day on which the author wrote or last changed a rule, such as 2026-11-30, or "" without a usable date. Dates in the future do not count."""
    found, today = [], datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date()
    for x in (y.get("date"), y.get("modified")):
        m = re.match(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?!\d)", str(x or "").strip())
        try: day = datetime.date(*map(int, m.groups())) if m else None
        except ValueError: day = None
        if day and day <= today + datetime.timedelta(days=1): found.append(day)
    return max(found).isoformat() if found else ""


def is_recent(r, now):
    """Does a converted rule belong to the small Windows download?"""
    first = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date() - datetime.timedelta(days=RECENT_DAYS)
    return r["list"] == "windows" and r["edited"] >= first.isoformat()


def own_id(repo, path, y): return str(uuid.uuid5(uuid.NAMESPACE_URL, "community:%s:%s" % (repo["name"].lower(), identity(path, y))))


def prepare(repo, path, y, license_name):
    """-> converted rule. The ID is new, so a stranger can never replace a rule of SigmaHQ."""
    original, edited = identity(path, y), last_edit(y, time.time()); y = dict(y, id=own_id(repo, path, y), title=clean(y["title"], 200), level=str(y["level"]).lower(),
                                              description=clean(y.get("description") or "", 700), author=clean(y.get("author") or repo["name"], 200), references=[],
                                              tags=[t for t in (y.get("tags") if isinstance(y.get("tags"), list) else []) if re.fullmatch(r"attack\.[a-z0-9_.-]{2,40}", str(t))][:15])
    link = "https://github.com/%s/blob/%s/%s" % (repo["name"], urllib.parse.quote(repo["branch"], safe="/"), urllib.parse.quote(path))
    r = sigma_rules.convert(path, y, link, "License: " + license_name); r["rule"]["references"][1] = "Original Sigma rule " + (original if not original.startswith("path:") else "without an ID")
    return dict(r, repo=repo["name"], license=license_name, list=list_of(path, y), edited=edited)


def fingerprint(y): return hashlib.sha256(json.dumps(y, sort_keys=True, default=str, ensure_ascii=True).encode()).hexdigest()[:24]


def sift(repos, known, seen, now, released=None):
    """-> (rules that waited long enough, rules that still wait, {reason: count}, {repository: (license, text)}). Updates seen and released."""
    ready, waiting, out, licenses, all_terms, released = [], [], collections.Counter(), {}, {}, {} if released is None else released
    published, kept = {}, set()                                                         # content that was already in the download and is unchanged: (first seen, released)
    for i, t in released.items():
        if i in seen and seen[i][0] <= t and t < published.get(seen[i][1], (0, math.inf))[1]: published[seen[i][1]] = (seen[i][0], t)

    def since(i, mark, repo):
        """Since when a rule is unchanged. Content that was already published keeps its time, even if its repository was renamed."""
        old = seen.get(i); own = old[0] if old and old[1] == mark else now
        return min(own, published.get(mark, (now,))[0], repo["pushed"])

    def turn(x):
        """Rules that still wait come last, so they never push out a finished one. Windows comes first, so a server or Linux rule never takes the place of a Windows rule.
        Rules that are already in the download come before new ones, so a copy found later never pushes them out."""
        repo, path, y = x
        try:
            i, mark = own_id(repo, path, y), fingerprint(y)
            return now - since(i, mark, repo) < WAIT_DAYS * 86400, list(LISTS).index(list_of(path, y)), published.get(mark, (0, now + 1))[1], i not in released
        except Exception: return True, len(LISTS), now + 1, True
    sigmahq, linux = copy.deepcopy(known), copy.deepcopy(known)                         # Linux rules are only compared with SigmaHQ and with each other
    todo = [(repo, path, y) for repo in sorted(repos, key=lambda r: (r["created"], r["name"])) for path, y in repo["rules"]]             # copies count for the oldest repository
    for repo, path, y in sorted(todo, key=turn):
            terms = all_terms.get(repo["name"], False)
            try:
                reason = reject_early(path, y); same = linux if not reason and list_of(path, y) == "linux" else known
                mark = fingerprint(y); stays = mark in published and mark not in kept          # a published rule only makes room for SigmaHQ
                reason = reason or ("Already in SigmaHQ or found twice" if (sigmahq.has(y, 0.15) if stays else same.has(y)) else None)
                if not reason:
                    if terms is False: terms = all_terms[repo["name"]] = license_of(repo)
                    own = str(y.get("license") or "")
                    if not terms or own and own not in FREE and DRL.lower() not in own.lower() and not re.fullmatch(r"DRL[- ]?1\.[01]", own, re.I): reason = "No license that allows passing it on"
                reason = reason or reject_quality(y)
                if not reason: r = prepare(repo, path, y, terms[0])
                if not reason and only_common_event(r["rule"]): reason = "Too broad: matches every event of its kind"
            except sigma_rules.NotConvertible as e: reason = str(e)
            except Exception: reason = "Could not be read"                        # content of a stranger must never stop the run
            if reason: out[reason] += 1; continue
            same.add(y); kept.add(mark); seen[r["id"]] = old = [since(r["id"], mark, repo), mark, now]; licenses[repo["name"]] = terms
            if mark in published: released[r["id"]] = published[mark][1]
            elif old[0] > released.get(r["id"], now): del released[r["id"]]             # changed since then: counts as new
            (ready if now - old[0] >= WAIT_DAYS * 86400 else waiting).append(r)
    for k in [k for k, v in seen.items() if now - v[2] > KEEP_DAYS * 86400]: del seen[k]
    return ready, waiting, out, licenses


# ---------------------------------------------------------------- Output
def md(text, limit=160):
    """Text of a stranger for Markdown: no HTML, links, mentions or table breaks"""
    return "".join(c if c.isalnum() or c == " " else "&#%d;%s" % (ord(c), "\u200b" if c in "@#:./" else "") for c in clean(text, limit)) or "untitled"


ZIP_README = """# Community rules for Wazuh 5

Sigma rules for %s from smaller GitHub collections, converted for Wazuh 5. They are NOT from SigmaHQ and nobody has reviewed them by hand.
A filter removed rules that are too broad, that SigmaHQ already has, or that have no suitable license.

- `api/*.json`: one rule per file, in the form the Wazuh 5 Content Manager API accepts
- `rules/*.yml`: the same rules, easier to read
- `rules.csv`: list with level, title, author, license and original
- `licenses/`: license of each collection

All rules were modified by the converter. Only use them for alerts and never connect them to automatic blocking without testing.
"""


RECENT_README = """
This is the small download: only rules that their authors wrote or changed in the last 6 months. Rules without a date are left out, and a rule leaves this download when it gets older.
All of these rules are also in the full Windows download, so use only one of the two.
"""


def write(ready, waiting, out, licenses, checked, target):
    os.makedirs(target, exist_ok=True); order = lambda r: (sigma_rules.LEVELS.index(r["level"]), r["title"].lower(), r["id"])
    for name, (file, title, _) in LISTS.items(): write_zip([r for r in ready if r["list"] == name], file, title, licenses, order, target)
    write_zip([r for r in ready if is_recent(r, time.time())], RECENT, "Windows", licenses, order, target, RECENT_README)
    write_notes(ready, waiting, out, checked, order, target)


def write_zip(ready, NAME, title, licenses, order, target, extra=""):
    files = {"README.md": ZIP_README % title + extra}; table = io.StringIO(); c = csv.writer(table, lineterminator="\n")
    c.writerow(["level", "log source", "title", "author", "license", "file", "original"])
    for r in sorted(ready, key=order):
        name = sigma_rules.file_name(r["title"])[:60] + "-" + r["id"][:8]
        files["rules/%s.yml" % name] = sigma_rules.yaml_text(r["rule"]) + "\n"; files["api/%s.json" % name] = json.dumps(sigma_rules.api_form(r), ensure_ascii=False, indent=1) + "\n"
        c.writerow(["'" + x if x[:1] in "=+-@" else x for x in (r["level"], str(r["source"]), r["title"], r["rule"]["author"], r["license"], name + ".yml", r["rule"]["references"][0])])
        files["licenses/%s.txt" % r["repo"].replace("/", "_")] = "https://github.com/%s\n%s\n\n%s\n" % (r["repo"], licenses[r["repo"]][0], licenses[r["repo"]][1])
    files["rules.csv"] = table.getvalue()
    with zipfile.ZipFile(os.path.join(target, NAME + ".zip"), "w", zipfile.ZIP_DEFLATED) as a:           # fixed dates: same rules, same file
        for n in sorted(files): i = zipfile.ZipInfo(NAME + "/" + n, (2026, 1, 1, 0, 0, 0)); i.compress_type = zipfile.ZIP_DEFLATED; i.external_attr = 0o644 << 16; a.writestr(i, files[n].encode("utf-8"))


def write_notes(ready, waiting, out, checked, order, target):
    def rows(rules, most):
        l = sorted(rules, key=order); t = "| Level | Rule |\n|---|---|\n" + "".join(
            "| %s | %s<br><sub>[%s](%s), %s</sub> |\n" % (r["level"], md(r["title"]), md(r["repo"]), r["rule"]["references"][0].replace("(", "%28").replace(")", "%29"), md(r["license"])) for r in l[:most])
        return t + ("\n%d more are not shown here, `rules.csv` in the zip lists all of them.\n" % (len(l) - most) if len(l) > most else "")
    text = "A collection of Sigma rules for Windows, Windows Server and Linux, put together, filtered and converted for Wazuh 5 by the Rule-Converter three times a day. **The rules come from smaller GitHub collections, not from SigmaHQ, and nobody has reviewed them by hand.** Only use them for alerts and never connect them to automatic blocking without testing.\n\n"
    count = lambda rules, name: sum(r["list"] == name for r in rules)
    text += "| Download | For | Rules | Waiting |\n|---|---|---|---|\n" + "".join("| [%s.zip](https://github.com/%s/releases/download/community-rules/%s.zip) | %s | %d | %d |\n" % (f, os.environ.get("GITHUB_REPOSITORY") or "juergen2025sys/Rule-Converter", f, use, count(ready, n), count(waiting, n)) for n, (f, _, use) in LISTS.items())
    text += "| [%s.zip](https://github.com/%s/releases/download/community-rules/%s.zip) | Windows PCs, only rules written or changed in the last 6 months. All of them are also in the full Windows list, so use only one of the two | %d | %d |\n" % (RECENT, os.environ.get("GITHUB_REPOSITORY") or "juergen2025sys/Rule-Converter", RECENT, *(sum(is_recent(r, time.time()) for r in x) for x in (ready, waiting)))
    text += "\nA rule is only added if it has not changed for a day. Then it moves from waiting to the download.\n\n"
    for (name, (_, title, _)), most in zip(LISTS.items(), (120, 45, 45)):
        if count(ready, name): text += "## %s\n\n" % title + rows([r for r in ready if r["list"] == name], most) + "\n"
    text += "## Filter\n\n%d collections with Sigma rules were read in the last run. Left out:\n\n| Reason | Rules |\n|---|---|\n" % checked + "".join("| %s | %d |\n" % (md(g), n) for g, n in out.most_common())
    if NOTES: text += "\n" + "".join("- %s\n" % md(x) for x in NOTES[:15])
    text += "\n<sub>The search, the filter and the conversion are part of the Rule-Converter. The rules belong to their authors and were modified. Author, source and license are in each rule, the license texts are in the zip. This is not a project of SigmaHQ or Wazuh Inc.</sub>\n"
    sigma_rules.write_text(os.path.join(target, "community-notes.md"), text)


def search_due(state, now):
    """Does this run look for new collections?"""
    r = state.get("search") or {}
    return not r.get("done") or now - r.get("last", 0) >= 20 * 3600             # not 24 hours, because the runs are often a little late or early


def last_change(state, current, now):
    """-> (time of the last run that really changed the download, what changed), for the picture. current: {ID: fingerprint}"""
    old = state.get("current")
    if old == current: return state.get("changed", ""), state.get("what", "")
    groups = [("new", sum(k not in old for k in current)), ("changed", sum(k in old and old[k] != v for k, v in current.items())), ("removed", sum(k not in current for k in old))] if old else [("new", len(current))]
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "Community: " + ", ".join("%s %s" % (format(n, ","), name) for name, n in groups if n)


def main():
    path = os.path.join(HERE, "data", "community.json"); state = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f: state = json.load(f)
    seen, checked, released, now = state.get("seen", {}), state.get("checked", {}), state.get("released", {}), int(time.time())
    import convert
    with tempfile.TemporaryDirectory(prefix="rmig") as tmp:
        with zipfile.ZipFile(os.path.join(HERE, "tools", "rmig-1.3.0.zip")) as x: x.extractall(tmp)
        sys.path.insert(0, tmp); progress("Step 1 of 4: reading SigmaHQ for comparison"); known = read_sigmahq(sigma_rules.download(convert.latest_commit("SigmaHQ/sigma")))
        looking, begin, found, more, repos = search_due(state, now), now - AGAIN_DAYS * 86400, {}, {}, []; batch = sorted(state.get("sources", []), key=lambda n: checked.get(n, 0))[:MAX_REPOS]
        with concurrent.futures.ThreadPoolExecutor(READERS) as pool, concurrent.futures.ThreadPoolExecutor(2) as searches:      # both searches have to wait a lot, so the known collections are read meanwhile
            if looking: by_name, by_content = searches.submit(search), searches.submit(search_content, more)
            else: progress("Step 2 of 4: only the known collections are read. New ones are searched once a day")
            read_all(pool, batch, known.files, found, repos, "known")
            if looking:
                found = by_name.result()
                if len(found) < 50: raise ValueError("The search found only %d repositories" % len(found))
                if by_content.exception(): note("The content search stopped early")
                for n in more: found.setdefault(n, None)
                have = set(batch); new = sorted((n for n in found if n not in have and checked.get(n, 0) < begin), key=lambda n: checked.get(n, 0))      # new ones and those that were not read for a week
                rest = new[:max(0, MAX_REPOS - len(batch))]; progress("Step 3 of 4: %d other repositories to read, %d of them in this run" % (len(new), len(rest)))
                read_all(pool, rest, known.files, found, repos, "other"); batch = batch + rest
        if not batch: raise ValueError("No collections to read")
        for n in batch:
            if n not in UNREAD: checked[n] = now                              # the others come first next time
        done = not looking or all(checked.get(n, 0) >= begin for n in found)
        progress("Requests GitHub still allows in this hour: %s" % LEFT[0])
        progress("Step 4 of 4: filtering and converting %d rules" % sum(len(r["rules"]) for r in repos)); ready, waiting, out, licenses = sift(repos, known, seen, now, released); write(ready, waiting, out, licenses, len(repos), os.path.join(HERE, "public"))
    levels = collections.Counter(r["level"] for r in ready)
    released = dict({k: v for k, v in released.items() if k in seen}, **{r["id"]: released.get(r["id"], now) for r in ready})
    current = {r["id"]: seen[r["id"]][1] for r in ready}; changed, what = last_change(state, current, int(time.time()))
    new = dict(search={"last": now, "done": done} if looking else state["search"], current=current, changed=changed, what=what, released=released, published=len(ready), waiting=len(waiting), collections=len(repos), read=sum(len(r["rules"]) for r in repos), levels={k: levels[k] for k in ("critical", "high")}, sources=sorted({r["repo"] for r in ready + waiting})[:650], lists={n: sum(r["list"] == n for r in ready) for n in LISTS}, seen=seen, checked={k: v for k, v in checked.items() if now - v < 120 * 86400})
    sigma_rules.write_text(path, json.dumps(new, indent=0, sort_keys=True) + "\n")
    progress("Done: %d collections with rules, %d rules in the download, %d waiting. Left out:" % (len(repos), len(ready), len(waiting))); [print("  %5d  %s" % (n, g)) for g, n in out.most_common()]


def read_all(pool, names, files, found, repos, what):
    """Reads many repositories at the same time and adds those with rules to repos"""
    open_jobs, i, shown, last = {pool.submit(guarded, n, files, found.get(n)) for n in names}, 0, 0, time.time()
    while open_jobs:
        done, open_jobs = concurrent.futures.wait(open_jobs, timeout=15, return_when=concurrent.futures.FIRST_COMPLETED)
        for job in done:
            i += 1
            if job.result(): repos.append(job.result())
        if i * 10 // len(names) > shown or time.time() - last >= 30:             # at least every 30 seconds, so nobody thinks it hangs
            shown, last = i * 10 // len(names), time.time()
            progress("Step 3 of 4: %d of %d %s repositories read, %d files, %d Sigma rules found" % (i, len(names), what, COUNT["files"], sum(len(r["rules"]) for r in repos)))


def guarded(name, files, info=None):
    if name.lower() in BLOCKED: return None
    try:
        r = read_repo(name, files, info)
        return None if r and r["name"].lower() in BLOCKED else r                      # also under a new name that leads to a blocked one
    except Exception as e: print("A repository could not be read:", type(e).__name__)      # content of a stranger must never stop the run


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8"); main()
