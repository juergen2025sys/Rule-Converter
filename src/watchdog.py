# -*- coding: utf-8 -*-
"""Every workflow checks the others and starts those that GitHub skipped.

GitHub sometimes delays or drops scheduled runs. This check runs in watchdog.yml and at the start of convert.yml and community.yml.
It looks for a run of each workflow since its last planned time. The workflow that is running right now is never started again.
The order is: search first (community.yml), then the conversion (convert.yml), so the overview image always shows the newest numbers.
For that, community.yml starts the watchdog, and the watchdog waits until the search is finished. It hands over to a new run of itself before its time is up.
"""
import calendar, json, os, subprocess, sys, time

HOUR = 3600
PLAN = {                                        # first planned time of the day (UTC) and distance, same as in the workflow files
    "convert.yml": (5 * HOUR + 17 * 60, 8 * HOUR),
    "community.yml": (1 * HOUR + 43 * 60, 8 * HOUR),
}
WATCHDOG, QUIET = "watchdog.yml", HOUR          # the watchdog is planned every 15 minutes, after one hour without a run it is started
GRACE = 15 * 60                                 # GitHub is often a few minutes late
SEARCH, CONVERT = "community.yml", "convert.yml"
WAIT, STEP, TOO_LONG = 200, 20, 2 * HOUR         # how long one watchdog waits for the search (its job may take 5 minutes), pause between two looks, no more waiting for a search that hangs
ATTEMPTS = 3                                    # do not repeat a run that keeps failing


def when(run): return calendar.timegm(time.strptime(run["createdAt"], "%Y-%m-%dT%H:%M:%SZ"))


def last_slot(now, first, every): return (now - GRACE - first) // every * every + first


def finished(run): return when({"createdAt": run.get("updatedAt") or run["createdAt"]})


def searching(now, search): return any(r["status"] != "completed" and now - when(r) < TOO_LONG for r in search)


def outdated(search, runs):
    """Runs of the conversion since the last successful search, or None if one of them was successful"""
    end = max((finished(r) for r in search if r["conclusion"] == "success"), default=0); since = [r for r in runs if when(r) >= end]
    return None if not end or any(r["conclusion"] == "success" for r in since) else since


def decide(now, workflow, runs, search=()):
    """runs: [{createdAt, updatedAt, status, conclusion}], search: the same for community.yml -> (start a run?, reason)"""
    if workflow == WATCHDOG:
        if any(r["status"] != "completed" or now - when(r) < QUIET for r in runs): return False, "It ran within the last hour"
        return True, "No run for an hour"
    slot = last_slot(now, *PLAN[workflow]); since = [r for r in runs if when(r) >= slot]
    name = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(slot))
    if any(r["status"] != "completed" for r in runs): return False, "A run is in progress"
    if workflow == CONVERT:
        if searching(now, search): return False, "Waiting for the search to finish"
        late = outdated(search, runs)
        if late is not None and len(late) < ATTEMPTS: return True, "The search found its rules after the last conversion"
    if any(r["conclusion"] == "success" for r in since): return False, "The run for %s was successful" % name
    if len(since) >= ATTEMPTS: return False, "%d runs since %s failed, not trying again" % (len(since), name)
    return True, ("The last run since %s failed" if since else "No run since %s") % name


def runs_of(workflow):
    return json.loads(subprocess.run(["gh", "run", "list", "--workflow", workflow, "--limit", "30", "--json", "createdAt,updatedAt,status,conclusion"], check=True, capture_output=True, text=True).stdout)


def start(workflow): subprocess.run(["gh", "workflow", "run", workflow], check=True); print("Started " + workflow, flush=True)


def check(force):
    """Looks at every workflow once -> did everything work?"""
    good = True
    for workflow in [*PLAN, WATCHDOG]:
        try:
            go, reason = decide(int(time.time()), workflow, runs_of(workflow), runs_of(SEARCH) if workflow == CONVERT else ()); print("%s: %s" % (workflow, reason), flush=True)
            if workflow == CONVERT and force: go = True; print("Started by hand with force")
            if go: start(workflow)
        except (subprocess.CalledProcessError, ValueError, KeyError) as e: good = False; print("%s could not be checked: %s" % (workflow, type(e).__name__))      # still check the others
    return good


def wait_for_search():
    """Waits for a running search and then starts the conversion"""
    end = time.time() + WAIT
    while True:
        now, search, runs = int(time.time()), runs_of(SEARCH), runs_of(CONVERT); late = outdated(search, runs)
        busy = searching(now, search) or late is not None and len(late) < ATTEMPTS and any(r["status"] != "completed" and now - when(r) < TOO_LONG for r in runs)
        if not busy:
            go, reason = decide(now, CONVERT, runs, search); print("%s: %s" % (CONVERT, reason), flush=True)
            if go: start(CONVERT)
            return
        if time.time() + STEP > end: start(WATCHDOG); return        # the next one goes on waiting
        time.sleep(STEP)


def main():
    me = os.environ.get("GITHUB_WORKFLOW"); good = check(os.environ.get("FORCE") == "true")
    try:
        if me == "Watchdog": time.sleep(STEP // 2); wait_for_search()
        elif me == "Find community rules" and not any(r["status"] in ("queued", "pending") for r in runs_of(WATCHDOG)): start(WATCHDOG)
    except (subprocess.CalledProcessError, ValueError, KeyError) as e: good = False; print("The order could not be checked: %s" % type(e).__name__)
    return int(not good)


if __name__ == "__main__": sys.exit(main())
