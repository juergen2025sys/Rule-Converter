# -*- coding: utf-8 -*-
"""Every workflow checks the others and starts those that GitHub skipped.

GitHub sometimes delays or drops scheduled runs. This check runs in watchdog.yml and at the start of convert.yml and community.yml.
It looks for a run of each workflow since its last planned time. The workflow that is running right now is never started again.
"""
import calendar, json, os, subprocess, sys, time

HOUR = 3600
PLAN = {                                        # first planned time of the day (UTC) and distance, same as in the workflow files
    "convert.yml": (5 * HOUR + 17 * 60, 8 * HOUR),
    "community.yml": (9 * HOUR + 43 * 60, 24 * HOUR),
}
WATCHDOG, QUIET = "watchdog.yml", HOUR          # the watchdog is planned every 15 minutes, after one hour without a run it is started
GRACE = 15 * 60                                 # GitHub is often a few minutes late
ATTEMPTS = 3                                    # do not repeat a run that keeps failing


def when(run): return calendar.timegm(time.strptime(run["createdAt"], "%Y-%m-%dT%H:%M:%SZ"))


def last_slot(now, first, every): return (now - GRACE - first) // every * every + first


def decide(now, workflow, runs):
    """runs: [{createdAt, status, conclusion}] -> (start a run?, reason)"""
    if workflow == WATCHDOG:
        if any(r["status"] != "completed" or now - when(r) < QUIET for r in runs): return False, "It ran within the last hour"
        return True, "No run for an hour"
    slot = last_slot(now, *PLAN[workflow]); since = [r for r in runs if when(r) >= slot]
    name = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(slot))
    if any(r["status"] != "completed" for r in runs): return False, "A run is in progress"
    if any(r["conclusion"] == "success" for r in since): return False, "The run for %s was successful" % name
    if len(since) >= ATTEMPTS: return False, "%d runs since %s failed, not trying again" % (len(since), name)
    return True, ("The last run since %s failed" if since else "No run since %s") % name


def main():
    failed = False
    for workflow in [*PLAN, WATCHDOG]:
        try:
            out = subprocess.run(["gh", "run", "list", "--workflow", workflow, "--limit", "30", "--json", "createdAt,status,conclusion"], check=True, capture_output=True, text=True).stdout
            start, reason = decide(int(time.time()), workflow, json.loads(out)); print("%s: %s" % (workflow, reason))
            if workflow == "convert.yml" and os.environ.get("FORCE") == "true": start = True; print("Started by hand with force")
            if start: subprocess.run(["gh", "workflow", "run", workflow], check=True); print("Started " + workflow)
        except (subprocess.CalledProcessError, ValueError, KeyError) as e: failed = True; print("%s could not be checked: %s" % (workflow, type(e).__name__))      # still check the others
    return int(failed)


if __name__ == "__main__": sys.exit(main())
