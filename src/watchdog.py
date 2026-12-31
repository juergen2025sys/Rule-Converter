# -*- coding: utf-8 -*-
"""Starts convert.yml when GitHub skipped a scheduled run.

GitHub sometimes delays or drops scheduled runs. This check looks for a run since the last planned time.
"""
import calendar, json, os, subprocess, sys, time

FIRST, EVERY = 5 * 3600 + 17 * 60, 8 * 3600     # 05:17, 13:17 and 21:17 UTC, same as in convert.yml
GRACE = 15 * 60                                 # GitHub is often a few minutes late
ATTEMPTS = 3                                    # do not repeat a run that keeps failing


def last_slot(now): return (now - GRACE - FIRST) // EVERY * EVERY + FIRST


def decide(now, runs):
    """runs: [{createdAt, status, conclusion}] -> (start a run?, reason)"""
    slot = last_slot(now); since = [r for r in runs if calendar.timegm(time.strptime(r["createdAt"], "%Y-%m-%dT%H:%M:%SZ")) >= slot]
    name = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(slot))
    if any(r["status"] != "completed" for r in since): return False, "A run for %s is in progress" % name
    if any(r["conclusion"] == "success" for r in since): return False, "The run for %s was successful" % name
    if len(since) >= ATTEMPTS: return False, "%d runs since %s failed, not trying again" % (len(since), name)
    return True, ("The last run since %s failed" if since else "No run since %s") % name


def main():
    out = subprocess.run(["gh", "run", "list", "--workflow", "convert.yml", "--limit", "30", "--json", "createdAt,status,conclusion"], check=True, capture_output=True, text=True).stdout
    start, reason = decide(int(time.time()), json.loads(out)); print(reason)
    if os.environ.get("FORCE") == "true": start = True; print("Started by hand with force")
    if start: subprocess.run(["gh", "workflow", "run", "convert.yml"], check=True); print("Started convert.yml")


if __name__ == "__main__": sys.exit(main())