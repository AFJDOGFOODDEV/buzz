"""Validate and merge only signed, tested Dependabot security fixes on main.

Called with python -I from the trusted workflow revision, never from a PR.
"""
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

REPO = os.environ["GITHUB_REPOSITORY"]
BASE = os.environ["GITHUB_SHA"]
BOT = 49699333
ALLOWED = set(os.environ["SECURITY_MANIFESTS"].split())
DEPLOY = os.environ["DEPLOY_CHECK"]


def api(path, *options, pages=False):
    cmd = ["gh", "api", f"repos/{REPO}/{path}", *options]
    if pages:
        cmd += ["--paginate", "--slurp"]
    data = json.loads(subprocess.check_output(cmd))
    return [item for page in data for item in page] if pages else data


def note(text):
    print(text, flush=True)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as out:
        print(text + "\n", file=out)


def output(**fields):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
        for name, value in fields.items():
            if not re.fullmatch(r"[a-f0-9]+", str(value)):
                raise ValueError("Invalid job output")
            print(f"{name}={value}", file=out)


def alerts():
    # Ask GitHub which PR addresses each open advisory. Titles and labels aren't proof.
    owner, name = REPO.split("/")
    query = """query($owner:String!, $name:String!, $endCursor:String) {
      repository(owner:$owner, name:$name) {
        vulnerabilityAlerts(first:100, states:[OPEN], after:$endCursor) {
          pageInfo { hasNextPage endCursor }
          nodes { number dependabotUpdate { pullRequest { number state } } }
        }
      }
    }"""
    args = ["gh", "api", "graphql", "--paginate", "--slurp", "-f", "query=" + query,
            "-f", "owner=" + owner, "-f", "name=" + name]
    linked, opened = defaultdict(set), set()
    for page in json.loads(subprocess.check_output(args)):
        if page.get("errors"):
            raise RuntimeError("GitHub denied the security alert query")
        for issue in page["data"]["repository"]["vulnerabilityAlerts"]["nodes"]:
            opened.add(issue["number"])
            pr = (issue["dependabotUpdate"] or {}).get("pullRequest")
            if pr and pr["state"] == "OPEN":
                linked[pr["number"]].add(issue["number"])
    return opened, linked


def green(sha):
    runs = api(f"commits/{sha}/check-runs?filter=latest&per_page=100")
    statuses = api(f"commits/{sha}/status?per_page=100")
    return (runs["total_count"] == len(runs["check_runs"])
            and all(job["conclusion"] in ("success", "neutral", "skipped")
                    for job in runs["check_runs"])
            and (not statuses["total_count"] or statuses["state"] == "success"))


def review(number):
    """Fail closed for human changes, untested files, pending review or stale bases."""
    url = f"pulls/{number}"
    pr = api(url)
    if (pr["state"] != "open" or pr["draft"] or pr["user"]["id"] != BOT
            or pr["base"]["ref"] != "main"
            or not pr["head"]["repo"] or pr["head"]["repo"]["full_name"] != REPO
            or not pr["head"]["ref"].startswith("dependabot/")
            or pr["mergeable_state"] != "clean" or pr["mergeable"] is not True):
        return None
    # A signed bot commit is mandatory; no co-authored follow-ups or arbitrary code.
    if pr["commits"] != 1 or not 0 < pr["changed_files"] <= 50:
        return None
    head = pr["head"]["sha"]
    commit = api("commits/" + head)
    if ((commit["author"] or {}).get("id") != BOT
            or (commit["committer"] or {}).get("login") != "web-flow"
            or not commit["commit"]["verification"]["verified"]):
        return None
    changed = api(url + "/files?per_page=100")
    if len(changed) != pr["changed_files"] or any(
            f["filename"] not in ALLOWED or f["status"] != "modified" for f in changed):
        return None
    for f in changed:
        name = f["filename"].rsplit("/", 1)[-1]
        if name in {"package-lock.json", "pnpm-lock.yaml", "Cargo.lock", "uv.lock"}:
            continue
        # Permit ordinary numeric requirement edits, never lifecycle commands,
        # registries, new install sources or arbitrary metadata.
        patch = f.get("patch", "")
        edits = [line[1:].strip() for line in patch.splitlines() if line.startswith(("+", "-"))]
        if not edits:
            return None
        if name == "package.json":
            if any(not re.fullmatch(r'"[@a-zA-Z0-9_./-]+"\s*:\s*"[~^<>=0-9.* |+-]+",?', line)
                   for line in edits):
                return None
        elif any(not re.fullmatch(r"""[A-Za-z0-9_.\[\],'"\s<>=!~*-]+""", line) for line in edits):
            return None
    if any(r["state"] == "CHANGES_REQUESTED" for r in api(url + "/reviews?per_page=100", pages=True)):
        return None
    if not green(head):
        return None
    return dict(pr=number, head=head, candidate=head)


def merged_tree(head):
    if not re.fullmatch("[0-9a-f]{40}", head):
        raise ValueError("Invalid revision")
    # GitHub's merge ref can be stale. Compute a fresh tree from the workflow
    # SHA and the authenticated bot head with identical inputs to both jobs.
    return subprocess.check_output(
        ["git", "merge-tree", "--write-tree", BASE, head], text=True).strip()


def stage():
    sha = os.environ["CANDIDATE"]
    tree = merged_tree(sha)
    subprocess.run(["git", "read-tree", "--reset", "-u", tree], check=True)
    files = subprocess.check_output(["git", "diff", "--cached", "--name-only"], text=True).splitlines()
    if sha != BASE and (not files or not set(files).issubset(ALLOWED)):
        raise ValueError("Unexpected changes after merging this dependency fix with main")
    output(tree=tree)


def inspect():
    opened, linked = alerts()
    note(f"Found {len(opened)} open Dependabot alerts and {len(linked)} linked security PRs.")
    numbers = sorted(linked)
    if numbers:
        start = (int(os.environ["GITHUB_RUN_NUMBER"]) - 1) % len(numbers)
        for number in numbers[start:] + numbers[:start]:
            candidate = review(number)
            if candidate:
                note(f"Testing security PR #{number} against current main for {len(linked[number])} alert(s).")
                output(**candidate)
                return
            note(f"PR #{number} is awaiting checks, a clean merge or manual review.")
    if opened:
        note("No eligible patch yet. Alerts remain open and will be checked again.")
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        note("Testing the current default branch without writing to it.")
        output(candidate=BASE)


def publish():
    if (os.environ["GITHUB_EVENT_NAME"] != "schedule" or os.environ["GITHUB_RUN_ATTEMPT"] != "1"
            or os.environ["GITHUB_REF"] != "refs/heads/main" or DEPLOY == "review"):
        raise ValueError("Publishing is not authorized on this run")
    number = int(os.environ["PR"])
    _, linked = alerts()
    expected = dict(pr=number, head=os.environ["HEAD_SHA"], candidate=os.environ["CANDIDATE"])
    if number not in linked or review(number) != expected:
        raise RuntimeError("PR, security alert, tests or merge tree changed. Will retry.")
    if merged_tree(expected["head"]) != os.environ["TESTED_TREE"]:
        raise RuntimeError("Tested files do not match the proposed merge")
    if DEPLOY == "vercel":
        states = [s["state"] for s in api("commits/" + BASE + "/status")["statuses"]
                  if s["context"].startswith("Vercel")]
        if not states or any(state != "success" for state in states):
            raise RuntimeError("Existing production deployment needs review. Will retry.")
    if api("git/ref/heads/main")["object"]["sha"] != BASE:
        raise RuntimeError("Main moved during testing. Will retry.")
    result = api(f"pulls/{number}/merge", "-X", "PUT", "-f", "sha=" + expected["head"],
                 "-f", "merge_method=squash")
    if not result.get("merged"):
        raise RuntimeError("Merge was not confirmed")
    sha = result["sha"]
    if api("git/commits/" + sha)["tree"]["sha"] != os.environ["TESTED_TREE"]:
        raise RuntimeError("Merged tree differs from tested tree. Inspect production immediately.")
    note(f"Merged tested PR #{number} as {sha}.")
    output(merged=sha, pr=number)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
        print("fixed=" + ",".join(str(int(n)) for n in sorted(linked[number])), file=out)


def verify():
    sha = os.environ["MERGED"]
    waiting = {int(n) for n in os.environ["FIXED"].split(",")}
    deployed = False
    if DEPLOY != "vercel":
        note("Release path: " + DEPLOY + ". Production status requires separate verification.")
    for attempt in range(45):
        if attempt:
            time.sleep(20)
        if waiting:
            opened, _ = alerts()
            for number in sorted(waiting - opened):
                item = api(f"dependabot/alerts/{number}")
                if item["state"] != "fixed" or not item["fixed_at"]:
                    raise RuntimeError(f"Alert #{number} did not close as fixed")
                waiting.remove(number)
        if DEPLOY == "vercel" and not deployed:
            states = [s["state"] for s in api("commits/" + sha + "/status")["statuses"]
                      if s["context"].startswith("Vercel")]
            if any(s in ("error", "failure") for s in states):
                raise RuntimeError("Vercel reported a deployment failure. Check production.")
            deployed = bool(states) and all(s == "success" for s in states)
        if not waiting and (DEPLOY != "vercel" or deployed):
            note("GitHub confirmed resolution of every linked alert.")
            if deployed:
                note("Vercel reported success for the exact merged commit on main.")
            return
    raise RuntimeError(f"Check deployment and alert status for {sha}. Pending alerts: {sorted(waiting)}")


if __name__ == "__main__":
    {"inspect": inspect, "stage": stage, "publish": publish, "verify": verify}[sys.argv[1]]()
