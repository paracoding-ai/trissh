#!/usr/bin/env python3
"""Publish a release of the fleet GitLab project root/trissh to GitHub paracoding-ai/trissh.

Usage: publish-github-release.py TAG SHA NOTES_FILE

GitLab is the source of truth (fleet Law 0); GitHub is publish-only and changes only from
CI. This creates the tag TAG on GitHub pointing at SHA, then a GitHub release named after
the first line of NOTES_FILE with the rest of NOTES_FILE as its description.

It refuses, without changing anything, unless SHA is already on GitHub's master branch
(published and tested there first). It never moves an existing tag or replaces an existing
release: if either exists and points elsewhere, it fails. The GitHub token is read from
Secret Manager through the VM's metadata identity and is never printed.
"""
import base64
import json
import sys
import urllib.error
import urllib.request

REPO = "paracoding-ai/trissh"
API = "https://api.github.com/repos/" + REPO
MD = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
SM = ("https://secretmanager.googleapis.com/v1/projects/paracoding-fleet-prod/"
      "secrets/github-token-default/versions/latest:access")


def fetch(url, headers, data=None, method=None):
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(body)
        except ValueError:
            return e.code, {"message": body[:300]}


def github_token():
    _, t = fetch(MD, {"Metadata-Flavor": "Google"})
    _, s = fetch(SM, {"Authorization": "Bearer " + t["access_token"]})
    return base64.b64decode(s["payload"]["data"]).decode().strip()


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: publish-github-release.py TAG SHA NOTES_FILE")
    tag, sha, notes_file = sys.argv[1:]
    with open(notes_file, encoding="utf-8") as f:
        lines = f.read().split("\n")
    title = lines[0].lstrip("# ").replace("`", "").strip()
    body = "\n".join(lines[1:]).strip() + "\n"
    # Links in the notes are relative to releases/; on GitHub's release page they must be
    # absolute, pinned to the tag.
    body = body.replace("](../", "](https://github.com/%s/blob/%s/" % (REPO, tag))

    h = {"Authorization": "Bearer " + github_token(),
         "Accept": "application/vnd.github+json",
         "X-GitHub-Api-Version": "2022-11-28",
         "User-Agent": "paracoding-fleet-publish"}

    st, cmp = fetch("%s/compare/%s...master" % (API, sha), h)
    if st != 200 or cmp.get("status") not in ("identical", "ahead"):
        sys.exit("refusing: %s is not on GitHub master (%s %s)"
                 % (sha, st, cmp.get("status") or cmp.get("message")))

    st, ref = fetch("%s/git/ref/tags/%s" % (API, tag), h)
    if st == 200:
        if ref["object"]["sha"] != sha:
            sys.exit("refusing: tag %s already exists on GitHub at %s"
                     % (tag, ref["object"]["sha"]))
        print("tag %s already on GitHub at %s" % (tag, sha))
    else:
        st, ref = fetch(API + "/git/refs", h, json.dumps(
            {"ref": "refs/tags/" + tag, "sha": sha}).encode(), "POST")
        if st != 201:
            sys.exit("creating tag failed: %s %s" % (st, ref.get("message")))
        print("created tag %s at %s" % (tag, sha))

    st, rel = fetch("%s/releases/tags/%s" % (API, tag), h)
    if st == 200:
        sys.exit("refusing: a release for %s already exists: %s" % (tag, rel.get("html_url")))
    st, rel = fetch(API + "/releases", h, json.dumps(
        {"tag_name": tag, "name": title, "body": body,
         "draft": False, "prerelease": False, "make_latest": "true"}).encode(), "POST")
    if st != 201:
        sys.exit("creating release failed: %s %s" % (st, rel.get("message")))
    print("published release %s: %s" % (tag, rel.get("html_url")))


if __name__ == "__main__":
    main()
