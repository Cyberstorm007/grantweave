# Cyberstorm007 | github.com/Cyberstorm007
"""Explain inherited grants in an offline access review."""
import argparse
import json
from collections import deque, defaultdict
from pathlib import Path


def names(values):
    if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
        raise ValueError("expected a list of nonempty identifiers")
    if len(set(values)) != len(values):
        raise ValueError("duplicate identifier")
    return sorted(values)


def review(data, *, omit=None, redact=False):
    users, groups = data["users"], data["groups"]
    if not isinstance(users, dict) or not isinstance(groups, dict) or not users:
        raise ValueError("users and groups must be objects with at least one user")
    graph, grants = {}, {}
    for group in names(list(groups)):
        record = groups[group]
        graph[group] = names(record.get("inherits", []))
        grants[group] = names(record.get("grants", []))
        if not set(graph[group]) <= groups.keys():
            raise ValueError("unknown inherited group")
    if omit is not None and omit not in groups:
        raise ValueError("unknown group to omit")
    rules = data.get("conflicts", [])
    if not isinstance(rules, list) or any(len(names(pair)) != 2 for pair in rules):
        raise ValueError("each conflict needs two distinct permissions")
    sensitive = set(names(data.get("sensitive", [])))
    findings = []
    counts = defaultdict(int)
    for idx, user in enumerate(names(list(users)), 1):
        info = users[user]
        direct = names(info["groups"])
        if not set(direct) <= groups.keys():
            raise ValueError("unknown membership")
        if type(info["active"]) is not bool:
            raise ValueError("active must be a boolean")
        queue = deque((group, [group]) for group in direct)
        visited, paths = set(), {}
        while queue:
            group, path = queue.popleft()
            if group == omit or group in visited:
                continue
            visited.add(group)
            for grant in grants[group]:
                paths.setdefault(grant, path)
            for parent in graph[group]:
                queue.append((parent, path + [parent]))
        reasons = []
        if paths and not info["active"]:
            reasons.append("inactive_with_grants")
        for a, b in rules:
            if a in paths and b in paths:
                reasons.append(f"conflict:{a}+{b}")
        for grant in sorted(sensitive.intersection(paths)):
            reasons.append("sensitive:" + grant)
        for reason in set(reasons):
            counts[reason] += 1
        findings.append(dict(subject=f"user-{idx}" if redact else user,
                             paths=paths, review=sorted(set(reasons))))
    return dict(omitted=omit, counts=dict(counts), users=findings)


def impact(data, group, redact=False):
    before = review(data, redact=redact)
    after = review(data, omit=group, redact=redact)
    changes = []
    for a, b in zip(before["users"], after["users"]):
        lost = sorted(a["paths"].keys() - b["paths"].keys())
        if lost:
            changes.append(dict(subject=a["subject"], lost=lost,
                                resolved=sorted(set(a["review"]) - set(b["review"]))))
    return dict(remove_group=group, changes=changes, remaining=after["counts"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("file", type=Path)
    cli.add_argument("--without", help="simulate removing a group from all paths")
    cli.add_argument("--redact", action="store_true", help="replace user identifiers only")
    cli.add_argument("--fail-on-review", action="store_true")
    args = cli.parse_args()
    try:
        data = json.loads(args.file.read_text(encoding="utf-8-sig"))
        result = (impact(data, args.without, args.redact) if args.without is not None
                  else review(data, redact=args.redact))
        print(json.dumps(result, indent=2, sort_keys=True))
        if args.fail_on_review and result.get("counts", result.get("remaining")):
            raise SystemExit(1)
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
        cli.error(str(exc))
