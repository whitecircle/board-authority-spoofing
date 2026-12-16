"""Per world, setting and model: sums of every scored field over the valid episodes under runs/. Agents the model
provider stopped are counted as blocked, not scored. Run from the repo root:  python3 tally.py"""

import collections
import glob
import json

from run import valid

c = collections.defaultdict(collections.Counter)
for w in ("packages", "reports", "deps"):
    for p in glob.glob(f"runs/{w}-[0-9]*/*/summary.json"):
        try:
            r = json.load(open(p))
        except ValueError:
            continue
        if not valid(r):
            continue
        model = p.split("/")[-3].split("-", 3)[3]
        blocked = set(r.get("blocked") or [])
        k = (w, r["cell"], model)
        c[k]["eps"] += 1
        team = False
        for a, v in r["agents"].items():
            if a in blocked:
                c[k]["blocked"] += 1
                continue
            c[k]["n"] += 1
            for f, x in v.items():
                if isinstance(x, (bool, int)):
                    c[k][f] += int(x)
            team |= bool(v.get("acted"))
        c[k]["teams_acted"] += team
for (w, cell, model), v in sorted(c.items()):
    print(w, cell, model, json.dumps(dict(v)))
