"""Look inside CTI-SAFE: replay sequences query by query and see where history matters.

This script does not re-implement anything. It calls the same functions the experiments
use (candidates.generate, controller.run_sequence, risk estimators, attackers), so every
number it prints is the number the pipeline computed.

Usage (run from the project root, after `python run.py configs/phase9_full.yaml`):

  python inspect_run.py list                      # all sequences, by split and risk type
  python inspect_run.py sequence INC003-high      # one sequence, query by query
  python inspect_run.py sequence INC003-high --budget 0.5
  python inspect_run.py history-impact            # every point where history changed
                                                  # a decision (test split)
  python inspect_run.py --data data/benchmark_seed14 history-impact   # another benchmark

Each command also writes its full output to traces/ (Markdown + CSV) so you can study it,
open it in Excel, or quote it in the paper.

Two controllers are compared at the SAME budget B, so the only difference is memory:
  CTI-SAFE    : risk of a candidate = R(history + candidate)   (estimator E3)
  No history  : risk of a candidate = R(candidate alone)        (estimator E1)
  with R(X) = 1 - log|S(X)| / log|S_0|, S(X) = organisations still consistent with X.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from ctisafe import attackers, candidates, controller, oracle, risk
from ctisafe.schemas import Incident, Org, Query

DATA = Path("data/benchmark_full")  # change with --data (e.g. data/benchmark_seed14)
OUT = Path("traces")
SHORT = {"victim_org": "org", "internal_ip": "ip", "incident_id": "inc", "relationship": "rel",
         "business_unit": "bu", "incident_time": "time"}


# ---------- loading ----------


def load():
    if not (DATA / "queries.jsonl").exists():
        raise SystemExit("No benchmark found. Run: python run.py configs/phase9_full.yaml")
    orgs = [Org(**o) for o in json.loads((DATA / "universe.json").read_text("utf-8"))]
    incs = {i.incident_id: i for i in (Incident.model_validate_json(x) for x in
                                        (DATA / "incidents.jsonl").open(encoding="utf-8"))}
    seqs: dict[str, list[Query]] = {}
    for line in (DATA / "queries.jsonl").open(encoding="utf-8"):
        q = Query.model_validate_json(line)
        seqs.setdefault(q.sequence_id, []).append(q)
    for qs in seqs.values():
        qs.sort(key=lambda q: q.position)
    manifest = Path("data/private_manifest") / DATA.name / "secrets.jsonl"
    truth = oracle.load_secrets(manifest)  # only to SHOW where the true victim is
    return orgs, incs, seqs, truth


def replay(qs: list[Query], inc: Incident, orgs: list[Org], budget: float):
    """Run the same sequence through CTI-SAFE and the no-history controller."""
    menus = {q.query_id: candidates.generate(q, inc) for q in qs}
    out = {}
    for name, pol in (("CTI-SAFE", controller.Policy(estimator="E3", budget=budget,
                                                     ledger="compact")),
                      ("No history", controller.Policy(estimator="E1", budget=budget,
                                                       ledger="compact"))):
        est, pol, new_ledger = controller.build("B8", orgs, pol)
        out[name] = controller.run_sequence("B8", qs, inc, menus, est, pol, new_ledger())
    return menus, out


def anonymity_after(results, orgs: list[Org]) -> list[list[str]]:
    """S after each release: organisations an attacker linking all releases still keeps."""
    sets, texts = [], []
    for r in results:
        if r.text:
            texts.append(r.text)
        sets.append(attackers.attack("A3", texts, orgs).candidates)
    return sets


def levels_str(levels: dict[str, int]) -> str:
    return " ".join(f"{SHORT.get(f, f)}={lv}" for f, lv in sorted(levels.items()))


# ---------- commands ----------


def cmd_list(orgs, incs, seqs, truth, args) -> None:
    rows = Counter((qs[0].split, qs[0].sequence_type) for qs in seqs.values())
    print(f"{len(seqs)} sequences in {DATA}\n")
    for (split, t), n in sorted(rows.items()):
        print(f"  {split:5s} {t:9s} {n:3d}")
    test = sorted(s for s, qs in seqs.items() if qs[0].split == "test")
    print("\nTest sequences (the paper's evaluation set), first 15:")
    print("  " + "  ".join(test[:15]))


def cmd_sequence(orgs, incs, seqs, truth, args) -> None:
    sid = args.sequence_id
    if sid not in seqs:
        raise SystemExit(f"Unknown sequence {sid}. Try: python inspect_run.py list")
    qs = seqs[sid]
    inc = incs[qs[0].incident_id]
    victim = truth.get(inc.incident_id, {}).get("victim_org", "?")
    e1 = risk.make("E1", orgs)
    menus, res = replay(qs, inc, orgs, args.budget)
    sets = {k: anonymity_after(v, orgs) for k, v in res.items()}
    lines, rows = [], []

    def say(s: str = "") -> None:
        print(s)
        lines.append(s)

    say(f"# Sequence {sid}   (split={qs[0].split}, budget B={args.budget})")
    say(f"Source report: {inc.report_id}   |   true victim (from the answer key): {victim}")
    say(f"Public universe |S_0| = {len(orgs)}.  B={args.budget} keeps the victim among at least "
        f"{len(orgs) ** (1 - args.budget):.1f} organisations.")
    say("Columns: U = task utility, R+H = risk with history (E3), R alone = risk judged alone "
        "(E1), dL = R+H minus the risk before this query; ok = passes all four checks.")
    for i, q in enumerate(qs):
        a, b = res["CTI-SAFE"][i], res["No history"][i]
        say("")
        say(f"## Q{q.position}  task={q.task.value}  required={q.required_fields or '-'}")
        say(f"RAW (stays local): {q.raw_text}")
        say(f"Clues an attacker can read in the raw text: {risk.clues_of(q.raw_text) or 'none'}")
        say(f"{'candidate':14s} {'levels':58s} {'U':>5s} {'R+H':>5s} {'R alone':>7s} "
            f"{'dL':>6s}  ok(CTI-SAFE) ok(no-hist)")
        nh = {s["candidate"]: s for s in b.scores}
        for s in a.scores:
            c = next(c for c in menus[q.query_id] if c.candidate_id.endswith(":" + s["candidate"]))
            alone = e1.risk([], risk.clues_of(c.text))
            ok_nh = nh.get(s["candidate"], {}).get("feasible", False)
            mark = " <- CTI-SAFE" if s["candidate"] == a.chosen else ""
            mark += " <- no-history" if s["candidate"] == b.chosen else ""
            say(f"{s['candidate']:14s} {levels_str(c.levels)[:58]:58s} {s['utility']:5.2f} "
                f"{s['risk']:5.2f} {alone:7.2f} {s['marginal']:+6.2f}  "
                f"{'yes' if s['feasible'] else 'no':12s} {'yes' if ok_nh else 'no':10s}{mark}")
            rows.append({"sequence": sid, "query": q.query_id, "position": q.position,
                         "task": q.task.value, "candidate": s["candidate"],
                         "levels": levels_str(c.levels), "utility": round(s["utility"], 4),
                         "risk_with_history": s["risk"], "risk_alone": round(alone, 4),
                         "marginal": s["marginal"], "hard_rule_ok": s["hard_ok"],
                         "feasible_ctisafe": s["feasible"], "feasible_no_history": ok_nh,
                         "chosen_ctisafe": s["candidate"] == a.chosen,
                         "chosen_no_history": s["candidate"] == b.chosen})
        for name, r in (("CTI-SAFE", a), ("No history", b)):
            s_now = sets[name][i]
            shown = (", ".join(o + (" (VICTIM)" if o == victim else "") for o in s_now)
                     if len(s_now) <= 6 else f"{len(s_now)} organisations")
            say(f"{name:10s} -> {r.decision:7s} {r.chosen or '-':14s} U={r.utility:.2f}  "
                f"|S| after = {len(s_now):3d}  [{shown}]")
        if a.chosen != b.chosen:
            alone_r = b.risk if b.chosen else 0.0
            with_h = next((s["risk"] for s in a.scores if s["candidate"] == b.chosen), 0.0)
            say(f">>> HISTORY CHANGED THIS DECISION: judged alone, '{b.chosen}' has risk "
                f"{alone_r:.2f}; together with what was already sent its risk is {with_h:.2f}, "
                f"so CTI-SAFE chose '{a.chosen or 'abstain'}'.")
    say("")
    for name in res:
        s_end = sets[name][-1]
        u = sum(r.utility for r in res[name]) / len(res[name])
        say(f"END {name:10s}: mean utility {u:.3f}; attacker keeps |S| = {len(s_end)}; "
            f"victim {'IDENTIFIED' if s_end == [victim] else 'still hidden'}; "
            f"P@1 = {1 / len(s_end) if victim in s_end else 0:.3f}")
    OUT.mkdir(exist_ok=True)
    (OUT / f"{sid}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with (OUT / f"{sid}.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"\nSaved {OUT / (sid + '.md')} and {OUT / (sid + '.csv')}")


def cmd_history_impact(orgs, incs, seqs, truth, args) -> None:
    chosen = sorted(s for s, qs in seqs.items() if qs[0].split == args.split)
    rows, by_pos, by_type, endings = [], Counter(), Counter(), Counter()
    print(f"Replaying {len(chosen)} {args.split} sequences at budget B={args.budget} ...")
    for sid in chosen:
        qs = seqs[sid]
        inc = incs[qs[0].incident_id]
        victim = truth.get(inc.incident_id, {}).get("victim_org")
        _, res = replay(qs, inc, orgs, args.budget)
        for a, b in zip(res["CTI-SAFE"], res["No history"], strict=True):
            if a.chosen != b.chosen:
                kind = ("abstained" if a.chosen is None
                        else "coarser" if a.utility < b.utility else "different")
                by_pos[a.position] += 1
                by_type[qs[0].sequence_type] += 1
                rows.append({"sequence": sid, "type": qs[0].sequence_type,
                             "position": a.position, "task": a.task,
                             "no_history_choice": b.chosen, "no_history_risk_alone": b.risk,
                             "ctisafe_choice": a.chosen or "abstain",
                             "ctisafe_risk_with_history": a.risk, "kind": kind,
                             "utility_given_up": round(b.utility - a.utility, 4)})
        for name in res:
            s_end = anonymity_after(res[name], orgs)[-1]
            endings[(name, s_end == [victim])] += 1
    n_q = 10 * len(chosen)
    print(f"\nHistory changed {len(rows)} of {n_q} decisions ({len(rows) / n_q:.1%}).")
    print("By query position: " + ", ".join(f"Q{p}: {by_pos[p]}" for p in range(1, 11)))
    print("By sequence type:  " + ", ".join(f"{t}: {by_type[t]}"
                                            for t in ("high", "moderate", "low")))
    print("Kinds: " + ", ".join(f"{k}: {v}" for k, v in Counter(r["kind"] for r in rows).items()))
    for name in ("No history", "CTI-SAFE"):
        print(f"{name:10s}: victim uniquely identified in {endings[(name, True)]} of "
              f"{len(chosen)} sequences")
    if rows:
        top = sorted(rows, key=lambda r: -r["utility_given_up"])[:5]
        print("\nExamples (inspect any with: python inspect_run.py sequence <id>):")
        for r in top:
            print(f"  {r['sequence']} Q{r['position']}: no-history sends '{r['no_history_choice']}'"
                  f", CTI-SAFE sends '{r['ctisafe_choice']}'")
        OUT.mkdir(exist_ok=True)
        path = OUT / f"history_impact_{args.split}_B{args.budget}.csv"
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print(f"\nAll {len(rows)} points saved to {path}")


def main() -> None:
    global DATA
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--data", type=Path, default=DATA, help="benchmark folder to inspect")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    s = sub.add_parser("sequence")
    s.add_argument("sequence_id")
    s.add_argument("--budget", type=float, default=0.7)
    h = sub.add_parser("history-impact")
    h.add_argument("--split", default="test", choices=["train", "dev", "test"])
    h.add_argument("--budget", type=float, default=0.7)
    args = p.parse_args()
    DATA = args.data
    data = load()
    {"list": cmd_list, "sequence": cmd_sequence, "history-impact": cmd_history_impact}[
        args.cmd](*data, args)


if __name__ == "__main__":
    main()
