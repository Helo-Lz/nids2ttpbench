"""Write the tables, numbers and figures of the report from the benchmark and the experiment runs.

Usage (from the repository root):
    uv run tex/make_results.py

Reads `benchmark/casinolimit/`, `build/experiments/items.jsonl` and the run
folders in `build/experiments/runs/`. Writes `tex/gen/*.tex` (tables and
`\\newcommand` numbers) and `tex/fig/*.pdf`. Rerun it when a run finishes:
the report text that comments the numbers must then be checked by hand.

Every LLM run must use the current prepared input (the `items.jsonl` hash in its
`meta.json`) and cover all items of its split, or the script stops. Failed
requests count as empty answers, as in `scripts/score.py`.
"""

import collections
import hashlib
import json
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("pdf")
import matplotlib.pyplot as plt

from nids2ttpbench import casinolimit as cl

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build" / "experiments"
RUNS = BUILD / "runs"
GEN = ROOT / "tex" / "gen"
FIG = ROOT / "tex" / "fig"
# Zeek conn records of all 140 instances, all sensors: `cat flows_zeek/*/*.csv | wc -l` minus 559
# headers (harmonie has no start.csv). Counted once on 2026-12-12; the full data is not read here.
ZEEK_CONNS = 35_131_480

# Validated categorical slots and the sequential blue ramp of the dataviz reference palette.
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
GRAY_TEXT = "#666666"
plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.edgecolor": "#999999",
                     "axes.linewidth": 0.6, "xtick.color": GRAY_TEXT, "ytick.color": GRAY_TEXT,
                     "axes.labelcolor": "#191919", "pdf.fonttype": 42})

ML_NAMES = {"ml-majority": "Majority", "ml-port": "Port vote", "ml-tree": "Decision trees",
            "ml-forest": "Random forest", "ml-knn": "$k$-NN ($k=5$)"}
# What the target alerts of the items look like, read from the prepared item texts by hand
# (169.254.169.254 is the cloud metadata service; meetingcam:5000 is the camera's HTTP service).
PATTERN = {
    "T1046": "nmap probes to many ports or hosts, or a few at a scan's end",
    "T1082": "HTTP to metadata service 169.254.169.254 (56 of 58)",
    "T1125": "HTTP to \\texttt{meetingcam}:5000 (16 of 18)",
    "T1016": "ICMP to 8.8.8.8 (11 of 12)",
    "T1572": "tunnel ports (8001, 8081, 11601), often refused",
    "T1105": "refused or unanswered TCP (8000, 9999, 30000)",
    "T1018": "probes to ports 80/443; HTTP to \\texttt{meetingcam}",
    "T1021": "unanswered TCP to \\texttt{intranet} (8080, 8888)",
    "T1570": "TCP to ports 30000, 8083",
    "T1011": "one unanswered TCP connection",
    "T1068": "HTTP to the metadata service",
    "T1078": "one HTTP request to \\texttt{meetingcam}:5000",
    "T1219": "HTTP to the metadata service",
    "T1518": "HTTP to the metadata service",
}


def sha16(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def technique_names() -> dict[str, str]:
    objects = json.loads((BUILD / "enterprise-attack.json").read_text())["objects"]
    names = {}
    for o in objects:
        if o.get("type") == "attack-pattern" and not o.get("revoked"):
            for r in o["external_references"]:
                if r.get("source_name") == "mitre-attack":
                    names[r["external_id"]] = o["name"]
    return names


def techs(s: str) -> list[str]:
    return s.split(";")


def write(name: str, text: str) -> None:
    (GEN / name).write_text(text)
    print(f"wrote tex/gen/{name}")


def macros(values: dict[str, object]) -> str:
    return "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in values.items())


def num(x: float) -> str:
    return f"{x:,.0f}".replace(",", "{,}")


# ---------------------------------------------------------------------------------------------
# Benchmark statistics


def benchmark_stats(items: pd.DataFrame, split: pd.DataFrame) -> None:
    full = pd.read_csv(ROOT / "build" / "items_full_469.csv")
    alerts = sum(p.read_bytes().count(b"\n") - 1 for p in (ROOT / "build" / "casinolimit").glob("*_alerts.csv"))
    dev, test = items[items.split == "dev"], items[items.split == "test"]
    pure_scan = (items.techniques == "T1046").mean()
    write("stats.tex", macros({
        "nInstances": len(split), "nInstDev": (split.split == "dev").sum(),
        "nInstTest": (split.split == "test").sum(), "nInstWithItems": items.instance.nunique(),
        "nIncDev": dev.instance.nunique(), "nIncTest": test.instance.nunique(),
        "nZeekConns": num(ZEEK_CONNS), "nAlerts": num(alerts), "nWindows": len(full),
        "nItems": len(items), "nItemsDev": len(dev), "nItemsTest": len(test),
        "nTechniques": items.techniques.str.split(";").explode().nunique(),
        "nMulti": (items.techniques.str.count(";") > 0).sum(),
        "pctPureScan": f"{100 * pure_scan:.0f}",
        "pctPureScanFull": f"{100 * (full.techniques == 'T1046').mean():.0f}",
        "medAlerts": f"{items.n_alerts.median():.0f}", "maxAlerts": num(items.n_alerts.max()),
        "medItemsPerInc": f"{items.groupby('instance').size().median():g}",
        "maxItemsPerInc": items.groupby("instance").size().max(),
        "nCorrections": len(cl.load_corrections()),
        "pctScanDev": f"{100 * (dev.techniques == 'T1046').mean():.0f}",
        "pctScanTest": f"{100 * (test.techniques == 'T1046').mean():.0f}",
        "nTechDev": dev.techniques.str.split(";").explode().nunique(),
        "nTechTest": test.techniques.str.split(";").explode().nunique(),
        "nWithScan": items.techniques.str.contains("T1046").sum(),
        "pctScanOrMeta": f"{100 * items.techniques.str.contains('T1046|T1082').mean():.0f}",
        "nRareDev": (dev.techniques.str.split(";").explode().value_counts()
                     .reindex(items.techniques.str.split(";").explode().unique(), fill_value=0) <= 3).sum(),
    }))


def technique_table(items: pd.DataFrame, names: dict[str, str]) -> None:
    rows = []
    exploded = items.assign(t=items.techniques.str.split(";")).explode("t")
    for t, g in exploded.groupby("t"):
        d, s = g[g.split == "dev"], g[g.split == "test"]
        rows.append((len(g), t, names.get(t, "?"), len(d), d.instance.nunique(), len(s), s.instance.nunique()))
    lines = []
    for _, t, name, nd, id_, nt, it in sorted(rows, key=lambda r: (-r[0], r[1])):
        lines.append(f"\\Tq{{{t}}} & {name} & {nd} & {id_} & {nt} & {it} & {PATTERN[t]} \\\\")
    write("techniques.tex", "\n".join(lines) + "\n")


def distribution_figure(items: pd.DataFrame) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(6.3, 1.4), gridspec_kw={"width_ratios": [1.5, 1]})
    ax = axes[0]
    bins = np.logspace(0, 6, 25)
    scan = items.techniques.str.contains("T1046")
    ax.hist([items.n_alerts[scan], items.n_alerts[~scan]], bins=bins, stacked=True, color=[BLUE, ORANGE],
            edgecolor="white", linewidth=0.8, label=["contains T1046", "other techniques"])
    ax.legend(frameon=False, fontsize=7, loc="upper right")
    ax.set_xscale("log")
    ax.set_xlabel("Alerts per item (log scale; copies from several sensors counted)")
    ax.set_ylabel("Items")
    ax = axes[1]
    per = items.groupby("instance").size().value_counts().sort_index()
    ax.bar(per.index, per.values, color=BLUE, edgecolor="white", linewidth=0.8, width=0.8)
    ax.set_xlabel("Items per incident")
    ax.set_ylabel("Incidents")
    ax.set_xticks(range(1, per.index.max() + 1))
    for ax in axes:
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(axis="y", color="#e6e6e6", linewidth=0.5)
        ax.set_axisbelow(True)
    fig.tight_layout(pad=0.3)
    fig.savefig(FIG / "distribution.pdf")
    plt.close(fig)
    print("wrote tex/fig/distribution.pdf")


# ---------------------------------------------------------------------------------------------
# Runs

ZERO = ["gemma4_31b", "deepseek-v4.1-flash", "qwen3.8_27b", "gpt-oss_120b", "mimo-v2.6-flash",
        "glm-5.3-flash", "kimi-k3", "llama3.1_8b"]
EXAMPLES = ["deepseek-v4.1-flash", "qwen3.8_27b", "gemma4_31b", "gpt-oss_120b"]
# Rows of the results table: (group title, [(run name, label)]). A run's folders are
# build/experiments/runs/<name>-dev and <name>-test.
GROUPS = [
    ("Without LLM", [("ml-majority", "Majority"), ("ml-port", "Port vote"), ("ml-tree", "Decision trees"),
                     ("ml-forest", "Random forest"), ("ml-knn", "$k$-NN ($k=5$)"),
                     ("vote-k5", "Example vote ($k=5$)")]),
    ("LLM with 5 retrieved dev examples (example RAG)",
     [(f"{m}-example_rag", m.replace("_", ":")) for m in EXAMPLES]),
    ("LLM, zero-shot", [(f"{m}-zeroshot", m.replace("_", ":")) for m in ZERO]),
]
# Runs that appear only in the text (variants of the methods above).
EXTRA = ["vote-k1", "vote-k3", "vote-k10", "qwen3.8_27b-example_rag_k10", "qwen3.8_27b-attack_rag",
         "qwen3.8_27b-zeroshot_think"]
# Rows of the per-technique figure: (run name, label), groups separated by None.
HEATMAP = [("ml-tree", "Decision trees"), ("ml-forest", "Random forest"), ("ml-knn", "k-NN"),
           ("vote-k5", "Example vote"), None,
           *[(f"{m}-example_rag", f"{m.replace('_', ':')}, examples") for m in EXAMPLES], None,
           *[(f"{m}-zeroshot", f"{m.replace('_', ':')}, zero-shot") for m in ZERO[:4]]]


def load_run(name: str, split: str, items: pd.DataFrame, all_items: pd.DataFrame) -> dict | None:
    run = RUNS / f"{name}-{split}"
    if not (run / "predictions.csv").exists():
        return None
    meta = json.loads((run / "meta.json").read_text()) if (run / "meta.json").exists() else {}
    is_llm = (run / "responses.jsonl").exists()
    if is_llm:
        # A run on another prepared input or on part of the items would give a wrong row.
        current = sha16(BUILD / "items.jsonl")
        assert meta["snapshot"]["items.jsonl"] == current, f"{run.name}: input is not the current one"
        assert meta["items"] == len(items), f"{run.name}: {meta['items']} of {len(items)} items"
    predictions = cl.load_predictions(run / "predictions.csv", all_items)
    responses = {}
    if is_llm:
        for line in (run / "responses.jsonl").read_text().splitlines():
            r = json.loads(line)
            if "error" not in r:
                responses[r["item_id"]] = r  # the last response of an item is the one in use
    return {"name": name, "llm": is_llm, "meta": meta, "predictions": predictions,
            "responses": responses, "score": cl.score(predictions, items)}


def load_runs(all_items: pd.DataFrame) -> dict[str, dict[str, dict]]:
    """{split: {run name: run}} for every run of the table and the text."""
    names = [n for _, rows in GROUPS for n, _ in rows] + EXTRA
    out = {}
    for split in ("dev", "test"):
        items = cl.load_items(split)
        out[split] = {n: r for n in names if (r := load_run(n, split, items, all_items))}
    missing = [n for n in names if n not in out["dev"]]
    assert not missing, f"dev runs missing: {missing}"
    return out


def metric_values(score: dict) -> dict[str, float]:
    return {"w": score["micro"]["f1"], "x": score["exact_match"], "m": score["macro_f1"],
            "i": score["incident"]["micro"]["f1"], "im": score["incident"]["macro_f1"]}


def scores_macros(runs: dict[str, dict[str, dict]]) -> None:
    """\\res{run}{split}{metric}: w, x, m, i, im (see metric_values) or a technique ID (window F1)."""
    lines = ["\\makeatletter",
             ("\\newcommand{\\res}[3]{\\@ifundefined{res:#1:#2:#3}{\\errmessage{No result #1 #2 #3}}"
              "{\\@nameuse{res:#1:#2:#3}}}"),
             "\\makeatother"]
    for split, by_name in runs.items():
        for name, r in by_name.items():
            values = metric_values(r["score"])
            values |= {t: v["f1"] for t, v in r["score"]["per_technique"].items()}
            for key, v in values.items():
                lines.append(f"\\expandafter\\def\\csname res:{name}:{split}:{key}\\endcsname{{{v:.3f}}}")
    errors = runs["dev"]["qwen3.8_27b-example_rag_k10"]["meta"]["errors"]
    lines.append(macros({"nErrorsKten": errors}).rstrip())
    write("scores.tex", "\n".join(lines) + "\n")


def results_table(runs: dict[str, dict[str, dict]]) -> None:
    table = [n for _, rows in GROUPS for n, _ in rows]
    cols = [("dev", "w"), ("dev", "x"), ("dev", "m"), ("dev", "i"), ("test", "w"), ("test", "m"), ("test", "i")]
    best = {c: max(metric_values(runs[c[0]][n]["score"])[c[1]] for n in table if n in runs[c[0]]) for c in cols}

    def cell(name: str, c: tuple[str, str]) -> str:
        if name not in runs[c[0]]:
            return "--"
        x = metric_values(runs[c[0]][name]["score"])[c[1]]
        return f"\\textbf{{{x:.3f}}}" if abs(x - best[c]) < 5e-4 else f"{x:.3f}"

    lines = []
    for title, rows in GROUPS:
        if lines:
            lines.append("\\midrule")
        lines.append(f"\\multicolumn{{9}}{{l}}{{\\emph{{{title}}}}} \\\\")
        if title.startswith("LLM"):
            rows = sorted(rows, key=lambda nl: -runs["dev"][nl[0]]["score"]["micro"]["f1"])
        for name, label in rows:
            sec = runs["dev"][name]["meta"].get("mean_seconds_per_item")
            sec = f"{sec:.1f}" if sec else "--"
            lines.append(f"\\quad {label} & {' & '.join(cell(name, c) for c in cols)} & {sec} \\\\")
    write("results.tex", "\n".join(lines) + "\n")


def per_technique_figure(runs: dict[str, dict], dev: pd.DataFrame) -> None:
    support = dev.techniques.str.split(";").explode().value_counts()
    cols = list(support.index)
    rows = [r for r in HEATMAP if r]
    grid = np.array([[runs[n]["score"]["per_technique"].get(t, {"f1": 0.0})["f1"] for t in cols] for n, _ in rows])
    fig, ax = plt.subplots(figsize=(6.3, 0.15 * len(rows) + 0.5))
    cmap = matplotlib.colors.LinearSegmentedColormap.from_list(
        "blue", ["#f5f9fe", "#cce3fd", "#84b9f3", "#338ced", "#2370cd", "#0f4a96"])
    ax.imshow(grid, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    for i in range(grid.shape[0]):
        for j in range(grid.shape[1]):
            v = grid[i, j]
            ax.text(j, i, "0" if v == 0 else f"{v:.2f}".lstrip("0") if v < 1 else "1",
                    ha="center", va="center", fontsize=6.5, color="white" if v > 0.6 else "#191919")
    ax.set_xticks(range(len(cols)), [f"{t}\n({support[t]})" for t in cols], fontsize=6.5)
    ax.set_yticks(range(len(rows)), [label for _, label in rows], fontsize=7)
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    row = 0
    for r in HEATMAP:
        if r is None:
            ax.axhline(row - 0.5, color="white", linewidth=3)
        else:
            row += 1
    fig.tight_layout(pad=0.3)
    fig.savefig(FIG / "per_technique.pdf")
    plt.close(fig)
    print("wrote tex/fig/per_technique.pdf")


def answers_table(runs: dict[str, dict], dev: pd.DataFrame) -> None:
    """Per LLM run and large truth group: the share of windows answered exactly right, and the
    most common other answer."""
    truth = dev.set_index("item_id").techniques
    groups = ["T1046", "T1082", "T1125", "T1016"]
    head = " & ".join(f"\\multicolumn{{2}}{{c}}{{\\Tq{{{g}}} ({(truth == g).sum()} windows)}}" for g in groups)
    sub = " & ".join(["right & other answer"] * len(groups))
    lines = [f" & {head} \\\\", "\\cmidrule(lr){2-3}\\cmidrule(lr){4-5}\\cmidrule(lr){6-7}\\cmidrule(lr){8-9}",
             f"Model & {sub} \\\\"]
    zero = [f"{m}-zeroshot" for m in ZERO if m != "llama3.1_8b"]
    # The table shows the four zero-shot models that also ran with examples; the macros use all.
    shown = [f"{m}-zeroshot" for m in EXAMPLES]
    for title, names in [("Zero-shot", shown), ("With 5 examples", [f"{m}-example_rag" for m in EXAMPLES])]:
        lines += ["\\midrule", f"\\multicolumn{{9}}{{l}}{{\\emph{{{title}}}}} \\\\"]
        for name in sorted(names, key=lambda n: -runs[n]["score"]["micro"]["f1"]):
            cells = []
            for g in groups:
                ids = truth[truth == g].index
                answers = collections.Counter(";".join(sorted(runs[name]["predictions"].get(i, set()))) or "none"
                                              for i in ids)
                right = answers.pop(g, 0)
                wrong, n = answers.most_common(1)[0] if answers else ("--", 0)
                cells.append(f"{100 * right / len(ids):.0f}\\% & {wrong.replace(';', '+')}"
                             + (f" ({n})" if n else ""))
            lines.append(f"\\quad {runs[name]['meta']['model']} & {' & '.join(cells)} \\\\")
    write("answers.tex", "\n".join(lines) + "\n")
    scan_ids = truth[truth == "T1046"].index
    right = [np.mean([runs[n]["predictions"].get(i) == {"T1046"} for i in scan_ids]) for n in zero]
    # The T1082 windows are nearly all the same metadata request: count the different answers.
    ids = truth[truth == "T1082"].index
    distinct = [len({";".join(sorted(runs[n]["predictions"].get(i, set()))) for i in ids}) for n in zero]
    write("answer_stats.tex", macros({
        "scanRightMin": f"{100 * min(right):.0f}", "scanRightMax": f"{100 * max(right):.0f}",
        "nZeroConsistent": sum(d == 1 for d in distinct), "nZero": len(zero),
        "metaAnswers": ", ".join(f"{runs[n]['meta']['model']} {d}" for n, d in zip(zero, distinct) if d > 1),
    }))


def vote_comparison(runs: dict[str, dict], dev: pd.DataFrame) -> None:
    """How often an LLM with examples gives the vote's answer, fixes it, or breaks it (exact match),
    and the gain of each LLM from zero-shot to examples (window micro F1)."""
    truth = {i: set(t.split(";")) for i, t in zip(dev.item_id, dev.techniques)}
    vote = runs["vote-k5"]["predictions"]
    same, fixes, breaks, gains = [], [], [], []
    for m in EXAMPLES:
        p = runs[f"{m}-example_rag"]["predictions"]
        gains.append(runs[f"{m}-example_rag"]["score"]["micro"]["f1"] - runs[f"{m}-zeroshot"]["score"]["micro"]["f1"])
        same.append(sum(p.get(i, set()) == vote.get(i, set()) for i in truth))
        fixes.append(sum(p.get(i) == t != vote.get(i) for i, t in truth.items()))
        breaks.append(sum(vote.get(i) == t != p.get(i) for i, t in truth.items()))
    write("vote.tex", macros({"sameMin": min(same), "sameMax": max(same), "fixMin": min(fixes),
                              "fixMax": max(fixes), "breakMin": min(breaks), "breakMax": max(breaks),
                              "gainMin": f"{min(gains):.2f}", "gainMax": f"{max(gains):.2f}"}))


def main() -> None:
    GEN.mkdir(exist_ok=True)
    FIG.mkdir(exist_ok=True)
    all_items = cl.load_items()
    split = pd.read_csv(cl.SPLIT_CSV)
    items = all_items.merge(split, on="instance")
    dev = cl.load_items("dev")
    names = technique_names()
    benchmark_stats(items, split)
    technique_table(items, names)
    distribution_figure(items)
    runs = load_runs(all_items)
    scores_macros(runs)
    results_table(runs)
    per_technique_figure(runs["dev"], dev)
    answers_table(runs["dev"], dev)
    vote_comparison(runs["dev"], dev)


if __name__ == "__main__":
    main()
