"""Classic ML baselines on the item features of experiments/prepare.py.

Usage:
    uv run experiments/run_ml.py [--split dev|test] [--models majority port tree forest knn]

Models:
- `majority` and `port`: the trivial baselines of scripts/baselines.py,
  refit per fold (see `learn_ports` for one small difference).

Multi-label models (one output per parent technique of the dev truth):
- `tree`: one decision tree per technique (binary relevance), as in RADAR
  (per-TTP decision trees on flow features).
- `forest`: a random forest.
- `knn`: the 5 nearest dev items (standardized features), majority vote.

Every model predicts the techniques with probability >= 0.5, and the most
probable one if none passes: every item has at least one true technique.

Dev scores (default) are out-of-fold: 5 folds grouped by instance, so an item
is never predicted by a model that saw its own incident. `--split test`
trains on all dev items and predicts test: run it only for the final, frozen
models. Writes
`build/experiments/runs/ml-<model>-<split>/predictions.csv`.
"""

import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import track
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from sklearn.multioutput import MultiOutputClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import MultiLabelBinarizer, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from nids2ttpbench import casinolimit as cl

BUILD = Path(__file__).resolve().parents[1] / "build" / "experiments"


def make_model(name: str):
    if name == "tree":
        return MultiOutputClassifier(DecisionTreeClassifier(max_depth=5, class_weight="balanced",
                                                            random_state=0))
    if name == "forest":
        return RandomForestClassifier(n_estimators=300, min_samples_leaf=2,
                                      random_state=0, n_jobs=4)
    if name == "knn":
        return make_pipeline(StandardScaler(), KNeighborsClassifier(n_neighbors=5))
    raise ValueError(name)


def probabilities(model, x: np.ndarray, n_labels: int) -> np.ndarray:
    """Probability of each label, also when a label had only one class in training."""
    out = np.zeros((len(x), n_labels))
    for j, p in enumerate(model.predict_proba(x)):
        if isinstance(model, MultiOutputClassifier):
            classes = model.estimators_[j].classes_
        else:
            classes = (model[-1] if hasattr(model, "steps") else model).classes_[j]
        if 1 in classes:
            out[:, j] = p[:, list(classes).index(1)]
    return out


def to_sets(prob: np.ndarray, labels: list[str]) -> list[set[str]]:
    sets = []
    for row in prob:
        chosen = {labels[j] for j in np.flatnonzero(row >= 0.5)}
        sets.append(chosen or {labels[int(np.argmax(row))]})
    return sets


def learn_ports(rows: list[dict], truth: pd.Series) -> dict[str, set[str]]:
    """Per proto/port, the techniques of at least half of the target conns with it.

    Like scripts/baselines.py `port`, but each conn takes the truth of its
    item (exact for the 462 of 469 items with one technique) and copies from
    several sensors count once.
    """
    totals: Counter = Counter()
    per_technique: dict[str, Counter] = {}
    for r in rows:
        for key, n in r["ports"].items():
            totals[key] += n
            for t in truth[r["item_id"]].split(";"):
                per_technique.setdefault(key, Counter())[t] += n
    return {key: {t for t, n in c.items() if n / totals[key] >= 0.5} for key, c in per_technique.items()}


def simple_predictions(name: str, train: list[dict], held: list[dict], truth: pd.Series) -> dict[str, set]:
    if name == "majority":
        answer = set(Counter(truth[r["item_id"]] for r in train).most_common(1)[0][0].split(";"))
        return {r["item_id"]: answer for r in held}
    ports = learn_ports(train, truth)
    return {r["item_id"]: set().union(*(ports.get(k, set()) for k in r["ports"])) for r in held}


def save(name: str, split: str, predictions: dict[str, set]) -> None:
    out = BUILD / "runs" / f"ml-{name}-{split}"
    out.mkdir(parents=True, exist_ok=True)
    cl.save_predictions(predictions, out / "predictions.csv")
    track.log_run(out, split, params={"method": "ml", "model": name, "split": split}, tags=track.snapshot())
    if split == "dev":
        r = cl.score(predictions, cl.load_items("dev"))
        print(f"ml-{name} dev (out-of-fold): window micro F1 {r['micro']['f1']:.3f}, "
              f"exact {r['exact_match']:.3f}, macro F1 {r['macro_f1']:.3f}; "
              f"incident micro F1 {r['incident']['micro']['f1']:.3f}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--split", choices=["dev", "test"], default="dev",
                        help="test: train on all dev and predict test. Only for the final, frozen models.")
    parser.add_argument("--models", nargs="+", default=["majority", "port", "tree", "forest", "knn"])
    args = parser.parse_args()
    current = set(cl.load_items()["item_id"])
    rows = [r for r in map(json.loads, (BUILD / "items.jsonl").read_text().splitlines()) if r["item_id"] in current]
    if len(rows) != len(current):
        raise ValueError("items.jsonl lacks items of items.csv: run prepare.py")
    truth = cl.load_items().set_index("item_id")["techniques"]
    names = sorted(rows[0]["features"])
    frame = pd.DataFrame([{**r["features"], "item_id": r["item_id"], "instance": r["instance"],
                           "split": r["split"]} for r in rows])
    dev, test = frame[frame["split"] == "dev"], frame[frame["split"] == "test"]
    dev_rows = [r for r in rows if r["split"] == "dev"]
    test_rows = [r for r in rows if r["split"] == "test"]
    binarizer = MultiLabelBinarizer()
    y_dev = binarizer.fit_transform(dev["item_id"].map(lambda i: truth[i].split(";")))
    labels = list(binarizer.classes_)
    x_dev, x_test = dev[names].to_numpy(float), test[names].to_numpy(float)
    folds = list(GroupKFold(n_splits=5).split(x_dev, y_dev, dev["instance"]))

    for name in args.models:
        if name in ("majority", "port") and args.split == "dev":
            oof = {}
            for train, held in folds:
                oof.update(simple_predictions(name, [dev_rows[i] for i in train],
                                              [dev_rows[i] for i in held], truth))
            save(name, "dev", oof)
        elif name in ("majority", "port"):
            save(name, "test", simple_predictions(name, dev_rows, test_rows, truth))
        elif args.split == "dev":
            oof = np.zeros((len(dev), len(labels)))
            for train, held in folds:
                model = make_model(name).fit(x_dev[train], y_dev[train])
                oof[held] = probabilities(model, x_dev[held], len(labels))
            save(name, "dev", dict(zip(dev["item_id"], to_sets(oof, labels))))
        else:
            model = make_model(name).fit(x_dev, y_dev)
            save(name, "test", dict(zip(test["item_id"], to_sets(probabilities(model, x_test, len(labels)),
                                                                  labels))))


if __name__ == "__main__":
    main()
