"""Ablation of `example_rag` without the LLM: vote over the truths of the retrieved examples.

Usage:
    uv run experiments/run_vote.py [--k 5] [--split dev]

Uses the same retrieval as `run_llm.py --mode example_rag` (same embeddings,
same k, never an example from the item's own incident). Each item gets the
most common truth set of its k examples (ties: the most similar example
wins). Writes `build/experiments/runs/vote-k<k>-<split>/predictions.csv`.
"""

import argparse
from collections import Counter

import run_llm
import track

from nids2ttpbench import casinolimit as cl


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--k", type=int, default=5)
    parser.add_argument("--split", choices=["dev", "test"], default="dev")
    args = parser.parse_args()

    truth = cl.load_items().set_index("item_id")["techniques"]
    items = [r for r in run_llm.all_items() if r["split"] == args.split]
    predictions = {}
    for item_id, examples in run_llm.retrieve_examples(items, args.k).items():
        votes = Counter(truth[e["item_id"]] for e in examples)
        best = max(votes.values())
        # Counter keeps insertion order, i.e. similarity order: the first truth with the top count wins.
        winner = next(t for t, n in votes.items() if n == best)
        predictions[item_id] = set(winner.split(";"))
    out = run_llm.BUILD / "runs" / f"vote-k{args.k}-{args.split}"
    out.mkdir(parents=True, exist_ok=True)
    cl.save_predictions(predictions, out / "predictions.csv")
    track.log_run(out, args.split, params={"method": "vote", "k": args.k, "split": args.split},
                  tags=track.snapshot())
    r = cl.score(predictions, cl.load_items(args.split))
    print(f"vote-k{args.k}-{args.split}: window micro F1 {r['micro']['f1']:.3f}, exact {r['exact_match']:.3f}, "
          f"macro F1 {r['macro_f1']:.3f}; incident micro F1 {r['incident']['micro']['f1']:.3f}")


if __name__ == "__main__":
    main()
