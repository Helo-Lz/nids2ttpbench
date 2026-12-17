"""Log experiment runs to MLflow: parameters, metrics, artifacts and LLM traces.

The store is `build/mlflow.db` (not committed), experiment
`casinolimit-preliminary`. Browse it with:

    uv run mlflow ui --backend-store-uri sqlite:///build/mlflow.db

One run folder in `build/experiments/runs/` is one MLflow run. Its MLflow run
id is kept in `mlflow_run_id.txt`, so a resumed or re-logged run updates the
same MLflow run. Each LLM response becomes one trace (prompt, answer, token
counts, time), logged once: `mlflow_traced.txt` lists the items already traced.
"""

import hashlib
import os
import subprocess
import time
from pathlib import Path

os.environ.setdefault("MLFLOW_DISABLE_AGENT_HINT", "1")

import mlflow

from nids2ttpbench import casinolimit as cl

ROOT = Path(__file__).resolve().parents[1]
TRACKING_URI = f"sqlite:///{ROOT / 'build' / 'mlflow.db'}"
EXPERIMENT = "casinolimit-preliminary"


def snapshot() -> dict[str, str]:
    """Hashes of the benchmark files and the prepared input that a run used, and the git commit."""
    files = (cl.ITEMS_CSV, cl.SPLIT_CSV, ROOT / "build" / "experiments" / "items.jsonl")
    out = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()[:16] for p in files}
    out["git_commit"] = subprocess.run(["git", "rev-parse", "--short", "HEAD"], check=True, cwd=ROOT,
                                       capture_output=True, text=True).stdout.strip()
    return out


def metrics(result: dict) -> dict[str, float]:
    """Flatten `casinolimit.score()` into MLflow metrics: w_* per window, i_* per incident."""
    out = {}
    for prefix, r in (("w", result), ("i", result["incident"])):
        out[f"{prefix}_exact"] = r["exact_match"]
        out[f"{prefix}_macro_f1"] = r["macro_f1"]
        for name in ("precision", "recall", "f1"):
            out[f"{prefix}_micro_{name}"] = r["micro"][name]
        for technique, m in r["per_technique"].items():
            if m["support"]:
                out[f"{prefix}_f1_{technique}"] = m["f1"]
    return out


def log_run(run_dir: Path, split: str, params: dict, tags: dict, traces: list[dict] | None = None,
            experiment_name:str= EXPERIMENT) -> None:
    """Log or update the MLflow run of `run_dir`.

    `traces`: dicts with `item_id, messages, model, started (epoch s or None), seconds` and the
    response fields. Items already traced for this run are skipped.
    """
    mlflow.set_tracking_uri(TRACKING_URI)
    experiment = mlflow.set_experiment(experiment_name)
    id_file, traced_file = run_dir / "mlflow_run_id.txt", run_dir / "mlflow_traced.txt"
    run_id = id_file.read_text().strip() if id_file.exists() else None
    traced = set(traced_file.read_text().split()) if traced_file.exists() else set()
    predictions = cl.load_predictions(run_dir / "predictions.csv", cl.load_items())
    result = cl.score(predictions, cl.load_items(split))
    with mlflow.start_run(run_id=run_id, run_name=run_dir.name,
                          experiment_id=experiment.experiment_id) as run:
        id_file.write_text(run.info.run_id)
        mlflow.log_params({k: str(v) for k, v in params.items()})
        mlflow.set_tags({k: str(v) for k, v in tags.items()})
        mlflow.log_metrics(metrics(result))
        mlflow.log_metric("items_with_prediction", sum(i in predictions for i in cl.load_items(split)["item_id"]))
        for name in ("predictions.csv", "meta.json"):
            if (run_dir / name).exists():
                mlflow.log_artifact(str(run_dir / name))
        # Keyed by item and prompt hash: a changed prompt gives a new response and a new trace.
        new = [t for t in traces or [] if f"{t['item_id']}:{t.get('prompt')}" not in traced]
        for t in new:
            log_trace(t, experiment.experiment_id)
    mlflow.flush_trace_async_logging()
    with open(traced_file, "a") as f:
        f.writelines(f"{t['item_id']}:{t.get('prompt')}\n" for t in new)
    print(f"mlflow: {run_dir.name} -> run {run.info.run_id}, {len(new)} new traces")


def log_trace(t: dict, experiment_id: str) -> None:
    # Responses of runs started before tracking existed have no start time: their trace starts at
    # logging time and keeps the measured duration (attribute synthetic_start).
    synthetic = t.get("started") is None
    start_ns = int((time.time() - t["seconds"] if synthetic else t["started"]) * 1e9)
    span = mlflow.start_span_no_context(
        t["item_id"], span_type="CHAT_MODEL", inputs={"messages": t["messages"]},
        attributes={"model": t["model"], "item_id": t["item_id"], "synthetic_start": str(synthetic)},
        experiment_id=experiment_id, start_time_ns=start_ns)
    span.set_outputs({"content": t.get("content"), "techniques": t.get("techniques"),
                      "thinking": t.get("thinking"),"error": t.get("error")})
    span.set_attributes({"prompt_tokens": t.get("prompt_tokens"), "output_tokens": t.get("output_tokens"),
                         "truth": t.get("truth")})
    span.end(end_time_ns=start_ns + int(t["seconds"] * 1e9))
