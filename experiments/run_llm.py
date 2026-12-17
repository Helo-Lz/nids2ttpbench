"""Run an LLM on the prepared items and score it.

Usage:
    uv run experiments/run_llm.py --model qwen3.8:27b --mode zeroshot --split dev
    uv run experiments/run_llm.py --model gpt-oss:120b --backend cloud --key-file ../nids2ttp/.env \
        --mode attack_rag --split dev --workers 4

Modes:
- `zeroshot`: network context + the item text (experiments/prepare.py).
- `attack_rag`: also the K ATT&CK techniques whose descriptions are closest to
  the item text (embeddings, `qwen3-embedding:0.6b` on the local server).
- `example_rag`: also the K most similar dev items of *other* instances,
  with their true techniques, as examples. Only dev labels are used.

Each run writes `build/experiments/runs/<name>/`: `responses.jsonl` (one line
per item, so a stopped run resumes), `predictions.csv` and `meta.json`.
The key for Ollama cloud is read from `--key-file` (a .env file with
OLLAMA_API_KEY) and sent only to https://ollama.com.
"""

import argparse
import hashlib
import json
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
import track

from nids2ttpbench import casinolimit as cl

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build" / "experiments"
ITEMS_JSONL = BUILD / "items.jsonl"
ATTACK_JSON = BUILD / "enterprise-attack.json"
LOCAL_URL = "http://localhost:11435"
CLOUD_URL = "https://ollama.com"
EMBED_MODEL = "qwen3-embedding:0.6b"
# Qwen3-embedding retrieves much better with an instruction on the query side: for a port scan
# summary, T1046 is not in the top 5 without it and first with it.
QUERY_INSTRUCTION = ("Instruct: Given a summary of alerted network connections, retrieve the MITRE "
                     "ATT&CK technique that the connections show\nQuery: ")
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

SYSTEM = """You are a security analyst. A network intrusion detection system (NIDS) watches a small \
company network. It flagged some connections as alerts. An alert says only that a connection is \
suspicious, not why. Your task: give the MITRE ATT&CK Enterprise techniques that the alerted \
connections of the current window show, to characterize the incident.

Rules:
- Answer with parent technique IDs: the letter T followed by four digits, without a sub-technique suffix.
- Give only techniques that the alerted connections of this window show. Earlier alerts are context.
- Most windows show exactly one technique. Give more only if the evidence clearly shows more.
- Answer in JSON: {"techniques": ["T...."], "reason": "<one or two sentences>"}"""

SCHEMA = {"type": "object", "properties": {"techniques": {"type": "array", "items": {"type": "string"}},
                                           "reason": {"type": "string"}},
          "required": ["techniques", "reason"]}


def read_key(path: Path) -> str:
    for line in path.read_text().splitlines():
        if line.startswith("OLLAMA_API_KEY="):
            return line.split("=", 1)[1].strip().strip("'\"")
    raise ValueError(f"no OLLAMA_API_KEY in {path}")


def post(url: str, body: dict, key: str | None = None, timeout: float = 180) -> dict:
    headers = {"Content-Type": "application/json"}
    if key:
        if not url.startswith(CLOUD_URL):
            raise ValueError("the API key is only sent to Ollama cloud")
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def embed(texts: list[str]) -> np.ndarray:
    vectors = []
    for start in range(0, len(texts), 32):
        out = post(f"{LOCAL_URL}/api/embed", {"model": EMBED_MODEL, "input": texts[start:start + 32]})
        vectors += out["embeddings"]
    v = np.array(vectors, dtype=float)
    return v / np.linalg.norm(v, axis=1, keepdims=True)


def attack_techniques() -> pd.DataFrame:
    """Parent techniques of ATT&CK Enterprise: id, name, short description."""
    objects = json.loads(ATTACK_JSON.read_text())["objects"]
    rows = []
    for o in objects:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        if o.get("x_mitre_is_subtechnique"):
            continue
        tid = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        text = re.sub(r"\(Citation:[^)]*\)", "", o.get("description", ""))
        text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
        rows.append({"id": tid, "name": o["name"], "description": " ".join(text.split())[:700]})
    return pd.DataFrame(rows).sort_values("id").reset_index(drop=True)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def cached_embeddings(name: str, texts: list[str]) -> np.ndarray:
    """Embeddings of `texts`, cached under the hash of the ordered texts and the embedding model."""
    path = BUILD / "embeddings" / f"{name}-{sha(EMBED_MODEL + chr(0) + chr(0).join(texts))}.npy"
    if path.exists():
        return np.load(path)
    v = embed(texts)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.save(path, v)
    return v


def retrieve_examples(items: list[dict], k: int) -> dict[str, list[dict]]:
    """The k dev items most similar to each item (embedding cosine), never from its own incident."""
    pool = [r for r in all_items() if r["split"] == "dev"]
    vectors = cached_embeddings("items", [r["text"] for r in all_items()])
    index = {r["item_id"]: i for i, r in enumerate(all_items())}
    pool_vec = vectors[[index[r["item_id"]] for r in pool]]
    out = {}
    for r in items:
        order = np.argsort(-(pool_vec @ vectors[index[r["item_id"]]]))
        out[r["item_id"]] = [pool[j] for j in order if pool[j]["instance"] != r["instance"]][:k]
    return out


def build_prompts(items: list[dict], mode: str, k: int) -> dict[str, str]:
    """Return the user prompt of each item."""
    prompts = {}
    if mode == "attack_rag":
        attack = attack_techniques()
        a_vec = cached_embeddings("attack", (attack["id"] + " " + attack["name"] + ": "
                                             + attack["description"]).tolist())
        q_vec = cached_embeddings("items-query", [QUERY_INSTRUCTION + r["text"] for r in all_items()])
        index = {r["item_id"]: i for i, r in enumerate(all_items())}
    if mode == "example_rag":
        truth = cl.load_items().set_index("item_id")["techniques"]
        neighbours = retrieve_examples(items, k)
    for r in items:
        parts = [f"Network context:\n{r['context']}", f"Alerts to explain:\n{r['text']}"]
        if mode == "attack_rag":
            scores = a_vec @ q_vec[index[r["item_id"]]]
            top = attack.iloc[np.argsort(-scores)[:k]]
            lines = [f"- {t.id} {t.name}: {t.description}" for t in top.itertuples()]
            parts.insert(1, "ATT&CK techniques that may be relevant (retrieved by similarity"
                            "they can be wrong)."+"Sorted by decreasing similarity (first k) \n" + "\n".join(lines))
        if mode == "example_rag":
            examples = neighbours[r["item_id"]]
            lines = [f"Example {n + 1}:\n{e['text']}\nTrue techniques: {truth[e['item_id']]}"
                     for n, e in enumerate(examples)]
            parts.insert(1, "Labelled examples from other incidents of the same network "
                            "(similar alert windows):\n\n" + "\n\n".join(lines))
        prompts[r["item_id"]] = "\n\n".join(parts)
    return prompts


_ITEMS: list[dict] = []


def all_items() -> list[dict]:
    if not _ITEMS:
        # items.jsonl may hold more items than items.csv (prepared before the cap): keep only items.
        current = set(cl.load_items()["item_id"])
        rows = [json.loads(line) for line in ITEMS_JSONL.read_text().splitlines()]
        _ITEMS.extend(r for r in rows if r["item_id"] in current)
        if len(_ITEMS) != len(current):
            raise ValueError(f"{ITEMS_JSONL} lacks {len(current) - len(_ITEMS)} items: run prepare.py")
    return _ITEMS


def ask(model: str, url: str, key: str | None, prompt: str, think, num_ctx: int) -> dict:
    body = {"model": model, "stream": False, "format": SCHEMA,
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
            "options": {"temperature": 0, "seed": 42, "num_ctx": num_ctx}}
    if think is not None:
        body["think"] = think
    began = time.time()
    for attempt in range(6):
        started = time.time()
        try:
            out = post(f"{url}/api/chat", body, key)
            break
        except (OSError, ValueError) as error:  # HTTP errors, timeouts, rate limits: retry, then record
            if attempt == 5:
                # A failed item is not reused on resume: rerunning the same command retries it.
                return {"error": repr(error), "seconds": time.time() - began, "started": began}
            # Ollama cloud answers HTTP 429 when too many requests run at once: wait longer.
            time.sleep((30 if "429" in repr(error) else 10) * (attempt + 1))
    content = out["message"].get("content", "")
    techniques = parse_techniques(content)
    techniques = sorted({m for t in techniques for m in TECHNIQUE_ID.findall(str(t))})
    return {"techniques": techniques, "content": content,
            "thinking":out["message"].get("thinking"),
            "seconds": time.time() - started,
            "started": started,
            "prompt_tokens": out.get("prompt_eval_count"), "output_tokens": out.get("eval_count")}


def parse_techniques(content: str) -> list[str]:
    """The `techniques` list of the JSON answer. Some models wrap the JSON in a Markdown code block,
    so the outermost {...} is parsed. Only if that fails, every ID in the text counts."""
    start, end = content.find("{"), content.rfind("}")
    try:
        techniques = json.loads(content[start:end + 1]).get("techniques", [])
    except (json.JSONDecodeError, AttributeError):
        techniques = TECHNIQUE_ID.findall(content)
    return techniques if isinstance(techniques, list) else [techniques]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--model", required=True)
    parser.add_argument("--backend", choices=["local", "cloud"], default="local")
    parser.add_argument("--key-file", type=Path, help="A .env file with OLLAMA_API_KEY (cloud only)")
    parser.add_argument("--mode", choices=["zeroshot", "attack_rag", "example_rag"], default="zeroshot")
    parser.add_argument("--k", type=int, default=5, help="Retrieved techniques or examples")
    parser.add_argument("--split", choices=["dev", "test"], default="dev")
    parser.add_argument("--think", default=None, help="Ollama think option: true, false, low, medium, high")
    parser.add_argument("--num-ctx", type=int, default=16384)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--limit", type=int, help="Only the first N items (smoke test)")
    parser.add_argument("--name", help="Run name; default model-mode-split")
    parser.add_argument("--experiment", default=track.EXPERIMENT, help="MLflow experiment name")

    args = parser.parse_args()

    launch = track.snapshot()
    think = {"true": True, "false": False}.get(args.think, args.think)
    key = read_key(args.key_file) if args.backend == "cloud" else None
    url = CLOUD_URL if args.backend == "cloud" else LOCAL_URL
    name = args.name or f"{args.model.replace(':', '_').replace('/', '_')}-{args.mode}-{args.split}"
    out = BUILD / "runs" / name
    out.mkdir(parents=True, exist_ok=True)

    items = [r for r in all_items() if r["split"] == args.split][:args.limit]
    prompts = build_prompts(items, args.mode, args.k)
    settings = {"model": args.model, "backend": args.backend, "mode": args.mode, "k": args.k,
                "think": args.think, "num_ctx": args.num_ctx, "system": SYSTEM, "schema": SCHEMA}
    settings_hash = sha(json.dumps(settings, sort_keys=True))
    responses_path = out / "responses.jsonl"
    done = {}
    if responses_path.exists():
        old = [json.loads(line) for line in responses_path.read_text().splitlines()]
        if any(r.get("settings") != settings_hash for r in old):
            raise SystemExit(f"{responses_path} holds responses of other settings: use another --name")
        # A response is reused only for the same prompt: retrieval or item text may have changed.
        done = {r["item_id"]: r for r in old if "error" not in r
                and r["item_id"] in prompts and r.get("prompt") == sha(prompts[r["item_id"]])}
    todo = [r for r in items if r["item_id"] not in done]
    reused = len(done)
    previous = json.loads((out / "meta.json").read_text()) if (out / "meta.json").exists() else {}
    print(f"{name}: {len(items)} items, {len(done)} done, {len(todo)} to run", flush=True)
    began = time.time()
    with open(responses_path, "a") as f, ThreadPoolExecutor(args.workers) as pool:
        futures = {pool.submit(ask, args.model, url, key, prompts[r["item_id"]], think, args.num_ctx):
                   r["item_id"] for r in todo}
        for n, future in enumerate(futures, 1):
            item_id = futures[future]
            result = {"item_id": item_id, "settings": settings_hash, "prompt": sha(prompts[item_id]),
                      **future.result()}
            done[result["item_id"]] = result
            f.write(json.dumps(result) + "\n")
            f.flush()
            if n % 20 == 0:
                print(f"  {n}/{len(todo)} in {time.time() - began:.0f} s", flush=True)

    predictions = {i: set(r.get("techniques", [])) for i, r in done.items() if i in prompts}
    cl.save_predictions(predictions, out / "predictions.csv")
    kept = [r for i, r in done.items() if i in prompts]
    errors = sum("error" in r for r in kept)
    seconds = [r["seconds"] for r in kept]
    meta = {"model": args.model, "backend": args.backend, "mode": args.mode, "k": args.k,
            "split": args.split, "think": args.think, "num_ctx": args.num_ctx, "workers": args.workers,
            "items": len(items), "errors": errors, "wall_seconds_this_call": time.time() - began,
            # Sum over all calls of this run (resumes after a stop, retries of failed items).
            "wall_seconds_total": previous.get("wall_seconds_total", previous.get("wall_seconds_this_call", 0))
            + time.time() - began, "calls": previous.get("calls", 1 if previous else 0) + 1,
            "reused_responses_at_start": reused,
            "mean_seconds_per_item": float(np.mean(seconds)) if seconds else None,
            "settings_hash": settings_hash, "snapshot": launch, "item_ids_hash": sha(" ".join(prompts)),
            "date": time.strftime("%Y-%m-%d %H:%M")}
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    changed = {k for k, v in track.snapshot().items() if k != "git_commit" and launch[k] != v}
    if changed:
        raise SystemExit(f"{sorted(changed)} changed during the run: rerun the same command to rescore")
    # Always score on all items of the split (missing = empty), like scripts/score.py and report.py.
    result = cl.score(predictions, cl.load_items(args.split))
    partial = " (partial run: missing items count as empty)" if args.limit else ""
    truth = cl.load_items().set_index("item_id")["techniques"]
    traces = [{**r, "model": args.model, "truth": truth[i],
               "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompts[i]}]}
              for i, r in done.items() if i in prompts]
    track.log_run(out, args.split, params={k: v for k, v in settings.items() if k not in ("system", "schema")}
                  | {"split": args.split, "workers": args.workers, "method": "llm"},
                  tags={"settings_hash": settings_hash} | meta["snapshot"], traces=traces,
                  experiment_name=args.experiment)
    print(f"{name}{partial}: errors {errors}, window micro F1 {result['micro']['f1']:.3f}, "
          f"exact {result['exact_match']:.3f}, macro F1 {result['macro_f1']:.3f}; "
          f"incident micro F1 {result['incident']['micro']['f1']:.3f}, "
          f"mean {meta['mean_seconds_per_item']:.1f} s/item")


if __name__ == "__main__":
    main()
