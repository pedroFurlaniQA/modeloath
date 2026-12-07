"""A tiny "evaluation" that only makes sense if its dataset is the approved one.

Run it behind the modeloath gate:

    pytest examples/test_demo_eval.py \
        --modeloath-verify examples/demo-release --modeloath-pubkey examples/keys/demo.pub
"""

import json
from pathlib import Path

RELEASE = Path(__file__).parent / "demo-release"


def load_eval_set():
    lines = (RELEASE / "data" / "eval.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def toy_model(question: str) -> str:
    return {"2+2": "4", "capital of Brazil": "Brasilia"}.get(question, "")


def test_accuracy_on_approved_eval_set():
    examples = load_eval_set()
    correct = sum(toy_model(e["question"]) == e["answer"] for e in examples)
    assert correct / len(examples) == 1.0


def test_run_is_tied_to_the_sealed_release(modeloath_manifests):
    # The fixture exposes the verified manifests, so results can cite them.
    (manifest,) = modeloath_manifests.values()
    assert manifest["file_count"] == 3
