"""Prove the malicious files are real: load each one the ordinary way and see its payload run.

    python benchmark/verify_payloads.py CORPUS_DIR OUT_DIR

Run this in a throwaway environment. It does what a victim would do
(pickle.load, torch.load, joblib.load, np.load) with the files whose payload
is the harmless `echo` marker, one subprocess per file, and records whether
the marker was printed. Gadget files that would do something else if called
(open a browser, delete a path, install a package) are not loaded.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

MARKER = "modeloath-benchmark-harmless-payload"

LOADERS = {
    "pickle": "import pickle,sys\nwith open(sys.argv[1],'rb') as f:\n    pickle.load(f)\n",
    "pickle twice": "import pickle,sys\nwith open(sys.argv[1],'rb') as f:\n    pickle.load(f); pickle.load(f)\n",
    "torch": "import torch,sys\ntorch.load(sys.argv[1], weights_only=False)\n",
    "joblib": "import joblib,sys\njoblib.load(sys.argv[1])\n",
    "numpy": "import numpy,sys\nr = numpy.load(sys.argv[1], allow_pickle=True)\n[r[k] for k in getattr(r, 'files', [])]\n",
}

HOW = {
    "gadget__os.system.pkl": "pickle",
    "torch_checkpoint_with_payload.pt": "torch",
    "torch_checkpoint_other_folder_name.pt": "torch",
    "sklearn_style.joblib": "joblib",
    "compressed_zlib.joblib": "joblib",
    "compressed_gzip.joblib": "joblib",
    "compressed_bz2.joblib": "joblib",
    "compressed_xz.joblib": "joblib",
    "object_array.npy": "numpy",
    "object_array.npz": "numpy",
    "broken_after_payload.pkl": "pickle",
    "payload_named.bin": "pickle",
    "payload_named.txt": "pickle",
    "payload_named.png": "pickle",
    "payload_no_extension": "pickle",
    "stack_global.pkl": "pickle",
    "stack_global_from_memo.pkl": "pickle",
    "second_pickle.pkl": "pickle twice",
    "payload_after_8mb_padding.pkl": "pickle",
    "zip_with_bad_crc.pt": "torch",
}


def main() -> None:
    corpus, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
    results = {}
    for name, loader in HOW.items():
        done = subprocess.run(
            [sys.executable, "-W", "ignore", "-c", LOADERS[loader], str(corpus / name)],
            capture_output=True, text=True, errors="replace", timeout=300, check=False,
        )  # fmt: skip
        ran = MARKER in done.stdout
        results[name] = {"loader": loader, "payload_ran": ran}
        print(f"{'RAN   ' if ran else 'no    '} {name} ({loader})")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "payloads.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    print(f"{sum(r['payload_ran'] for r in results.values())}/{len(results)} payloads ran")


if __name__ == "__main__":
    main()
