"""Rebuild examples/demo-release and seal it with a throwaway key.

Only the public key is kept (examples/keys/demo.pub). The private key is
discarded, so nobody, including the maintainers, can re-sign the demo: any
change to it must fail verification in CI.

    python examples/make_demo.py
"""

from __future__ import annotations

import json
import shutil
import struct
from pathlib import Path

from modelseal.manifest import MANIFEST_NAME, seal_directory, write_envelope
from modelseal.signing import generate_private_key, save_public_key

HERE = Path(__file__).resolve().parent
RELEASE = HERE / "demo-release"
PUBKEY = HERE / "keys" / "demo.pub"


def safetensors(tensors: dict[str, bytes]) -> bytes:
    header, offset = {}, 0
    for name, blob in tensors.items():
        header[name] = {"dtype": "U8", "shape": [len(blob)], "data_offsets": [offset, offset + len(blob)]}
        offset += len(blob)
    raw = json.dumps(header, separators=(",", ":")).encode()
    return struct.pack("<Q", len(raw)) + raw + b"".join(tensors.values())


def main() -> None:
    shutil.rmtree(RELEASE, ignore_errors=True)
    (RELEASE / "model").mkdir(parents=True)
    (RELEASE / "data").mkdir()
    # Written as bytes so line endings are identical on every OS.
    (RELEASE / "model" / "model.safetensors").write_bytes(safetensors({"embed": bytes(range(32)), "head": bytes(range(32, 48))}))
    (RELEASE / "model" / "config.json").write_bytes(b'{"hidden_size": 16, "vocab_size": 32}\n')
    (RELEASE / "data" / "eval.jsonl").write_bytes(
        b'{"question": "2+2", "answer": "4"}\n{"question": "capital of Brazil", "answer": "Brasilia"}\n'
    )

    key = generate_private_key()
    write_envelope(RELEASE / MANIFEST_NAME, seal_directory(RELEASE, key))
    PUBKEY.parent.mkdir(exist_ok=True)
    PUBKEY.unlink(missing_ok=True)
    save_public_key(key.public_key(), PUBKEY)
    print(f"sealed {RELEASE} with a throwaway key; public key at {PUBKEY}")


if __name__ == "__main__":
    main()
