"""Optional, CPU-only English embeddings for the CCOPS simulator."""
import hashlib
import shutil
import tempfile
from pathlib import Path
from urllib.request import urlopen

REVISION = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
BASE = f"https://huggingface.co/BAAI/bge-small-en-v1.5/resolve/{REVISION}"
FILES = {
    "onnx/model.onnx": "828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35",
    "tokenizer.json": "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66",
}


def verified(path: Path, digest: str) -> bool:
    if not path.is_file():
        return False
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == digest


def assets(directory: Path, *, fetch: bool = False) -> dict[str, Path]:
    paths = {}
    for remote, digest in FILES.items():
        path = directory / Path(remote).name
        if not verified(path, digest):
            if not fetch:
                raise ValueError(f"Missing or invalid {path}. Run the fetch subcommand.")
            directory.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                staged = Path(tmp) / path.name
                with urlopen(f"{BASE}/{remote}", timeout=90) as src, staged.open("wb") as dest:
                    shutil.copyfileobj(src, dest)
                if not verified(staged, digest):
                    raise ValueError(f"SHA-256 mismatch for {remote}")
                staged.replace(path)
        paths[path.name] = path
    return paths


class Encoder:
    def __init__(self, directory: Path):
        files = assets(directory)
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.np = np
        self.tokenizer = Tokenizer.from_file(str(files["tokenizer.json"]))
        self.tokenizer.enable_padding()
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        options.enable_cpu_mem_arena = False
        options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
        self.model = ort.InferenceSession(
            str(files["model.onnx"]), options, providers=["CPUExecutionProvider"]
        )

    def embed(self, texts):
        np = self.np
        parts = self.tokenizer.encode_batch(texts)
        fields = {"input_ids": "ids", "attention_mask": "attention_mask", "token_type_ids": "type_ids"}
        inputs = {
            item.name: np.asarray([getattr(p, fields[item.name]) for p in parts], dtype=np.int64)
            for item in self.model.get_inputs()
        }
        # BGE uses the normalized first token of each sequence.
        vectors = self.model.run(None, inputs)[0][:, 0, :]
        return vectors / np.linalg.norm(vectors, axis=1, keepdims=True)

    def ranker(self, descriptions):
        labels = [key for key, phrases in descriptions.items() for _ in phrases]
        texts = [phrase for phrases in descriptions.values() for phrase in phrases]
        bank = self.np.concatenate([self.embed(texts[i:i + 8]) for i in range(0, len(texts), 8)])

        def rank(text):
            scores = bank @ self.embed([text])[0]
            best = {}
            for key, score in zip(labels, scores):
                best[key] = max(best.get(key, -1), float(score))
            return sorted(((score, key) for key, score in best.items()), reverse=True)

        return rank
