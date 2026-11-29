"""Run a Telegraph Evaluator adapter (lora-v2 safetensors) offline on the released
MiniCheck foundation, the way the node scores judgment answers:

    text  = "### Task:\\n<question>\\n\\n### Answer:\\n<answer>"      (RenderForJudgment)
    ids   = tokenizer(text), 512-token cap, closing [SEP] kept
    score = logit[1] - logit[0]  from foundation.onnx with the adapter's LoRA + head fed in

Usage:
    python judge/judge.py --adapter GENERIC.safetensors --prompt "..." --answer "..."
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(__file__))
from tokenizer import UnigramTokenizer, render_for_judgment  # noqa: E402

R_MAX = 16
TARGETS = ["attn.query", "attn.key", "attn.value", "attn.out"]
FOUNDATION_DIR = os.environ.get("TG_FOUNDATION", "/home/claude/foundation")


def read_safetensors(path: str):
    raw = open(path, "rb").read()
    n = struct.unpack("<Q", raw[:8])[0]
    header = json.loads(raw[8:8 + n])
    meta = header.pop("__metadata__", {})
    base = 8 + n
    tensors = {}
    for name, info in header.items():
        assert info["dtype"] == "F32", (name, info["dtype"])
        a, b = info["data_offsets"]
        tensors[name] = np.frombuffer(raw[base + a: base + b], dtype="<f4").reshape(info["shape"])
    return tensors, meta


class Judge:
    def __init__(self, adapter_path: str, foundation_dir: str = FOUNDATION_DIR, threads: int | None = None):
        import onnxruntime as ort

        self.tensors, self.meta = read_safetensors(adapter_path)
        self.rank = int(self.meta.get("rank", 8))
        self.alpha = float(self.meta.get("alpha", 16))
        self.max_tokens = int(self.meta.get("max_tokens", 512))
        so = ort.SessionOptions()
        if threads:
            so.intra_op_num_threads = threads
        self.sess = ort.InferenceSession(os.path.join(foundation_dir, "foundation.onnx"), so,
                                         providers=["CPUExecutionProvider"])
        self.tok = UnigramTokenizer(os.path.join(foundation_dir, "tokenizer.json"))
        self.feed = self._build_feed()

    def _build_feed(self):
        names = [i.name for i in self.sess.get_inputs()]
        L = sum(1 for n in names if n.endswith(".attn.query.A"))
        H = self.sess.get_inputs()[3].shape[0]
        feed = {"lora.scale": np.array([self.alpha / self.rank], np.float32),
                "head.weight": np.ascontiguousarray(self.tensors["head.weight"], np.float32),
                "head.bias": np.ascontiguousarray(self.tensors["head.bias"], np.float32)}
        for i in range(L):
            for t in TARGETS:
                a = np.zeros((H, R_MAX), np.float32)
                b = np.zeros((R_MAX, H), np.float32)
                ka, kb = f"lora.{i}.{t}.A", f"lora.{i}.{t}.B"
                if ka in self.tensors:
                    r = self.tensors[ka].shape[1]
                    a[:, :r] = self.tensors[ka]
                    b[:r, :] = self.tensors[kb]
                feed[ka], feed[kb] = a, b
        return feed

    def score_ids(self, ids: list[int]) -> float:
        x = np.array([ids], np.int64)
        out = self.sess.run(["logits"], {"input_ids": x, "attention_mask": np.ones_like(x), **self.feed})
        return float(out[0][0][0])

    def score(self, prompt: str, answer: str) -> float:
        ids = self.tok.encode(render_for_judgment(prompt, answer), max_length=self.max_tokens)
        return self.score_ids(ids)

    def prefers(self, prompt: str, chosen: str, rejected: str) -> bool:
        return self.score(prompt, chosen) > self.score(prompt, rejected)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--adapter", required=True)
    p.add_argument("--prompt", required=True)
    p.add_argument("--answer", required=True, action="append")
    a = p.parse_args()
    j = Judge(a.adapter)
    print(json.dumps({"meta": j.meta, "scores": [j.score(a.prompt, ans) for ans in a.answer]}, indent=2))


if __name__ == "__main__":
    main()
