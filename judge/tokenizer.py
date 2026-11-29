"""Pure-Python port of the pinned MiniCheck (DeBERTa-v3) Unigram tokenizer.

Telegraph's node tokenises judge inputs itself with the tokenizer.json released in
telegraph-foundation (sha256 8bfb874b...). This module reproduces it without the
`tokenizers` package, and is checked against the kit's 3,040 conformance vectors
(see tests/test_tokenizer.py).
"""
from __future__ import annotations

import json
import math
import unicodedata
from functools import lru_cache

SPACE = "▁"


class PrecompiledCharsmap:
    """sentencepiece precompiled_charsmap: a darts-clone double-array trie of
    UTF-8 prefixes mapped to replacement strings (HF tokenizers `Precompiled`)."""

    def __init__(self, b64: str):
        import base64
        import struct
        raw = base64.b64decode(b64)
        size = struct.unpack("<I", raw[:4])[0]
        self.units = struct.unpack(f"<{size // 4}I", raw[4:4 + size])
        self.normalized = raw[4 + size:]

    @staticmethod
    def _offset(u):
        return (u >> 10) << ((u & (1 << 9)) >> 6)

    def _prefixes(self, key: bytes):
        units = self.units
        pos = 0
        u = units[pos]
        pos ^= self._offset(u)
        out = []
        for c in key:
            if c == 0:
                break
            pos ^= c
            u = units[pos]
            if (u & ((1 << 31) | 0xFF)) != c:
                return out
            pos ^= self._offset(u)
            if (u >> 8) & 1:
                out.append(units[pos] & ((1 << 31) - 1))
        return out

    def transform(self, chunk: str):
        res = self._prefixes(chunk.encode("utf-8"))
        if not res:
            return None
        i = res[0]
        j = self.normalized.index(b"\0", i)
        return self.normalized[i:j].decode("utf-8")

    def __call__(self, text: str) -> str:
        out = []
        for cluster in _graphemes(text):
            if len(cluster.encode("utf-8")) < 6:
                r = self.transform(cluster)
                if r is not None:
                    out.append(r)
                    continue
            for ch in cluster:
                r = self.transform(ch)
                out.append(ch if r is None else r)
        return "".join(out)


def _graphemes(text: str):
    """Approximate extended grapheme clusters: base char + combining marks,
    ZWJ sequences, variation selectors, emoji modifiers, regional-indicator pairs."""
    clusters: list[str] = []
    i, n = 0, len(text)
    while i < n:
        j = i + 1
        if text[i] == "\r" and j < n and text[j] == "\n":
            clusters.append("\r\n")
            i = j + 1
            continue
        if 0x1F1E6 <= ord(text[i]) <= 0x1F1FF and j < n and 0x1F1E6 <= ord(text[j]) <= 0x1F1FF:
            clusters.append(text[i:j + 1])
            i = j + 1
            continue
        while j < n:
            c = text[j]
            o = ord(c)
            if unicodedata.category(c) in ("Mn", "Me", "Mc") or 0xFE00 <= o <= 0xFE0F or 0x1F3FB <= o <= 0x1F3FF or 0xE0020 <= o <= 0xE007F:
                j += 1
            elif c == "‍" and j + 1 < n and unicodedata.category(text[i]) not in ("Zs", "Cc"):
                j += 2
            else:
                break
        clusters.append(text[i:j])
        i = j
    return clusters


class UnigramTokenizer:
    def __init__(self, path: str):
        t = json.load(open(path, encoding="utf-8"))
        self.charsmap = None
        for nz in t["normalizer"].get("normalizers", []):
            if nz["type"] == "Precompiled":
                self.charsmap = PrecompiledCharsmap(nz["precompiled_charsmap"])
        m = t["model"]
        self.vocab = {p: i for i, (p, _) in enumerate(m["vocab"])}
        self.scores = [s for _, s in m["vocab"]]
        self.unk_id = m.get("unk_id", 3)
        self.byte_fallback = bool(m.get("byte_fallback", False))
        self.max_piece = max(len(p) for p in self.vocab)
        self.min_score = min(self.scores)
        self.cls_id, self.sep_id = 1, 2
        self.max_len = (t.get("truncation") or {}).get("max_length", 512)

    # --- normalisation: Strip, then sentencepiece Precompiled charsmap -------
    def normalize(self, text: str) -> str:
        text = text.strip()
        return self.charsmap(text) if self.charsmap else text

    # --- Viterbi over one metaspace-split word --------------------------------
    @lru_cache(maxsize=200_000)
    def _encode_word(self, word: str) -> tuple[int, ...]:
        n = len(word)
        best = [(-math.inf, -1, -1)] * (n + 1)  # (score, start, id)
        best[0] = (0.0, -1, -1)
        unk_penalty = self.min_score - 10.0
        for end in range(1, n + 1):
            for start in range(max(0, end - self.max_piece), end):
                if best[start][0] == -math.inf:
                    continue
                piece = word[start:end]
                pid = self.vocab.get(piece)
                if pid is not None:
                    sc = best[start][0] + self.scores[pid]
                elif end - start == 1:
                    sc = best[start][0] + unk_penalty
                    pid = -2  # single unknown char
                else:
                    continue
                if sc > best[end][0]:
                    best[end] = (sc, start, pid)
        ids: list[int] = []
        pos = n
        while pos > 0:
            _, start, pid = best[pos]
            if pid == -2:
                ch = word[start:pos]
                if self.byte_fallback:
                    ids[:0] = [self.vocab.get(f"<0x{b:02X}>", self.unk_id) for b in ch.encode("utf-8")]
                else:
                    ids.insert(0, self.unk_id)
            else:
                ids.insert(0, pid)
            pos = start
        # merge consecutive unknowns like sentencepiece does
        merged: list[int] = []
        for i in ids:
            if i == self.unk_id and merged and merged[-1] == self.unk_id:
                continue
            merged.append(i)
        return tuple(merged)

    SPECIALS = {"[PAD]": 0, "[CLS]": 1, "[SEP]": 2, "[UNK]": 3, "[MASK]": 128000}

    def encode(self, text: str, add_special_tokens: bool = True, max_length: int | None = None) -> list[int]:
        ids: list[int] = []
        # added (special) tokens are matched in the raw text first
        import re
        for part in re.split(r"(\[PAD\]|\[CLS\]|\[SEP\]|\[UNK\]|\[MASK\])", text):
            if part in self.SPECIALS:
                ids.append(self.SPECIALS[part])
            elif part:
                ids.extend(self._encode_segment(part))
        if add_special_tokens:
            ids = [self.cls_id] + ids + [self.sep_id]
        max_length = max_length or self.max_len
        if len(ids) > max_length:  # right truncation, keep closing [SEP] (node rule)
            ids = ids[: max_length - 1] + [ids[-1]] if add_special_tokens else ids[:max_length]
        return ids

    def _encode_segment(self, text: str) -> list[int]:
        norm = self.normalize(text)
        norm = " ".join(norm.replace(SPACE, " ").split())
        ids: list[int] = []
        if norm:
            s = SPACE + norm.replace(" ", SPACE)
            # Metaspace split: each word starts with the replacement char
            words, cur = [], ""
            for ch in s:
                if ch == SPACE and cur:
                    words.append(cur)
                    cur = ch
                else:
                    cur += ch
            if cur:
                words.append(cur)
            for w in words:
                ids.extend(self._encode_word(w))
        return ids


def render_for_judgment(prompt: str, answer: str) -> str:
    """The node's RenderForJudgment template (telegraph-wasm-baseline train_adapter.py)."""
    return f"### Task:\n{prompt}\n\n### Answer:\n{answer}"
