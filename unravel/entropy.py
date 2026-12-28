"""Shannon entropy measurement, per file and per chunk.

Entropy is measured in bits per byte, from 0.0 (every byte identical,
e.g. padding) to 8.0 (perfectly uniform, like encrypted or compressed
data). In static analysis a section or file with entropy above roughly
7.2 is a strong indicator of packing, encryption or compression,
while ordinary code and text sit much lower. It is a heuristic, not a
verdict: installers and media files are legitimately high-entropy.
"""

import math
from collections import Counter

DEFAULT_CHUNK_SIZE = 4096


def shannon_entropy(data):
    """Return the Shannon entropy of *data* in bits per byte (0-8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def verdict_for(entropy):
    """Plain-language reading of an entropy value.

    Returns ``(verdict, packed_likelihood)`` where the likelihood is
    "low", "moderate" or "high".
    """
    if entropy < 1.0:
        return ("very low - mostly padding or repeated bytes", "low")
    if entropy < 4.5:
        return ("low - structured data or plain text", "low")
    if entropy < 6.5:
        return ("moderate - typical of code and mixed data", "low")
    if entropy < 7.2:
        return ("high - compressed or dense data", "moderate")
    return ("very high - likely packed, encrypted or compressed", "high")


def analyze(data, chunk_size=DEFAULT_CHUNK_SIZE):
    """Entropy of the whole file plus a per-chunk breakdown.

    The chunk view shows *where* the high-entropy regions are, which
    is often more useful than the single overall number.
    """
    if chunk_size < 1:
        raise ValueError("chunk_size must be at least 1")
    overall = shannon_entropy(data)
    verdict, likelihood = verdict_for(overall)
    chunks = []
    for offset in range(0, len(data), chunk_size):
        piece = data[offset:offset + chunk_size]
        chunks.append({
            "offset": offset,
            "size": len(piece),
            "entropy": round(shannon_entropy(piece), 4),
        })
    return {
        "size": len(data),
        "entropy": round(overall, 4),
        "verdict": verdict,
        "packed_likelihood": likelihood,
        "chunk_size": chunk_size,
        "chunks": chunks,
    }
