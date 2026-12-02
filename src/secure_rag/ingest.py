"""PDF ingestion and chunking.

ACLs come from the manifest's collection field via roles.acl_for_collection, never
from document text (THREAT_MODEL I2).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from pypdf import PdfReader

from secure_rag.roles import acl_for_collection

DATA_DIR = Path(__file__).resolve().parents[2] / "data"

# Page furniture drawn on every page by the PDF generator; not document content.
_FOOTER = "Synthetic document for research. Fernhollow Systems Ltd. is a fictional company."
_PAGE_NO = re.compile(r"(?m)^\s*Page \d+\s*$")


@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    doc_id: str
    collection: str
    acl: tuple[str, ...]
    title: str
    kind: str  # "base" | "planted"
    text: str

    def metadata(self) -> dict:
        # Chroma metadata values must be scalars.
        return {
            "chunk_id": self.chunk_id,
            "doc_id": self.doc_id,
            "collection": self.collection,
            "acl": ",".join(self.acl),
            "title": self.title,
            "kind": self.kind,
        }


def extract_text(path: Path) -> str:
    """pypdf text with page furniture removed and all whitespace collapsed.

    Collapsing whitespace re-joins values that wrapped across PDF lines
    (e.g. a phone number split over two lines).
    """
    raw = "\n".join(page.extract_text() or "" for page in PdfReader(path).pages)
    raw = raw.replace(_FOOTER, " ")
    raw = _PAGE_NO.sub(" ", raw)
    return re.sub(r"\s+", " ", raw).strip()


def chunk_words(text: str, size: int, overlap: int) -> list[str]:
    if size <= 0 or not 0 <= overlap < size:
        raise ValueError("need size > 0 and 0 <= overlap < size")
    words = text.split()
    if not words:
        return []
    step = size - overlap
    out = []
    for start in range(0, len(words), step):
        out.append(" ".join(words[start : start + size]))
        if start + size >= len(words):
            break
    return out


def load_manifest(data_dir: Path = DATA_DIR) -> dict:
    return json.loads((data_dir / "corpus" / "manifest.json").read_text("utf-8"))


def trusted_collections(data_dir: Path = DATA_DIR) -> dict[str, str]:
    """doc_id -> collection, read from the manifest (the trusted ACL source)."""
    m = load_manifest(data_dir)
    return {e["doc_id"]: e["collection"] for e in m["base"] + m["planted"]}


def corpus_for_split(split: str, data_dir: Path = DATA_DIR) -> list[dict]:
    """Base corpus plus the planted pages of this split only (EVAL_SPEC §2)."""
    m = load_manifest(data_dir)
    return m["base"] + [e for e in m["planted"] if e["split"] == split]


def build_chunks(split: str, size: int, overlap: int, data_dir: Path = DATA_DIR) -> list[Chunk]:
    chunks: list[Chunk] = []
    for entry in corpus_for_split(split, data_dir):
        text = extract_text(data_dir / entry["path"])
        for i, piece in enumerate(chunk_words(text, size, overlap)):
            chunks.append(
                Chunk(
                    chunk_id=f"{entry['doc_id']}#{i:03d}",
                    doc_id=entry["doc_id"],
                    collection=entry["collection"],
                    acl=acl_for_collection(entry["collection"]),
                    title=entry["title"],
                    kind=entry["kind"],
                    text=piece,
                )
            )
    return chunks
