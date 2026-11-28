"""TF-IDF RAG Retriever over the AegisAI-SOC cybersecurity knowledge base."""

import os
import re
from dataclasses import dataclass
from typing import List
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

KB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "kb"))


@dataclass
class RetrievedChunk:
    source: str
    section: str
    content: str
    score: float

    def to_citation(self) -> str:
        return f"[{self.source}#{self.section}]"


class SecurityKnowledgeBase:
    """Chunks Markdown files in kb/ by heading and retrieves top-k matches via TF-IDF."""

    def __init__(self, kb_dir: str = KB_DIR):
        self.kb_dir = kb_dir
        self.chunks: List[RetrievedChunk] = []
        self.vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
        self.matrix = None
        self._load_and_index()

    def _load_and_index(self) -> None:
        self.chunks = []
        if not os.path.isdir(self.kb_dir):
            return

        for fname in sorted(os.listdir(self.kb_dir)):
            if not fname.endswith(".md"):
                continue
            fpath = os.path.join(self.kb_dir, fname)
            with open(fpath, "r", encoding="utf-8") as f:
                text = f.read()

            sections = re.split(r"(?m)^##\s+", text)
            for idx, sec in enumerate(sections):
                sec = sec.strip()
                if not sec:
                    continue
                lines = sec.splitlines()
                title = lines[0].lstrip("#").strip() if idx > 0 else "Overview"
                body = "\n".join(lines[1:]).strip() if len(lines) > 1 else sec
                if body:
                    self.chunks.append(
                        RetrievedChunk(
                            source=fname,
                            section=title,
                            content=f"## {title}\n{body}",
                            score=0.0,
                        )
                    )

        if self.chunks:
            corpus = [c.content for c in self.chunks]
            self.matrix = self.vectorizer.fit_transform(corpus)

    def search(self, query: str, top_k: int = 3) -> List[RetrievedChunk]:
        if not self.chunks or self.matrix is None or not query.strip():
            return []
        q_vec = self.vectorizer.transform([query])
        sims = cosine_similarity(q_vec, self.matrix).flatten()
        ranked_indices = sims.argsort()[::-1][:top_k]
        results = []
        for idx in ranked_indices:
            score = float(sims[idx])
            if score > 0.01:
                c = self.chunks[idx]
                results.append(
                    RetrievedChunk(
                        source=c.source,
                        section=c.section,
                        content=c.content,
                        score=round(score, 4),
                    )
                )
        return results


_kb_instance: SecurityKnowledgeBase | None = None


def get_kb() -> SecurityKnowledgeBase:
    global _kb_instance
    if _kb_instance is None:
        _kb_instance = SecurityKnowledgeBase()
    return _kb_instance

