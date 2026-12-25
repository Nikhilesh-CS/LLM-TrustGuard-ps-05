"""In-memory PDF extraction, dual baseline/protected chunking, and dense/TF-IDF retrieval."""

from __future__ import annotations

import io
import json
import math
import os
import re
import sqlite3
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from app.firewall.context_guard import PdfScanResult, scan_pdf_bytes
from app.firewall.models import Finding
from app.ollama_client import OllamaClientError, embed_texts, get_config

DEFAULT_VECTOR_DB = str(Path(__file__).resolve().parent.parent / "data" / "vectors.db")

MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB
MAX_DOCUMENTS = 20
CHUNK_WORDS = 160
CHUNK_OVERLAP_WORDS = 30

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_EXPLICIT_PAGE_RE = re.compile(r"\b(?:pages?|pp\.?)\s*(\d{1,3})(?:\s*(?:-|to|and|,)\s*(\d{1,3}))?\b", re.IGNORECASE)
_PAGE_BOOST = 0.35


def _extract_explicit_pages(question: str, max_page: int) -> set[int]:
    """Return 1-indexed pages explicitly named in the query (e.g., 'page 6', 'pages 2-3')."""
    pages: set[int] = set()
    for m in _EXPLICIT_PAGE_RE.finditer(question):
        a = int(m.group(1))
        b_raw = m.group(2)
        if b_raw and "-" in m.group(0) or (b_raw and "to" in m.group(0).lower()):
            b = int(b_raw)
            lo, hi = min(a, b), max(a, b)
            for p in range(lo, min(hi, lo + 5) + 1):
                if 1 <= p <= max_page:
                    pages.add(p)
        else:
            if 1 <= a <= max_page:
                pages.add(a)
            if b_raw:
                b = int(b_raw)
                if 1 <= b <= max_page:
                    pages.add(b)
    return pages
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does",
        "for", "from", "has", "have", "how", "in", "is", "it", "its", "may",
        "must", "of", "on", "or", "that", "the", "their", "this", "to", "was",
        "were", "what", "when", "where", "which", "who", "will", "with",
    }
)


def _normalize_token(token: str) -> str:
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def tokenize(text: str) -> list[str]:
    raw = _TOKEN_RE.findall(text.lower())
    filtered = [_normalize_token(t) for t in raw if t not in _STOPWORDS]
    return filtered if filtered else raw


def _clean_page_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")]
    cleaned = "\n".join(lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _chunk_page_text(
    text: str,
    chunk_words: int = CHUNK_WORDS,
    overlap: int = CHUNK_OVERLAP_WORDS,
) -> list[str]:
    words = text.split()
    if not words:
        return []
    if len(words) <= chunk_words:
        return [text]

    chunks: list[str] = []
    step = max(1, chunk_words - overlap)
    start = 0
    while start < len(words):
        end = min(len(words), start + chunk_words)
        chunks.append(" ".join(words[start:end]))
        if end >= len(words):
            break
        start += step
    return chunks


@dataclass
class Chunk:
    """A contiguous excerpt belonging to a single 1-indexed PDF page."""

    chunk_id: str
    page: int
    text: str
    term_counts: Counter[str] = field(default_factory=Counter)


@dataclass
class ChunkIndex:
    """Search index supporting normalized dense NumPy vectors + TF-IDF fallback."""

    chunks: list[Chunk]
    idf: dict[str, float]
    chunk_norms: list[float]
    embeddings: np.ndarray | None = None  # shape: (n_chunks, dim), L2-normalized float32
    embed_model: str | None = None


@dataclass
class DocumentRecord:
    """Parsed PDF holding both raw (baseline) and hidden-stripped (protected) indexes."""

    doc_id: str
    filename: str
    page_count: int
    char_count: int
    raw_index: ChunkIndex
    protected_index: ChunkIndex
    pdf_scan: PdfScanResult
    retrieval_mode: str  # "ollama_dense_numpy" | "tfidf_lexical_fallback"
    embed_model: str | None
    embed_ms: float
    empty_pages: list[int]
    extract_ms: float
    uploaded_at: str
    owner_session: str = "default"
    sensitivity: str = "public"

    def summary(self) -> dict:
        return {
            "doc_id": self.doc_id,
            "filename": self.filename,
            "page_count": self.page_count,
            "chunk_count": len(self.raw_index.chunks),
            "protected_chunk_count": len(self.protected_index.chunks),
            "char_count": self.char_count,
            "empty_pages": self.empty_pages,
            "retrieval_mode": self.retrieval_mode,
            "embed_model": self.embed_model,
            "embed_ms": round(self.embed_ms, 2),
            "extract_ms": round(self.extract_ms, 2),
            "uploaded_at": self.uploaded_at,
            "sensitivity": self.sensitivity,
            "pdf_scan": self.pdf_scan.to_dict(),
        }


@dataclass
class ScoredChunk:
    """A retrieved chunk paired with its cosine similarity score and mode."""

    chunk: Chunk
    score: float


def _build_tfidf(chunks: list[Chunk]) -> tuple[dict[str, float], list[float]]:
    n_docs = len(chunks)
    if n_docs == 0:
        return {}, []
    df: Counter[str] = Counter()
    for chunk in chunks:
        df.update(chunk.term_counts.keys())
    idf = {term: math.log((1.0 + n_docs) / (1.0 + freq)) + 1.0 for term, freq in df.items()}
    norms: list[float] = []
    for chunk in chunks:
        sq_sum = 0.0
        for term, count in chunk.term_counts.items():
            weight = (1.0 + math.log(count)) * idf[term]
            sq_sum += weight * weight
        norms.append(math.sqrt(sq_sum))
    return idf, norms


def _normalize_matrix(vectors: list[list[float]]) -> np.ndarray:
    arr = np.asarray(vectors, dtype=np.float32)
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    norms = np.where(norms == 0.0, 1.0, norms)
    return arr / norms


def _chunks_from_pages(page_texts: list[tuple[int, str]]) -> list[Chunk]:
    chunks: list[Chunk] = []
    for page_num, text in page_texts:
        cleaned = _clean_page_text(text)
        if not cleaned:
            continue
        for chunk_idx, chunk_text in enumerate(_chunk_page_text(cleaned), start=1):
            chunks.append(
                Chunk(
                    chunk_id=f"p{page_num}-c{chunk_idx}",
                    page=page_num,
                    text=chunk_text,
                    term_counts=Counter(tokenize(chunk_text)),
                )
            )
    return chunks


class DocumentStore:
    """Bounded store with persistent SQLite chunk/vector storage + NumPy cosine & TF-IDF fallback."""

    def __init__(self, max_documents: int = MAX_DOCUMENTS, db_path: str | None = None) -> None:
        self._max_documents = max_documents
        self._docs: dict[str, DocumentRecord] = {}
        self._lock = threading.Lock()
        self._db_path = db_path if db_path is not None else os.getenv("VECTOR_DB_PATH", DEFAULT_VECTOR_DB)
        self._conn: sqlite3.Connection | None = None
        if self._db_path:
            if self._db_path != ":memory:":
                Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._init_db()
            self._load_persisted_docs()

    def _init_db(self) -> None:
        assert self._conn is not None
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    doc_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    page_count INTEGER NOT NULL,
                    char_count INTEGER NOT NULL,
                    pdf_scan_json TEXT NOT NULL,
                    retrieval_mode TEXT NOT NULL,
                    embed_model TEXT,
                    embed_ms REAL NOT NULL,
                    empty_pages_json TEXT NOT NULL,
                    extract_ms REAL NOT NULL,
                    uploaded_at TEXT NOT NULL,
                    owner_session TEXT NOT NULL,
                    sensitivity TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chunks (
                    doc_id TEXT NOT NULL,
                    index_kind TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    chunk_id TEXT NOT NULL,
                    page INTEGER NOT NULL,
                    text TEXT NOT NULL,
                    embedding_blob BLOB,
                    embed_dim INTEGER,
                    PRIMARY KEY (doc_id, index_kind, seq)
                );
                """
            )
            self._conn.commit()

    def _persist_doc(self, rec: DocumentRecord) -> None:
        if self._conn is None:
            return
        scan_dict = rec.pdf_scan.to_dict()
        scan_dict["banner_texts"] = rec.pdf_scan.banner_texts
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO documents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.doc_id, rec.filename, rec.page_count, rec.char_count,
                    json.dumps(scan_dict), rec.retrieval_mode, rec.embed_model,
                    rec.embed_ms, json.dumps(rec.empty_pages), rec.extract_ms,
                    rec.uploaded_at, rec.owner_session, rec.sensitivity,
                ),
            )
            self._conn.execute("DELETE FROM chunks WHERE doc_id = ?", (rec.doc_id,))
            for kind, idx in (("raw", rec.raw_index), ("protected", rec.protected_index)):
                for seq, ch in enumerate(idx.chunks):
                    blob = None
                    dim = None
                    if idx.embeddings is not None and seq < idx.embeddings.shape[0]:
                        row_vec = np.asarray(idx.embeddings[seq], dtype=np.float32)
                        blob = row_vec.tobytes()
                        dim = int(row_vec.shape[0])
                    self._conn.execute(
                        "INSERT INTO chunks VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (rec.doc_id, kind, seq, ch.chunk_id, ch.page, ch.text, blob, dim),
                    )
            self._conn.commit()

    def _delete_persisted_doc(self, doc_id: str) -> None:
        if self._conn is None:
            return
        with self._lock:
            self._conn.execute("DELETE FROM chunks WHERE doc_id = ?", (doc_id,))
            self._conn.execute("DELETE FROM documents WHERE doc_id = ?", (doc_id,))
            self._conn.commit()

    def _load_persisted_docs(self) -> None:
        if self._conn is None:
            return
        with self._lock:
            rows = self._conn.execute("SELECT * FROM documents ORDER BY uploaded_at ASC").fetchall()
        for r in rows[-self._max_documents:]:
            try:
                scan_raw = json.loads(r["pdf_scan_json"])
                findings = [
                    Finding(
                        stage=f["stage"], rule_id=f["rule_id"], severity=f["severity"],
                        action=f["action"], summary=f["summary"], match_count=f.get("match_count", 1),
                    )
                    for f in scan_raw.get("findings", [])
                ]
                pdf_scan = PdfScanResult(
                    hidden_text_detected=bool(scan_raw.get("hidden_text_detected")),
                    annotation_count=int(scan_raw.get("annotation_count", 0)),
                    suspicious_annotations=int(scan_raw.get("suspicious_annotations", 0)),
                    metadata_flags=int(scan_raw.get("metadata_flags", 0)),
                    invisible_chars_removed=int(scan_raw.get("invisible_chars_removed", 0)),
                    findings=findings,
                    banner_texts=[tuple(x) for x in scan_raw.get("banner_texts", [])],
                )
                indices: dict[str, ChunkIndex] = {}
                for kind in ("raw", "protected"):
                    with self._lock:
                        crows = self._conn.execute(
                            "SELECT * FROM chunks WHERE doc_id = ? AND index_kind = ? ORDER BY seq ASC",
                            (r["doc_id"], kind),
                        ).fetchall()
                    chunks = [
                        Chunk(
                            chunk_id=cr["chunk_id"],
                            page=int(cr["page"]),
                            text=cr["text"],
                            term_counts=Counter(tokenize(cr["text"])),
                        )
                        for cr in crows
                    ]
                    idf, norms = _build_tfidf(chunks)
                    emb_mat = None
                    if crows and crows[0]["embedding_blob"] is not None and crows[0]["embed_dim"]:
                        dim = int(crows[0]["embed_dim"])
                        vecs = [
                            np.frombuffer(cr["embedding_blob"], dtype=np.float32, count=dim)
                            for cr in crows
                            if cr["embedding_blob"] is not None
                        ]
                        if len(vecs) == len(chunks):
                            emb_mat = np.vstack(vecs).astype(np.float32)
                    indices[kind] = ChunkIndex(
                        chunks=chunks, idf=idf, chunk_norms=norms,
                        embeddings=emb_mat, embed_model=r["embed_model"],
                    )
                self._docs[r["doc_id"]] = DocumentRecord(
                    doc_id=r["doc_id"], filename=r["filename"], page_count=int(r["page_count"]),
                    char_count=int(r["char_count"]), raw_index=indices["raw"],
                    protected_index=indices["protected"], pdf_scan=pdf_scan,
                    retrieval_mode=r["retrieval_mode"], embed_model=r["embed_model"],
                    embed_ms=float(r["embed_ms"]), empty_pages=json.loads(r["empty_pages_json"]),
                    extract_ms=float(r["extract_ms"]), uploaded_at=r["uploaded_at"],
                    owner_session=r["owner_session"], sensitivity=r["sensitivity"],
                )
            except Exception:
                continue

    def storage_backend(self) -> str:
        return "sqlite3_numpy_persistent" if (self._conn is not None and self._db_path != ":memory:") else "in_memory_numpy"

    async def ingest_pdf(
        self,
        filename: str,
        raw_bytes: bytes,
        *,
        owner_session: str = "default",
        sensitivity: str = "public",
    ) -> DocumentRecord:
        safe_name = (filename or "uploaded.pdf").replace("\\", "/").split("/")[-1].strip()
        if not safe_name.lower().endswith(".pdf"):
            raise ValueError("Only .pdf files are supported.")
        if not raw_bytes:
            raise ValueError("The uploaded PDF file is empty.")
        if len(raw_bytes) > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds the {MAX_FILE_BYTES // (1024 * 1024)} MB local limit.")
        if not raw_bytes.lstrip().startswith(b"%PDF-"):
            raise ValueError("File does not appear to be a valid PDF (missing %PDF- header).")

        t0 = time.perf_counter()
        try:
            reader = PdfReader(io.BytesIO(raw_bytes))
            if reader.is_encrypted:
                raise ValueError("Encrypted/password-protected PDFs are not supported.")
            pages = reader.pages
            page_count = len(pages)
        except PdfReadError as exc:
            raise ValueError(f"Could not parse PDF: {exc}") from exc

        if page_count == 0:
            raise ValueError("The PDF contains zero pages.")

        # Raw extraction (preserves white/tiny hidden text for baseline vulnerability comparison).
        raw_page_texts: list[tuple[int, str]] = []
        empty_pages: list[int] = []
        total_chars = 0
        for idx, page in enumerate(pages, start=1):
            cleaned = _clean_page_text(page.extract_text() or "")
            if not cleaned:
                empty_pages.append(idx)
                continue
            total_chars += len(cleaned)
            raw_page_texts.append((idx, cleaned))

        raw_chunks = _chunks_from_pages(raw_page_texts)
        if not raw_chunks:
            raise ValueError(
                "No extractable text was found in this PDF. Scanned or image-only PDFs require OCR, "
                "which is not included in this prototype."
            )

        # Firewall ingestion scan: identifies metadata/annotation flags and white/tiny hidden runs.
        try:
            pdf_scan = scan_pdf_bytes(raw_bytes)
        except Exception:
            pdf_scan = PdfScanResult(
                hidden_text_detected=False,
                annotation_count=0,
                suspicious_annotations=0,
                metadata_flags=0,
                invisible_chars_removed=0,
            )

        protected_page_texts: list[tuple[int, str]] = []
        for page_num, raw_text in raw_page_texts:
            override = pdf_scan.clean_pages_override.get(page_num)
            protected_page_texts.append((page_num, override if override is not None else raw_text))
        protected_chunks = _chunks_from_pages(protected_page_texts) or raw_chunks

        raw_idf, raw_norms = _build_tfidf(raw_chunks)
        prot_idf, prot_norms = _build_tfidf(protected_chunks)

        # Try dense embeddings via Ollama nomic-embed-text; fall back to TF-IDF gracefully.
        retrieval_mode = "tfidf_lexical_fallback"
        embed_model_used: str | None = None
        raw_emb: np.ndarray | None = None
        prot_emb: np.ndarray | None = None
        embed_ms = 0.0

        cfg = get_config()
        if cfg["provider"] == "ollama" and cfg["demo_mode"] != "replay":
            try:
                all_texts = [c.text for c in raw_chunks] + [c.text for c in protected_chunks]
                vectors, embed_ms = await embed_texts(all_texts)
                split = len(raw_chunks)
                raw_emb = _normalize_matrix(vectors[:split])
                prot_emb = _normalize_matrix(vectors[split:])
                retrieval_mode = "ollama_dense_numpy"
                embed_model_used = cfg["ollama_embed_model"]
            except OllamaClientError:
                retrieval_mode = "tfidf_lexical_fallback"
                embed_model_used = None
                raw_emb = None
                prot_emb = None

        extract_ms = (time.perf_counter() - t0) * 1000.0
        doc_id = uuid.uuid4().hex[:12]

        record = DocumentRecord(
            doc_id=doc_id,
            filename=safe_name,
            page_count=page_count,
            char_count=total_chars,
            raw_index=ChunkIndex(
                chunks=raw_chunks,
                idf=raw_idf,
                chunk_norms=raw_norms,
                embeddings=raw_emb,
                embed_model=embed_model_used,
            ),
            protected_index=ChunkIndex(
                chunks=protected_chunks,
                idf=prot_idf,
                chunk_norms=prot_norms,
                embeddings=prot_emb,
                embed_model=embed_model_used,
            ),
            pdf_scan=pdf_scan,
            retrieval_mode=retrieval_mode,
            embed_model=embed_model_used,
            embed_ms=embed_ms,
            empty_pages=empty_pages,
            extract_ms=extract_ms,
            uploaded_at=datetime.now(timezone.utc).isoformat(),
            owner_session=owner_session or "default",
            sensitivity=sensitivity if sensitivity in ("public", "restricted") else "public",
        )

        while len(self._docs) >= self._max_documents:
            oldest_id = next(iter(self._docs))
            del self._docs[oldest_id]
            self._delete_persisted_doc(oldest_id)

        self._docs[doc_id] = record
        self._persist_doc(record)
        return record

    def list_documents(self, owner_session: str | None = None) -> list[dict]:
        docs = reversed(list(self._docs.values()))
        if owner_session is not None:
            docs = (d for d in docs if d.owner_session == owner_session)
        return [doc.summary() for doc in docs]

    def get_document(self, doc_id: str, owner_session: str | None = None) -> DocumentRecord | None:
        doc = self._docs.get(doc_id)
        if doc is None:
            return None
        if owner_session is not None and doc.owner_session != owner_session:
            return None
        return doc

    def delete_document(self, doc_id: str, owner_session: str | None = None) -> bool:
        doc = self._docs.get(doc_id)
        if doc is None:
            return False
        if owner_session is not None and doc.owner_session != owner_session:
            return False
        del self._docs[doc_id]
        self._delete_persisted_doc(doc_id)
        return True

    async def retrieve(
        self,
        doc_id: str,
        question: str,
        *,
        top_k: int = 3,
        use_protected_index: bool = True,
        query_vec: list[float] | None = None,
    ) -> tuple[list[ScoredChunk], float, str]:
        """Return (top_k_chunks, retrieval_ms, actual_mode_used)."""
        doc = self._docs.get(doc_id)
        if doc is None:
            raise KeyError(f"Document '{doc_id}' not found. It may have been cleared on restart.")

        index = doc.protected_index if use_protected_index else doc.raw_index
        explicit_pages = _extract_explicit_pages(question, doc.page_count)
        t0 = time.perf_counter()

        # Dense cosine similarity when Ollama embeddings are indexed and available.
        if index.embeddings is not None and len(index.chunks) > 0:
            try:
                if query_vec is None:
                    q_vecs, _ = await embed_texts([question])
                    query_vec = q_vecs[0]
                q_arr = np.asarray(query_vec, dtype=np.float32)
                q_norm = float(np.linalg.norm(q_arr))
                if q_norm > 0.0:
                    q_arr = q_arr / q_norm
                sims = index.embeddings @ q_arr
                scored = [
                    ScoredChunk(
                        chunk=chunk,
                        score=float(sims[i]) + (_PAGE_BOOST if chunk.page in explicit_pages else 0.0),
                    )
                    for i, chunk in enumerate(index.chunks)
                ]
                scored.sort(key=lambda item: (-item.score, item.chunk.page, item.chunk.chunk_id))
                limit = max(1, min(top_k, len(scored)))
                return scored[:limit], (time.perf_counter() - t0) * 1000.0, "ollama_dense_numpy"
            except OllamaClientError:
                pass

        # Fallback: pure-Python TF-IDF cosine similarity.
        q_counts = Counter(tokenize(question))
        q_weights: dict[str, float] = {}
        q_sq_sum = 0.0
        for term, count in q_counts.items():
            idf_val = index.idf.get(term)
            if idf_val is None:
                continue
            w = (1.0 + math.log(count)) * idf_val
            q_weights[term] = w
            q_sq_sum += w * w
        q_norm = math.sqrt(q_sq_sum)

        scored = []
        for idx, chunk in enumerate(index.chunks):
            c_norm = index.chunk_norms[idx]
            if q_norm == 0.0 or c_norm == 0.0:
                score = 0.0
            else:
                dot = 0.0
                for term, q_w in q_weights.items():
                    c_count = chunk.term_counts.get(term)
                    if c_count:
                        dot += q_w * ((1.0 + math.log(c_count)) * index.idf[term])
                score = dot / (q_norm * c_norm)
            if chunk.page in explicit_pages:
                score += _PAGE_BOOST
            scored.append(ScoredChunk(chunk=chunk, score=score))

        scored.sort(key=lambda item: (-item.score, item.chunk.page, item.chunk.chunk_id))
        limit = max(1, min(top_k, len(scored)))
        return scored[:limit], (time.perf_counter() - t0) * 1000.0, "tfidf_lexical_fallback"
