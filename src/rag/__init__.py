"""Engagement Intel RAG — retrieval-grounded chat over all of an engagement's
gathered intelligence (OSINT findings, executed commands, curated findings, parser
uploads, raw files).

Slice 1 (this): the Chunk model + ingestion from every source. Embeddings, the
vector store, auto-index triggers, and the analyst answer path come in later slices.
"""
from src.rag.ingest import Chunk, ingest_engagement
from src.rag.store import Retrieved, index_engagement, index_size, retrieve

__all__ = [
    "Chunk", "ingest_engagement",
    "Retrieved", "index_engagement", "retrieve", "index_size",
]
