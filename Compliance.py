"""
Compliance Dashboard
====================

This module implements a FastAPI-powered compliance dashboard tailored for
monitoring RBI regulations and NBFC policy PDFs. It supports:

* Continuous directory scanning for new PDF files.
* Manual PDF uploads via the dashboard.
* Automated summary generation, reviewer feedback loops, and stakeholder notifications.
* Gap assessment tracking and actionable checklists (with sample implementations).
* Basic Q&A over the ingested guidelines that cite the exact PDF source.

Toqan is used for summarisation, gap analysis, checklist authoring, and Q&A.
Provide a valid `TOQAN_API_KEY` to enable live calls; otherwise deterministic
offline fallbacks are used. Run the dashboard with:

    uvicorn Compliance:app --reload
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import smtplib
import sqlite3
import textwrap
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import requests
from fastapi import (
    FastAPI,
    File,
    Form,
    HTTPException,
    UploadFile,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.status import HTTP_303_SEE_OTHER

try:  # Optional dependency for PDF parsing.
    from pypdf import PdfReader
except Exception:  # pragma: no cover - gracefully degrade if missing.
    PdfReader = None  # type: ignore


# --------------------------------------------------------------------------- #
# Configuration & Settings
# --------------------------------------------------------------------------- #


def _split_csv_env(value: str) -> List[str]:
    """Helper to normalise comma separated env vars."""

    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(slots=True)
class DashboardSettings:
    """Runtime configuration sourced from environment variables with defaults."""

    database_path: Path = Path(os.getenv("COMPLIANCE_DB_PATH", "compliance.db"))
    upload_dir: Path = Path(os.getenv("COMPLIANCE_UPLOAD_DIR", "uploaded_pdfs"))
    watch_directories: List[Path] = field(
        default_factory=lambda: [
            Path(p.strip())
            for p in _split_csv_env(
                os.getenv("COMPLIANCE_WATCH_DIRS", "rbi_regulations,nbfc_policies")
            )
            if p.strip()
        ]
    )
    scan_interval_seconds: int = int(os.getenv("COMPLIANCE_SCAN_INTERVAL", "60"))
    default_reviewer_email: str = os.getenv("DEFAULT_REVIEWER_EMAIL", "")
    default_stakeholders: List[str] = field(
        default_factory=lambda: _split_csv_env(os.getenv("STAKEHOLDER_EMAILS", ""))
    )
    toqan_api_key: Optional[str] = os.getenv("TOQAN_API_KEY")
    toqan_model: str = os.getenv("TOQAN_MODEL", "toqan-compliance-turbo")
    smtp_host: Optional[str] = os.getenv("SMTP_HOST")
    smtp_port: int = int(os.getenv("SMTP_PORT", "587"))
    smtp_username: Optional[str] = os.getenv("SMTP_USERNAME")
    smtp_password: Optional[str] = os.getenv("SMTP_PASSWORD")
    smtp_sender: str = os.getenv("SMTP_SENDER", "compliance-dashboard@example.com")

    def ensure_directories(self) -> None:
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        for directory in self.watch_directories:
            directory.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------------------------------- #
# Database Layer
# --------------------------------------------------------------------------- #


class ComplianceRepository:
    """Thin wrapper over sqlite3 with helper methods for dashboard entities."""

    def __init__(self, db_path: Path):
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()

    # -- schema -----------------------------------------------------------------
    def _init_schema(self) -> None:
        schema = """
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            path TEXT NOT NULL,
            doc_type TEXT,
            source TEXT NOT NULL,
            reviewer_email TEXT,
            stakeholder_emails TEXT,
            sha256 TEXT UNIQUE,
            summary TEXT,
            summary_status TEXT DEFAULT 'queued',
            summary_version INTEGER DEFAULT 0,
            gap_analysis TEXT,
            checklist_overview TEXT,
            last_review_status TEXT DEFAULT 'pending',
            is_approved INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            reviewer_email TEXT NOT NULL,
            feedback TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(document_id) REFERENCES documents(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS gap_assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            control_area TEXT,
            current_state TEXT,
            identified_gap TEXT,
            recommended_action TEXT,
            owner_role TEXT,
            target_date TEXT,
            status TEXT DEFAULT 'pending',
            notes TEXT,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(document_id) REFERENCES documents(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS document_checklists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            item_code TEXT,
            title TEXT,
            description TEXT,
            sample_response TEXT,
            stakeholder TEXT,
            response TEXT,
            status TEXT DEFAULT 'open',
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(document_id) REFERENCES documents(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS document_chunks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_id INTEGER NOT NULL,
            chunk_index INTEGER NOT NULL,
            content TEXT NOT NULL,
            checksum TEXT,
            FOREIGN KEY(document_id) REFERENCES documents(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS qa_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question TEXT NOT NULL,
            answer TEXT NOT NULL,
            citation_path TEXT,
            citation_excerpt TEXT,
            document_id INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """
        with self._conn:
            self._conn.executescript(schema)

    # -- helpers ----------------------------------------------------------------
    def _execute(self, query: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(query, params)
            self._conn.commit()
        return cur

    def _fetchall(self, query: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
        cur = self._conn.execute(query, params)
        return cur.fetchall()

    def _fetchone(self, query: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        cur = self._conn.execute(query, params)
        return cur.fetchone()

    # -- document operations -----------------------------------------------------
    def document_by_hash(self, sha256: str) -> Optional[sqlite3.Row]:
        return self._fetchone("SELECT * FROM documents WHERE sha256 = ?", (sha256,))

    def get_document(self, document_id: int) -> Optional[sqlite3.Row]:
        return self._fetchone("SELECT * FROM documents WHERE id = ?", (document_id,))

    def list_documents(self, limit: int = 25) -> List[sqlite3.Row]:
        return self._fetchall(
            "SELECT * FROM documents ORDER BY updated_at DESC LIMIT ?", (limit,)
        )

    def create_document(
        self,
        *,
        filename: str,
        path: Path,
        doc_type: str,
        source: str,
        reviewer_email: Optional[str],
        stakeholders: List[str],
        sha256: str,
    ) -> int:
        stakeholder_blob = ",".join(stakeholders)
        cur = self._execute(
            """
            INSERT INTO documents (
                filename, path, doc_type, source, reviewer_email, stakeholder_emails,
                sha256, summary_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'queued')
            """,
            (
                filename,
                str(path),
                doc_type,
                source,
                reviewer_email,
                stakeholder_blob,
                sha256,
            ),
        )
        return int(cur.lastrowid)

    def update_summary(
        self,
        document_id: int,
        *,
        summary: str,
        status: str,
        gap_analysis: Optional[str] = None,
        checklist_overview: Optional[str] = None,
    ) -> None:
        self._execute(
            """
            UPDATE documents
            SET summary = ?, summary_status = ?, summary_version = summary_version + 1,
                gap_analysis = COALESCE(?, gap_analysis),
                checklist_overview = COALESCE(?, checklist_overview),
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (summary, status, gap_analysis, checklist_overview, document_id),
        )

    def set_review_status(
        self, document_id: int, status: str, approved: bool = False
    ) -> None:
        self._execute(
            """
            UPDATE documents
            SET last_review_status = ?, is_approved = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (status, int(approved), document_id),
        )

    # -- review feedback ---------------------------------------------------------
    def add_review_feedback(
        self, document_id: int, reviewer_email: str, feedback: str
    ) -> None:
        self._execute(
            """
            INSERT INTO reviews (document_id, reviewer_email, feedback)
            VALUES (?, ?, ?)
            """,
            (document_id, reviewer_email, feedback),
        )

    def fetch_feedback(self, document_id: int) -> List[sqlite3.Row]:
        return self._fetchall(
            "SELECT * FROM reviews WHERE document_id = ? ORDER BY created_at DESC",
            (document_id,),
        )

    # -- gap assessments ---------------------------------------------------------
    def replace_gap_assessments(self, document_id: int, rows: List[Dict[str, str]]) -> None:
        self._execute("DELETE FROM gap_assessments WHERE document_id = ?", (document_id,))
        for row in rows:
            self._execute(
                """
                INSERT INTO gap_assessments (
                    document_id, control_area, current_state, identified_gap,
                    recommended_action, owner_role, target_date, status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    document_id,
                    row.get("control_area"),
                    row.get("current_state"),
                    row.get("identified_gap"),
                    row.get("recommended_action"),
                    row.get("owner_role"),
                    row.get("target_date"),
                    "pending",
                    row.get("notes"),
                ),
            )

    def list_gap_assessments(self, document_id: int) -> List[sqlite3.Row]:
        return self._fetchall(
            "SELECT * FROM gap_assessments WHERE document_id = ? ORDER BY id",
            (document_id,),
        )

    def update_gap_assessment(
        self, gap_id: int, *, status: str, notes: str
    ) -> None:
        self._execute(
            """
            UPDATE gap_assessments
            SET status = ?, notes = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (status, notes, gap_id),
        )

    # -- checklist ----------------------------------------------------------------
    def replace_checklist(
        self, document_id: int, items: List[Dict[str, Optional[str]]]
    ) -> None:
        self._execute(
            "DELETE FROM document_checklists WHERE document_id = ?", (document_id,)
        )
        for item in items:
            self._execute(
                """
                INSERT INTO document_checklists (
                    document_id, item_code, title, description,
                    sample_response, stakeholder, response, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open')
                """,
                (
                    document_id,
                    item.get("item_code"),
                    item.get("title"),
                    item.get("description"),
                    item.get("sample_response"),
                    item.get("stakeholder"),
                    item.get("response"),
                ),
            )

    def list_checklist(self, document_id: int) -> List[sqlite3.Row]:
        return self._fetchall(
            "SELECT * FROM document_checklists WHERE document_id = ? ORDER BY id",
            (document_id,),
        )

    def update_checklist_item(
        self, checklist_id: int, *, response: str, status: str
    ) -> None:
        self._execute(
            """
            UPDATE document_checklists
            SET response = ?, status = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (response, status, checklist_id),
        )

    # -- document chunks ---------------------------------------------------------
    def refresh_chunks(self, document_id: int, chunks: List[str]) -> None:
        self._execute("DELETE FROM document_chunks WHERE document_id = ?", (document_id,))
        for index, chunk in enumerate(chunks):
            checksum = hashlib.sha256(chunk.encode("utf-8")).hexdigest()
            self._execute(
                """
                INSERT INTO document_chunks (document_id, chunk_index, content, checksum)
                VALUES (?, ?, ?, ?)
                """,
                (document_id, index, chunk, checksum),
            )

    def search_chunks(
        self, query: str, *, document_id: Optional[int] = None, top_k: int = 3
    ) -> List[sqlite3.Row]:
        params: List[Any] = []
        where_clause = ""
        if document_id:
            where_clause = "WHERE document_id = ?"
            params.append(document_id)
        rows = self._fetchall(
            f"""
            SELECT * FROM document_chunks
            {where_clause}
            ORDER BY document_id, chunk_index
            """,
            tuple(params),
        )
        query_terms = [term.lower() for term in query.split() if len(term) > 2]
        scored: List[Tuple[float, sqlite3.Row]] = []
        for row in rows:
            content_lower = row["content"].lower()
            score = sum(1 for term in query_terms if term in content_lower)
            scored.append((score, row))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [row for score, row in scored if score > 0][:top_k]

    # -- Q&A logs -----------------------------------------------------------------
    def log_qa(
        self,
        *,
        question: str,
        answer: str,
        citation_path: Optional[str],
        citation_excerpt: Optional[str],
        document_id: Optional[int],
    ) -> None:
        self._execute(
            """
            INSERT INTO qa_logs (question, answer, citation_path, citation_excerpt, document_id)
            VALUES (?, ?, ?, ?, ?)
            """,
            (question, answer, citation_path, citation_excerpt, document_id),
        )

    def list_qa_logs(self, limit: int = 5) -> List[sqlite3.Row]:
        return self._fetchall(
            "SELECT * FROM qa_logs ORDER BY created_at DESC LIMIT ?", (limit,)
        )


# --------------------------------------------------------------------------- #
# Utilities
# --------------------------------------------------------------------------- #


class PDFProcessor:
    """Utility helpers for PDF hashing and text extraction."""

    def __init__(self) -> None:
        if PdfReader is None:
            logging.warning(
                "pypdf is not installed. Install it via `pip install pypdf` "
                "to enable PDF ingestion."
            )

    @staticmethod
    def compute_sha256(path: Path) -> str:
        hash_obj = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                hash_obj.update(chunk)
        return hash_obj.hexdigest()

    def extract_text(self, path: Path) -> str:
        if PdfReader is None:
            raise RuntimeError(
                "PdfReader unavailable. Please install `pypdf` in your environment."
            )
        reader = PdfReader(str(path))
        texts: List[str] = []
        for page in reader.pages:
            text = page.extract_text() or ""
            texts.append(text.strip())
        return "\n\n".join(texts).strip()

    @staticmethod
    def chunk_text(text: str, *, max_tokens: int = 900) -> List[str]:
        paragraphs = text.split("\n\n")
        chunks: List[str] = []
        current: List[str] = []
        current_len = 0
        for para in paragraphs:
            length = len(para.split())
            if current and current_len + length > max_tokens:
                chunks.append("\n\n".join(current))
                current = []
                current_len = 0
            current.append(para)
            current_len += length
        if current:
            chunks.append("\n\n".join(current))
        return chunks


class EmailNotifier:
    """Minimal SMTP wrapper. Falls back to logging if SMTP is not configured."""

    def __init__(self, settings: DashboardSettings):
        self._settings = settings

    def send_email(self, *, to: List[str], subject: str, html_body: str) -> None:
        if not to:
            logging.info("No recipients for notification '%s'", subject)
            return
        if not self._settings.smtp_host or not self._settings.smtp_username:
            logging.warning(
                "SMTP not configured. Skipping email '%s' to %s.\nBody:\n%s",
                subject,
                to,
                html_body,
            )
            return
        message = MIMEMultipart()
        message["From"] = self._settings.smtp_sender
        message["To"] = ", ".join(to)
        message["Subject"] = subject
        message.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(self._settings.smtp_host, self._settings.smtp_port) as server:
            server.starttls()
            server.login(self._settings.smtp_username, self._settings.smtp_password or "")
            server.send_message(message)
        logging.info("Sent email '%s' to %s", subject, to)


# --------------------------------------------------------------------------- #
# Toqan Client
# --------------------------------------------------------------------------- #


class ToqanClient:
    """Thin HTTP client abstraction for Toqan workloads with offline fallback."""

    def __init__(self, settings: DashboardSettings):
        self.api_key = settings.toqan_api_key
        self.model = settings.toqan_model
        self.base_url = os.getenv(
            "TOQAN_BASE_URL", "https://api.toqan.ai/v1/chat/completions"
        )
        self.session = requests.Session()
        self.timeout = int(os.getenv("TOQAN_TIMEOUT", "120"))

    def _call(self, system_prompt: str, user_prompt: str) -> str:
        if not self.api_key:
            logging.debug("Toqan API key missing; returning offline stub response.")
            return self._offline_stub(system_prompt, user_prompt)

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        response = self.session.post(
            self.base_url, headers=headers, json=payload, timeout=self.timeout
        )
        if response.status_code >= 400:
            logging.error(
                "Toqan request failed (%s): %s", response.status_code, response.text
            )
            raise RuntimeError(f"Toqan API error: {response.text}")
        data = response.json()
        return data["choices"][0]["message"]["content"].strip()

    @staticmethod
    def _offline_stub(system_prompt: str, user_prompt: str) -> str:
        preview = user_prompt[:300].replace("\n", " ")
        return (
            "[Toqan stub] "
            + preview
            + ("..." if len(user_prompt) > 300 else "")
        )

    # -- workloads --------------------------------------------------------------
    def summarize_guideline(self, text: str, metadata: Dict[str, Any]) -> str:
        prompt = textwrap.dedent(
            f"""
            You are preparing an executive-ready bulletin for RBI/NBFC compliance updates.
            Produce a crisp summary (<= 400 words) with:
            1. Headline
            2. What changed / new expectation
            3. Impacted functions
            4. Immediate actions (bullet list)
            5. Dependencies or open clarifications

            Metadata: {json.dumps(metadata)}
            Source excerpt:
            {text[:4000]}
            """
        ).strip()
        return self._call(
            "Expert Indian financial regulations analyst and technical writer.",
            prompt,
        )

    def generate_gap_analysis(self, text: str, metadata: Dict[str, Any]) -> str:
        prompt = textwrap.dedent(
            f"""
            Use the excerpt below to draft a structured JSON array (key `gaps`)
            where each item has: control_area, current_state, identified_gap,
            recommended_action, owner_role, target_date (ISO date), notes.
            Limit to 5 high-risk items. Ensure valid JSON.

            Metadata: {json.dumps(metadata)}
            Source excerpt:
            {text[:4000]}
            """
        ).strip()
        return self._call(
            "Compliance remediation planner focusing on RBI/NBFC obligations.",
            prompt,
        )

    def generate_checklist(self, text: str, metadata: Dict[str, Any]) -> str:
        prompt = textwrap.dedent(
            f"""
            Build a JSON array (key `checklist`) for frontline stakeholders to confirm
            adherence. Each item: item_code, title, description, sample_response,
            stakeholder (role), response (leave blank).
            Provide at most 6 items referencing the excerpt.

            Metadata: {json.dumps(metadata)}
            Source excerpt:
            {text[:4000]}
            """
        ).strip()
        return self._call(
            "Internal controls specialist drafting actionable checklists.",
            prompt,
        )

    def answer_question(
        self, *, question: str, context: str, metadata: Dict[str, Any]
    ) -> str:
        prompt = textwrap.dedent(
            f"""
            Answer the stakeholder question using ONLY the provided context.
            Quote the relevant clause verbatim and mention the PDF name.
            If unsure, say you cannot find it.

            Question: {question}
            Context:
            {context}
            Metadata: {json.dumps(metadata)}
            """
        ).strip()
        return self._call(
            "Regulatory assistant that always cites exact RBI/NBFC clauses.",
            prompt,
        )

    def apply_feedback(
        self,
        *,
        original_summary: str,
        feedback: str,
        context_excerpt: str,
        metadata: Dict[str, Any],
    ) -> str:
        prompt = textwrap.dedent(
            f"""
            Update the prior summary to incorporate reviewer feedback.
            Preserve structure and highlight key changes.

            Metadata: {json.dumps(metadata)}
            Previous summary:
            {original_summary}

            Reviewer feedback:
            {feedback}

            Source excerpt:
            {context_excerpt[:4000]}
            """
        ).strip()
        return self._call(
            "Meticulous editor for compliance briefing notes.",
            prompt,
        )


# --------------------------------------------------------------------------- #
# Compliance Orchestration
# --------------------------------------------------------------------------- #


class ComplianceOrchestrator:
    """Coordinates ingestion, Toqan workflows, and persistence."""

    def __init__(
        self,
        *,
        repo: ComplianceRepository,
        settings: DashboardSettings,
        pdf_processor: PDFProcessor,
        toqan: ToqanClient,
        notifier: EmailNotifier,
    ):
        self.repo = repo
        self.settings = settings
        self.pdf_processor = pdf_processor
        self.toqan = toqan
        self.notifier = notifier
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def set_event_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def handle_new_pdf(
        self,
        *,
        path: Path,
        doc_type: str,
        source: str,
        reviewer_email: Optional[str],
        stakeholders: List[str],
    ) -> Optional[int]:
        if not path.exists():
            logging.warning("New PDF path missing: %s", path)
            return None

        sha256 = self.pdf_processor.compute_sha256(path)
        existing = self.repo.document_by_hash(sha256)
        if existing:
            logging.info("PDF already ingested: %s", path.name)
            return None

        document_id = self.repo.create_document(
            filename=path.name,
            path=path,
            doc_type=doc_type,
            source=source,
            reviewer_email=reviewer_email or self.settings.default_reviewer_email,
            stakeholders=stakeholders or self.settings.default_stakeholders,
            sha256=sha256,
        )
        logging.info("Queued PDF %s (ID %s)", path.name, document_id)
        asyncio.create_task(self._process_document(document_id))
        return document_id

    async def _process_document(self, document_id: int) -> None:
        document = self.repo.get_document(document_id)
        if not document:
            logging.error("Document %s missing for processing", document_id)
            return

        path = Path(document["path"])
        try:
            text = await asyncio.to_thread(self.pdf_processor.extract_text, path)
        except Exception as exc:  # pragma: no cover - runtime error path
            logging.exception("Failed to extract text: %s", exc)
            self.repo.set_review_status(document_id, "error")
            return

        metadata = {
            "document_id": document_id,
            "filename": document["filename"],
            "doc_type": document["doc_type"],
        }
        summary = await asyncio.to_thread(
            self.toqan.summarize_guideline, text, metadata
        )
        gap_analysis_raw = await asyncio.to_thread(
            self.toqan.generate_gap_analysis, text, metadata
        )
        checklist_raw = await asyncio.to_thread(
            self.toqan.generate_checklist, text, metadata
        )

        gap_rows = self._parse_structured_items(
            gap_analysis_raw, key="gaps", fallback_factory=self._gap_fallback
        )
        checklist_rows = self._parse_structured_items(
            checklist_raw,
            key="checklist",
            fallback_factory=self._checklist_fallback,
        )

        self.repo.update_summary(
            document_id,
            summary=summary,
            status="ready",
            gap_analysis=gap_analysis_raw,
            checklist_overview=checklist_raw,
        )
        self.repo.replace_gap_assessments(document_id, gap_rows)
        self.repo.replace_checklist(document_id, checklist_rows)
        chunks = self.pdf_processor.chunk_text(text)
        self.repo.refresh_chunks(document_id, chunks)
        self.repo.set_review_status(document_id, "awaiting_review")

        self._notify_reviewer(document, summary)
        logging.info("Completed processing for document %s", document_id)

    def _parse_structured_items(
        self,
        raw_payload: str,
        *,
        key: str,
        fallback_factory: callable,
    ) -> List[Dict[str, Any]]:
        try:
            payload = json.loads(raw_payload)
            items = payload.get(key)
            if isinstance(items, list):
                return items
        except Exception:
            logging.debug("Failed to parse %s payload; using fallback.", key)
        return fallback_factory()

    @staticmethod
    def _gap_fallback() -> List[Dict[str, Any]]:
        today = datetime.utcnow().date()
        sample = [
            {
                "control_area": "Board Oversight",
                "current_state": "Board policy pack not refreshed post RBI circular.",
                "identified_gap": "No documented evidence of review in last 12 months.",
                "recommended_action": "Schedule policy review meeting and capture minutes.",
                "owner_role": "Company Secretary",
                "target_date": str(today + timedelta(days=30)),
                "notes": "Use latest RBI Compendium annexure references.",
            },
            {
                "control_area": "Customer Suitability",
                "current_state": "Legacy risk profiling form with outdated scoring.",
                "identified_gap": "Does not capture socio-economic vulnerabilities.",
                "recommended_action": "Revise form per 2024 NBFC Fair Practice Code.",
                "owner_role": "Retail Lending Head",
                "target_date": str(today + timedelta(days=45)),
                "notes": "Pilot in 2 branches before full roll-out.",
            },
        ]
        return sample

    @staticmethod
    def _checklist_fallback() -> List[Dict[str, Any]]:
        return [
            {
                "item_code": "CHK-01",
                "title": "Policy version control updated",
                "description": "Latest RBI circular reference captured in policy header.",
                "sample_response": "Approved by Board on 01-Apr-2025 referencing RBI/2025-26/12.",
                "stakeholder": "Policy Owner",
            },
            {
                "item_code": "CHK-02",
                "title": "Stakeholder communication",
                "description": "Email bulletin sent to all business heads within 2 days.",
                "sample_response": "Comms #2025-04 circulated on 03-Apr-2025.",
                "stakeholder": "Chief Compliance Officer",
            },
        ]

    def _notify_reviewer(self, document: sqlite3.Row, summary: str) -> None:
        reviewer = document["reviewer_email"]
        if not reviewer:
            logging.info("No reviewer configured for doc %s", document["id"])
            return
        subject = f"[Compliance] Summary ready - {document['filename']}"
        body = f"""
            <p>Hi,</p>
            <p>The automated summary for <strong>{document['filename']}</strong> is ready.</p>
            <pre style="white-space: pre-wrap;">{summary}</pre>
            <p>Please review via the dashboard and provide feedback if needed.</p>
        """
        self.notifier.send_email(to=[reviewer], subject=subject, html_body=body)

    async def apply_feedback(
        self, document_id: int, reviewer_email: str, feedback: str
    ) -> None:
        document = self.repo.get_document(document_id)
        if not document:
            raise HTTPException(status_code=404, detail="Document not found")
        path = Path(document["path"])
        text = await asyncio.to_thread(self.pdf_processor.extract_text, path)
        metadata = {
            "document_id": document_id,
            "filename": document["filename"],
            "feedback_from": reviewer_email,
        }
        new_summary = await asyncio.to_thread(
            self.toqan.apply_feedback,
            original_summary=document["summary"] or "",
            feedback=feedback,
            context_excerpt=text,
            metadata=metadata,
        )
        self.repo.update_summary(
            document_id,
            summary=new_summary,
            status="revised",
        )
        self.repo.add_review_feedback(document_id, reviewer_email, feedback)
        self.repo.set_review_status(document_id, "feedback_addressed")

    async def mark_approved(self, document_id: int) -> None:
        document = self.repo.get_document(document_id)
        if not document:
            raise HTTPException(status_code=404, detail="Document not found")
        stakeholders = [
            email.strip()
            for email in (document["stakeholder_emails"] or "").split(",")
            if email.strip()
        ]
        subject = f"[Compliance] Approved summary - {document['filename']}"
        html_body = f"""
            <p>The summary for <strong>{document['filename']}</strong> has been approved.</p>
            <pre style="white-space: pre-wrap;">{document['summary'] or ''}</pre>
        """
        self.notifier.send_email(to=stakeholders, subject=subject, html_body=html_body)
        self.repo.set_review_status(document_id, "approved", approved=True)

    async def answer_question(
        self, *, question: str, document_id: Optional[int]
    ) -> Dict[str, Any]:
        chunks = self.repo.search_chunks(question, document_id=document_id, top_k=3)
        if not chunks:
            raise HTTPException(
                status_code=404,
                detail="No relevant guideline section found for the question.",
            )
        context = []
        citation_path = None
        for chunk in chunks:
            doc = self.repo.get_document(chunk["document_id"])
            citation_path = doc["path"]
            context.append(
                f"PDF: {doc['filename']} (chunk #{chunk['chunk_index']})\n{chunk['content']}"
            )
        metadata = {"question": question, "document_id": document_id}
        response = await asyncio.to_thread(
            self.toqan.answer_question,
            question=question,
            context="\n\n---\n\n".join(context),
            metadata=metadata,
        )
        citation_excerpt = chunks[0]["content"][:2000]
        self.repo.log_qa(
            question=question,
            answer=response,
            citation_path=citation_path,
            citation_excerpt=citation_excerpt,
            document_id=document_id,
        )
        return {
            "answer": response,
            "citation_path": citation_path,
            "citation_excerpt": citation_excerpt,
        }


# --------------------------------------------------------------------------- #
# Directory Scanner
# --------------------------------------------------------------------------- #


class DirectoryScanner:
    """Periodic scanner that checks watch directories for new PDFs."""

    def __init__(
        self,
        *,
        settings: DashboardSettings,
        orchestrator: ComplianceOrchestrator,
    ):
        self.settings = settings
        self.orchestrator = orchestrator
        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()

    async def start(self) -> None:
        if self._task:
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._run())
        logging.info("Directory scanner started.")

    async def stop(self) -> None:
        if not self._task:
            return
        self._stop_event.set()
        await self._task
        self._task = None
        logging.info("Directory scanner stopped.")

    async def _run(self) -> None:
        while not self._stop_event.is_set():
            await self._scan_once()
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(), timeout=self.settings.scan_interval_seconds
                )
            except asyncio.TimeoutError:
                continue

    async def _scan_once(self) -> None:
        for directory in self.settings.watch_directories:
            for path in directory.glob("*.pdf"):
                await self.orchestrator.handle_new_pdf(
                    path=path,
                    doc_type=directory.name,
                    source="watcher",
                    reviewer_email=None,
                    stakeholders=[],
                )


# --------------------------------------------------------------------------- #
# Dashboard Rendering Helpers
# --------------------------------------------------------------------------- #


def _html_escape(text: Optional[str]) -> str:
    if not text:
        return ""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def render_dashboard(
    *,
    message: Optional[str],
    documents: List[sqlite3.Row],
    repo: ComplianceRepository,
    qa_logs: List[sqlite3.Row],
) -> str:
    latest_doc = documents[0] if documents else None
    gap_rows = repo.list_gap_assessments(latest_doc["id"]) if latest_doc else []
    checklist_rows = repo.list_checklist(latest_doc["id"]) if latest_doc else []

    def _render_documents() -> str:
        if not documents:
            return "<p>No documents ingested yet.</p>"
        rows_html = []
        for doc in documents:
            badge = {
                "queued": "gray",
                "ready": "green",
                "revised": "orange",
            }.get(doc["summary_status"], "blue")
            summary_preview = _html_escape((doc["summary"] or "")[:400])
            rows_html.append(
                f"""
                <section class="card">
                    <header>
                        <h3>{doc['filename']}</h3>
                        <p>Type: {doc['doc_type']} | Status:
                           <span class="badge" style="background:{badge};">
                               {doc['summary_status']}
                           </span>
                           | Review: {doc['last_review_status']}
                        </p>
                    </header>
                    <details>
                        <summary>Summary (v{doc['summary_version']})</summary>
                        <pre>{summary_preview}</pre>
                    </details>
                    <form method="post" action="/feedback" class="stack">
                        <input type="hidden" name="document_id" value="{doc['id']}"/>
                        <label>Reviewer email
                            <input type="email" name="reviewer_email" value="{doc['reviewer_email'] or ''}" required />
                        </label>
                        <label>Feedback / clarifications
                            <textarea name="feedback" rows="3" required></textarea>
                        </label>
                        <button type="submit">Submit feedback & regenerate summary</button>
                    </form>
                    <form method="post" action="/approve">
                        <input type="hidden" name="document_id" value="{doc['id']}"/>
                        <button type="submit">Mark approved & notify stakeholders</button>
                    </form>
                </section>
                """
            )
        return "\n".join(rows_html)

    def _render_gap_assessment() -> str:
        if not gap_rows:
            return "<p>Gap assessment will appear once the first document is processed.</p>"
        items = []
        for row in gap_rows:
            items.append(
                f"""
                <tr>
                    <td>{row['control_area']}</td>
                    <td>{row['identified_gap']}</td>
                    <td>{row['recommended_action']}</td>
                    <td>{row['owner_role']}</td>
                    <td>{row['target_date']}</td>
                    <td>
                        <form method="post" action="/gap/update">
                            <input type="hidden" name="gap_id" value="{row['id']}"/>
                            <select name="status">
                                <option value="pending" {'selected' if row['status']=='pending' else ''}>Pending</option>
                                <option value="in_progress" {'selected' if row['status']=='in_progress' else ''}>In progress</option>
                                <option value="done" {'selected' if row['status']=='done' else ''}>Done</option>
                            </select>
                            <textarea name="notes" rows="2" placeholder="Notes">{_html_escape(row['notes'])}</textarea>
                            <button type="submit">Update</button>
                        </form>
                    </td>
                </tr>
                """
            )
        return (
            "<table><thead><tr>"
            "<th>Control area</th><th>Gap</th><th>Action</th>"
            "<th>Owner</th><th>Target date</th><th>Tracking</th>"
            "</tr></thead><tbody>"
            + "\n".join(items)
            + "</tbody></table>"
        )

    def _render_checklist() -> str:
        if not checklist_rows:
            return "<p>Checklist pending.</p>"
        items = []
        for row in checklist_rows:
            items.append(
                f"""
                <tr>
                    <td>{row['item_code']}</td>
                    <td>{row['title']}<br/><small>{row['description']}</small></td>
                    <td><em>Sample:</em> {row['sample_response']}</td>
                    <td>
                        <form method="post" action="/checklist/update">
                            <input type="hidden" name="checklist_id" value="{row['id']}"/>
                            <textarea name="response" rows="2">{_html_escape(row['response'])}</textarea>
                            <select name="status">
                                <option value="open" {'selected' if row['status']=='open' else ''}>Open</option>
                                <option value="in_review" {'selected' if row['status']=='in_review' else ''}>In review</option>
                                <option value="closed" {'selected' if row['status']=='closed' else ''}>Closed</option>
                            </select>
                            <button type="submit">Save</button>
                        </form>
                    </td>
                </tr>
                """
            )
        return (
            "<table><thead><tr>"
            "<th>Item</th><th>Description</th><th>Sample guidance</th><th>Response</th>"
            "</tr></thead><tbody>"
            + "\n".join(items)
            + "</tbody></table>"
        )

    def _render_qa_logs() -> str:
        if not qa_logs:
            return "<p>No questions raised yet.</p>"
        items = []
        for log in qa_logs:
            items.append(
                f"""
                <article class="qa-log">
                    <strong>Q:</strong> {log['question']}<br/>
                    <strong>A:</strong> {_html_escape(log['answer'])}<br/>
                    <small>Cited: {log['citation_path']}</small>
                </article>
                """
            )
        return "\n".join(items)

    page = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8"/>
        <title>Compliance Dashboard</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                margin: 0 auto;
                max-width: 1200px;
                padding: 1rem 2rem 4rem;
                background: #f5f7fb;
                color: #1f2a44;
            }}
            h1 {{ margin-top: 0; }}
            .card {{
                background: #fff;
                padding: 1rem;
                margin-bottom: 1rem;
                border-radius: 8px;
                box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            }}
            form {{ margin-top: 0.5rem; }}
            form.stack > * {{ display: block; margin-bottom: 0.5rem; }}
            textarea, input, select {{
                width: 100%;
                padding: 0.4rem;
                border-radius: 4px;
                border: 1px solid #ccc;
            }}
            button {{
                background: #1f6feb;
                color: white;
                border: none;
                padding: 0.5rem 1rem;
                border-radius: 4px;
                cursor: pointer;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                background: white;
            }}
            th, td {{
                border: 1px solid #ddd;
                padding: 0.5rem;
                vertical-align: top;
            }}
            .badge {{
                color: white;
                padding: 0.2rem 0.6rem;
                border-radius: 4px;
            }}
            .qa-log {{
                background: white;
                padding: 0.5rem;
                border-radius: 4px;
                margin-bottom: 0.5rem;
            }}
            details > summary {{
                cursor: pointer;
                font-weight: bold;
                margin-bottom: 0.5rem;
            }}
            pre {{
                background: #0f172a;
                color: #e2e8f0;
                padding: 0.5rem;
                border-radius: 4px;
                overflow-x: auto;
            }}
            .flex {{
                display: flex;
                gap: 1rem;
                flex-wrap: wrap;
            }}
            .flex > section {{
                flex: 1 1 45%;
            }}
        </style>
    </head>
    <body>
        <h1>RBI & NBFC Compliance Dashboard</h1>
        {"<p style='color:green;'>" + _html_escape(message) + "</p>" if message else ""}

        <section class="card">
            <h2>Upload a new policy / guideline PDF</h2>
            <form method="post" action="/upload" enctype="multipart/form-data" class="stack">
                <label>Document type
                    <input type="text" name="doc_type" placeholder="RBI Circular / NBFC Policy" required/>
                </label>
                <label>Reviewer email
                    <input type="email" name="reviewer_email" placeholder="reviewer@example.com"/>
                </label>
                <label>Stakeholder emails (comma separated)
                    <input type="text" name="stakeholders" placeholder="ops@example.com, risk@example.com"/>
                </label>
                <input type="file" name="file" accept="application/pdf" required/>
                <button type="submit">Upload & process</button>
            </form>
        </section>

        <section>
            <h2>Recent documents</h2>
            {_render_documents()}
        </section>

        <section class="card">
            <h2>Gap assessment tracker (latest document)</h2>
            {_render_gap_assessment()}
        </section>

        <section class="card">
            <h2>Checklist for stakeholders (latest document)</h2>
            {_render_checklist()}
        </section>

        <section class="card flex">
            <section>
                <h3>Ask a question</h3>
                <form method="post" action="/ask" class="stack">
                    <label>Question
                        <textarea name="question" rows="3" required></textarea>
                    </label>
                    <label>Document ID (optional)
                        <input type="number" name="document_id" min="1" />
                    </label>
                    <button type="submit">Get answer with citation</button>
                </form>
            </section>
            <section>
                <h3>Recent Q&A</h3>
                {_render_qa_logs()}
            </section>
        </section>
    </body>
    </html>
    """
    return page


# --------------------------------------------------------------------------- #
# FastAPI Application
# --------------------------------------------------------------------------- #


logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)

settings = DashboardSettings()
settings.ensure_directories()

repository = ComplianceRepository(settings.database_path)
pdf_processor = PDFProcessor()
toqan_client = ToqanClient(settings)
email_notifier = EmailNotifier(settings)
orchestrator = ComplianceOrchestrator(
    repo=repository,
    settings=settings,
    pdf_processor=pdf_processor,
    toqan=toqan_client,
    notifier=email_notifier,
)
scanner = DirectoryScanner(settings=settings, orchestrator=orchestrator)

app = FastAPI(title="Compliance Dashboard", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def _startup() -> None:
    orchestrator.set_event_loop(asyncio.get_event_loop())
    await scanner.start()


@app.on_event("shutdown")
async def _shutdown() -> None:
    await scanner.stop()


# -- routes ------------------------------------------------------------------ #


@app.get("/", response_class=HTMLResponse)
async def dashboard(message: Optional[str] = None) -> HTMLResponse:
    documents = repository.list_documents(limit=10)
    qa_logs = repository.list_qa_logs(limit=5)
    page = render_dashboard(
        message=message,
        documents=documents,
        repo=repository,
        qa_logs=qa_logs,
    )
    return HTMLResponse(content=page)


@app.post("/upload")
async def upload_document(
    doc_type: str = Form(...),
    reviewer_email: Optional[str] = Form(None),
    stakeholders: Optional[str] = Form(None),
    file: UploadFile = File(...),
) -> RedirectResponse:
    if file.content_type != "application/pdf":
        raise HTTPException(status_code=400, detail="Only PDF uploads supported.")
    dest = settings.upload_dir / file.filename
    with dest.open("wb") as buffer:
        buffer.write(await file.read())
    await orchestrator.handle_new_pdf(
        path=dest,
        doc_type=doc_type,
        source="upload",
        reviewer_email=reviewer_email,
        stakeholders=_split_csv_env(stakeholders or ""),
    )
    return RedirectResponse(url="/?message=Upload+queued", status_code=HTTP_303_SEE_OTHER)


@app.post("/feedback")
async def submit_feedback(
    document_id: int = Form(...),
    reviewer_email: str = Form(...),
    feedback: str = Form(...),
) -> RedirectResponse:
    await orchestrator.apply_feedback(document_id, reviewer_email, feedback)
    return RedirectResponse(
        url="/?message=Feedback+applied", status_code=HTTP_303_SEE_OTHER
    )


@app.post("/approve")
async def approve_summary(document_id: int = Form(...)) -> RedirectResponse:
    await orchestrator.mark_approved(document_id)
    return RedirectResponse(
        url="/?message=Summary+approved", status_code=HTTP_303_SEE_OTHER
    )


@app.post("/gap/update")
async def update_gap(
    gap_id: int = Form(...),
    status: str = Form(...),
    notes: str = Form(""),
) -> RedirectResponse:
    repository.update_gap_assessment(gap_id, status=status, notes=notes)
    return RedirectResponse(
        url="/?message=Gap+updated", status_code=HTTP_303_SEE_OTHER
    )


@app.post("/checklist/update")
async def update_checklist(
    checklist_id: int = Form(...),
    response: str = Form(...),
    status: str = Form(...),
) -> RedirectResponse:
    repository.update_checklist_item(checklist_id, response=response, status=status)
    return RedirectResponse(
        url="/?message=Checklist+updated", status_code=HTTP_303_SEE_OTHER
    )


@app.post("/ask")
async def ask_question(
    question: str = Form(...),
    document_id: Optional[int] = Form(None),
) -> RedirectResponse:
    await orchestrator.answer_question(question=question, document_id=document_id)
    return RedirectResponse(
        url="/?message=Answer+added+to+timeline", status_code=HTTP_303_SEE_OTHER
    )


@app.get("/api/documents")
async def api_documents() -> List[Dict[str, Any]]:
    documents = repository.list_documents(limit=25)
    return [dict(row) for row in documents]


@app.get("/health")
async def healthcheck() -> Dict[str, str]:
    return {"status": "ok"}


__all__ = ["app"]