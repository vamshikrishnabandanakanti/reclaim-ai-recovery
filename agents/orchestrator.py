import asyncio
import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from core.config import CHALLENGE_TTL_MINUTES
from core.gemini_client import GeminiRateLimitError, GeminiService, GeminiServiceError
from core.security import hash_token, safe_json_list
from db.database import (
    Match,
    get_item_by_id,
    get_match_by_id,
    get_verification_challenge,
    insert_item,
    log_agent_event,
    reject_competing_matches,
    save_verification_challenge,
    update_match_status,
)
from agents.intake_agent import IntakeAgent
from agents.matcher_agent import DetectiveMatcherAgent
from agents.verifier_agent import InsufficientEvidenceError, VerificationAgent, VerificationVerdict
from agents.recovery_agent import RecoveryAgent

logger = logging.getLogger(__name__)


class AgentTraceEvent:
    """Structured trace event record."""

    def __init__(self, agent_name: str, latency_ms: int, action: str, status: str, detail: str = ""):
        self.agent_name = agent_name
        self.latency_ms = latency_ms
        self.action = action
        self.status = status
        self.detail = detail

    def to_dict(self) -> dict:
        """Serialize the trace event into a JSON-safe dictionary."""
        return {
            "agent": self.agent_name,
            "latency_ms": self.latency_ms,
            "action": self.action,
            "status": self.status,
            "detail": self.detail,
        }


class OrchestratorAgent:
    """
    Coordinates the full 5-agent pipeline:
    Orchestrator -> Intake -> Matcher -> Verifier -> Recovery
    """

    def __init__(self) -> None:
        """Initialize shared GeminiService and all pipeline specialist agents."""
        self.gemini = GeminiService()
        self.intake = IntakeAgent(self.gemini)
        self.matcher = DetectiveMatcherAgent(self.gemini)
        self.verifier = VerificationAgent(self.gemini)
        self.recovery = RecoveryAgent(self.gemini)
        self.trace: list[dict] = []

    def _log_event(self, event: AgentTraceEvent, item_id: Optional[str] = None) -> None:
        """Append to live trace and optionally persist sanitized audit log."""
        self.trace.append(event.to_dict())
        if item_id:
            log_agent_event(
                item_id,
                event.agent_name,
                event.action,
                event.latency_ms,
                status=event.status,
                detail=event.detail,
            )

    def _handle_agent_error(
        self,
        agent_name: str,
        action: str,
        start_time: float,
        exc: Exception,
        item_id: Optional[str] = None,
    ) -> dict:
        """Record sanitized failure/rate-limit trace and return standardized error payload."""
        latency_ms = int((time.time() - start_time) * 1000)
        if isinstance(exc, InsufficientEvidenceError):
            if item_id:
                update_match_status(item_id, "MANUAL_REVIEW_REQUIRED")
            self._log_event(
                AgentTraceEvent(agent_name, latency_ms, "manual_review_required", "MANUAL_REVIEW", str(exc)),
                item_id=item_id,
            )
            return {"error": str(exc), "error_code": 422, "manual_review_required": True, "trace": self.trace}

        if isinstance(exc, GeminiRateLimitError):
            self._log_event(AgentTraceEvent(agent_name, latency_ms, action, "RATE_LIMITED", str(exc)), item_id=item_id)
            return {"error": str(exc), "error_code": 429, "trace": self.trace}

        if isinstance(exc, GeminiServiceError):
            self._log_event(AgentTraceEvent(agent_name, latency_ms, action, "FAILED", str(exc)), item_id=item_id)
            return {"error": str(exc), "error_code": 502, "trace": self.trace}

        logger.exception("Unexpected error in %s.%s", agent_name, action)
        self._log_event(AgentTraceEvent(agent_name, latency_ms, action, "FAILED", str(exc)), item_id=item_id)
        return {"error": str(exc), "error_code": 500, "trace": self.trace}

    async def _run_intake_stage(
        self,
        claim_token: str,
        report_type: str,
        description: str,
        location_zone: str,
        contact_email: str,
        image_bytes: Optional[bytes],
        mime_type: Optional[str],
        reported_at: Optional[str],
        confidential_evidence: Optional[str],
        private_image_bytes: Optional[bytes],
        private_mime_type: Optional[str],
        request_state: Optional[dict[str, Optional[str]]] = None,
    ) -> tuple[Optional[dict], Optional[dict]]:
        """Execute IntakeAgent extraction/embedding, persist item, and log audit events."""
        start_time = time.time()
        try:
            extraction_result = await self.intake.process(
                report_type=report_type,
                description=description,
                location_zone=location_zone,
                image_bytes=image_bytes,
                mime_type=mime_type,
                reported_at=reported_at,
                confidential_evidence=confidential_evidence,
                private_image_bytes=private_image_bytes,
                private_mime_type=private_mime_type,
            )
            latency_ms = int((time.time() - start_time) * 1000)

            item_id = insert_item({
                **extraction_result,
                "contact_email": contact_email,
                "claim_token": claim_token,
            })
            if request_state is not None:
                request_state["saved_item_id"] = item_id
            extraction_result["id"] = item_id
            extraction_result["contact_email"] = contact_email

            log_agent_event(
                item_id,
                "OrchestratorAgent",
                "start_report_pipeline",
                1,
                status="SUCCESS",
                detail=f"Initiated {report_type} workflow in {location_zone}",
            )
            self._log_event(
                AgentTraceEvent(
                    agent_name="IntakeAgent",
                    latency_ms=latency_ms,
                    action="process_report",
                    status="SUCCESS",
                    detail=f"Extracted '{extraction_result['item_name']}' ({extraction_result['category']})",
                ),
                item_id=item_id,
            )
            return extraction_result, None
        except (GeminiRateLimitError, GeminiServiceError, ValueError, KeyError, TypeError, RuntimeError, OSError) as exc:
            return None, self._handle_agent_error("IntakeAgent", "process_report", start_time, exc)

    async def _run_matching_stage(self, extraction_result: dict) -> tuple[Optional[list[dict]], Optional[dict]]:
        """Execute DetectiveMatcherAgent against open opposite-type inventory."""
        item_id = extraction_result["id"]
        start_time = time.time()
        try:
            matching_result = await self.matcher.find_matches(extraction_result)
            latency_ms = int((time.time() - start_time) * 1000)
            matches = matching_result.get("matches", [])
            self._log_event(
                AgentTraceEvent(
                    agent_name="DetectiveMatcherAgent",
                    latency_ms=latency_ms,
                    action="find_matches",
                    status="SUCCESS",
                    detail=f"Evaluated candidates and recorded {len(matches)} qualifying match(es)",
                ),
                item_id=item_id,
            )
            return matches, None
        except (GeminiRateLimitError, GeminiServiceError, ValueError, KeyError, TypeError, RuntimeError, OSError) as exc:
            return None, self._handle_agent_error("DetectiveMatcherAgent", "find_matches", start_time, exc, item_id=item_id)

    async def process_new_report(
        self,
        report_type: str,
        description: str,
        location_zone: str,
        contact_email: str,
        image_bytes: Optional[bytes] = None,
        mime_type: Optional[str] = None,
        reported_at: Optional[str] = None,
        confidential_evidence: Optional[str] = None,
        private_image_bytes: Optional[bytes] = None,
        private_mime_type: Optional[str] = None,
    ) -> dict:
        """Process a new lost/found report submission through Orchestrator -> Intake -> Matcher."""
        self.trace = []
        pipeline_start = time.time()
        request_state: dict[str, Optional[str]] = {"saved_item_id": None}
        try:
            return await asyncio.wait_for(
                self._execute_report_pipeline(
                    pipeline_start=pipeline_start,
                    request_state=request_state,
                    report_type=report_type,
                    description=description,
                    location_zone=location_zone,
                    contact_email=contact_email,
                    image_bytes=image_bytes,
                    mime_type=mime_type,
                    reported_at=reported_at,
                    confidential_evidence=confidential_evidence,
                    private_image_bytes=private_image_bytes,
                    private_mime_type=private_mime_type,
                ),
                timeout=50,
            )
        except TimeoutError:
            latency_ms = int((time.time() - pipeline_start) * 1000)
            saved_item_id = request_state.get("saved_item_id")
            if saved_item_id:
                self._log_event(
                    AgentTraceEvent(
                        agent_name="OrchestratorAgent",
                        latency_ms=latency_ms,
                        action="report_pipeline_timeout",
                        status="FAILED",
                        detail=f"Report {saved_item_id} was saved but matching timed out after 50s. Do not resubmit.",
                    ),
                    item_id=saved_item_id,
                )
                return {
                    "error": "Report was saved but matching did not finish. Do not resubmit.",
                    "error_code": 504,
                    "item_id": saved_item_id,
                    "trace": self.trace,
                }
            self._log_event(
                AgentTraceEvent(
                    agent_name="OrchestratorAgent",
                    latency_ms=latency_ms,
                    action="report_pipeline_timeout",
                    status="FAILED",
                    detail="Pipeline timed out after 50s before completion; safe to retry.",
                )
            )
            return {
                "error": "Pipeline timed out before completion. Please retry.",
                "error_code": 504,
                "trace": self.trace,
            }

    async def _execute_report_pipeline(
        self,
        pipeline_start: float,
        request_state: dict[str, Optional[str]],
        report_type: str,
        description: str,
        location_zone: str,
        contact_email: str,
        image_bytes: Optional[bytes] = None,
        mime_type: Optional[str] = None,
        reported_at: Optional[str] = None,
        confidential_evidence: Optional[str] = None,
        private_image_bytes: Optional[bytes] = None,
        private_mime_type: Optional[str] = None,
    ) -> dict:
        """Execute intake and matching stages for a new report submission."""
        claim_token = secrets.token_urlsafe(24)

        self._log_event(AgentTraceEvent(
            agent_name="OrchestratorAgent",
            latency_ms=0,
            action="start_report_pipeline",
            status="SUCCESS",
            detail=f"Initiated {report_type} report workflow for zone '{location_zone}'",
        ))

        extraction_result, err = await self._run_intake_stage(
            claim_token=claim_token,
            report_type=report_type,
            description=description,
            location_zone=location_zone,
            contact_email=contact_email,
            image_bytes=image_bytes,
            mime_type=mime_type,
            reported_at=reported_at,
            confidential_evidence=confidential_evidence,
            private_image_bytes=private_image_bytes,
            private_mime_type=private_mime_type,
            request_state=request_state,
        )
        if err or extraction_result is None:
            return err or {"error": "Extraction failed", "error_code": 502, "trace": self.trace}

        matches, err = await self._run_matching_stage(extraction_result)
        if err or matches is None:
            return err or {"error": "Matching failed", "error_code": 502, "trace": self.trace}

        total_ms = int((time.time() - pipeline_start) * 1000)
        self._log_event(
            AgentTraceEvent(
                agent_name="OrchestratorAgent",
                latency_ms=total_ms,
                action="complete_report_pipeline",
                status="SUCCESS",
                detail=f"Completed intake and matching ({len(matches)} match(es))",
            ),
            item_id=extraction_result["id"],
        )

        return {
            "item": extraction_result,
            "claim_token": claim_token,
            "matches": matches,
            "trace": self.trace,
        }

    def _load_full_found_item(self, found_item_id: str) -> Optional[dict]:
        """Fetch internal found item record including hidden_verification_facts and confidential evidence."""
        row = get_item_by_id(found_item_id)
        if not row:
            return None
        item = dict(row)
        item["hidden_verification_facts"] = safe_json_list(item.get("hidden_verification_facts"))
        return item

    async def generate_verification_challenge(self, match_id: str, claim_token: str) -> dict:
        """
        Generate and persist 3 ownership challenge questions strictly from private finder clues,
        bound to match_id, claimant claim_token_hash, and expiry.
        """
        self.trace = []
        match = get_match_by_id(match_id)
        if not match:
            return {"error": "Match not found", "error_code": 404, "trace": self.trace}

        found_item = self._load_full_found_item(match.found_item_id)
        if not found_item:
            return {"error": "Found item not found", "error_code": 404, "trace": self.trace}

        start_time = time.time()
        try:
            questions = await self.verifier.generate_questions(found_item)
        except (InsufficientEvidenceError, GeminiRateLimitError, GeminiServiceError) as exc:
            return self._handle_agent_error("VerificationAgent", "generate_questions", start_time, exc, item_id=match_id)

        latency_ms = int((time.time() - start_time) * 1000)
        challenge_token = secrets.token_urlsafe(24)
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=CHALLENGE_TTL_MINUTES)).isoformat()
        save_verification_challenge(
            match_id=match_id,
            questions=questions,
            challenge_token=challenge_token,
            claim_token_hash=hash_token(claim_token),
            expires_at=expires_at,
        )

        self._log_event(
            AgentTraceEvent(
                agent_name="VerificationAgent",
                latency_ms=latency_ms,
                action="generate_questions",
                status="SUCCESS",
                detail="Generated 3 privacy-safe ownership verification questions",
            ),
            item_id=match_id,
        )

        return {
            "match_id": match_id,
            "questions": questions,
            "challenge_token": challenge_token,
            "challenge_expires_at": expires_at,
            "trace": self.trace,
        }

    async def _run_verification_stage(
        self,
        match_id: str,
        found_item: dict,
        questions: list[str],
        claimant_answers: list[str],
    ) -> tuple[Optional[VerificationVerdict], Optional[dict]]:
        """Execute VerificationAgent per-question grading and log outcome."""
        start_time = time.time()
        try:
            verdict = await self.verifier.verify_answers(found_item, questions, claimant_answers)
        except (InsufficientEvidenceError, GeminiRateLimitError, GeminiServiceError) as exc:
            return None, self._handle_agent_error("VerificationAgent", "verify_answers", start_time, exc, item_id=match_id)

        latency_ms = int((time.time() - start_time) * 1000)
        self._log_event(
            AgentTraceEvent(
                agent_name="VerificationAgent",
                latency_ms=latency_ms,
                action="verify_answers",
                status="SUCCESS" if verdict.verified else "FAILED",
                detail=f"Score: {verdict.score}/100, Verified: {verdict.verified}",
            ),
            item_id=match_id,
        )
        return verdict, None

    def _dispatch_handoff_stage(self, match_id: str, lost_item: dict, found_item: dict) -> dict:
        """Issue recovery PIN, supersede competing matches, and record Recovery + Orchestrator logs."""
        start_time = time.time()
        handoff_receipt = self.recovery.initiate_handoff(match_id, lost_item, found_item)
        reject_competing_matches(match_id, lost_item["id"], found_item["id"])
        latency_ms = int((time.time() - start_time) * 1000)

        self._log_event(
            AgentTraceEvent(
                agent_name="RecoveryAgent",
                latency_ms=latency_ms,
                action="initiate_handoff",
                status="SUCCESS",
                detail="Issued expiring single-use 6-digit handoff PIN and dispatched scoped recovery notice",
            ),
            item_id=match_id,
        )
        self._log_event(
            AgentTraceEvent(
                agent_name="OrchestratorAgent",
                latency_ms=latency_ms,
                action="complete_verification",
                status="SUCCESS",
                detail="Completed verification and handoff authorization",
            ),
            item_id=match_id,
        )
        return handoff_receipt

    def _load_verification_context(
        self,
        match_id: str,
        questions: Optional[list[str]],
    ) -> tuple[Optional[tuple[Match, dict, list[str]]], Optional[dict]]:
        """Validate match, found item, and challenge questions before answer verification."""
        match = get_match_by_id(match_id)
        if not match:
            self._log_event(AgentTraceEvent("OrchestratorAgent", 0, "process_verification", "FAILED", f"Match {match_id[:8]} not found"))
            return None, {"error": "Match not found", "error_code": 404, "trace": self.trace}

        found_item = self._load_full_found_item(match.found_item_id)
        if not found_item:
            self._log_event(AgentTraceEvent("OrchestratorAgent", 0, "process_verification", "FAILED", "Found item not found"))
            return None, {"error": "Found item not found", "error_code": 404, "trace": self.trace}

        resolved_questions = questions
        if not resolved_questions:
            challenge = get_verification_challenge(match_id)
            if not challenge or not challenge.get("questions"):
                return None, {"error": "Active verification challenge not found. Request questions first.", "error_code": 403, "trace": self.trace}
            resolved_questions = challenge["questions"]

        return (match, found_item, resolved_questions), None

    async def process_verification(
        self,
        match_id: str,
        claimant_answers: list[str],
        questions: Optional[list[str]] = None,
    ) -> dict:
        """
        Process an ownership verification claim using the consumed challenge's
        exact questions (or active persisted challenge) and server-side scoring,
        followed by RecoveryAgent on pass.
        """
        self.trace = []
        ctx, ctx_err = self._load_verification_context(match_id, questions)
        if ctx_err or ctx is None:
            return ctx_err or {"error": "Verification context unavailable", "error_code": 404, "trace": self.trace}

        match, found_item, resolved_questions = ctx
        self._log_event(
            AgentTraceEvent(
                agent_name="OrchestratorAgent",
                latency_ms=0,
                action="start_verification",
                status="SUCCESS",
                detail=f"Initiated ownership challenge evaluation for match {match_id[:8]}",
            ),
            item_id=match_id,
        )

        verdict, err = await self._run_verification_stage(match_id, found_item, resolved_questions, claimant_answers)
        if err or verdict is None:
            return err or {"error": "Verification failed", "error_code": 502, "trace": self.trace}

        if not verdict.verified:
            return {
                "verified": False,
                "score": verdict.score,
                "audit_reason": verdict.audit_reason,
                "questions": resolved_questions,
                "trace": self.trace,
            }

        lost_row = get_item_by_id(match.lost_item_id)
        if not lost_row:
            return {"error": "Lost item not found", "error_code": 404, "trace": self.trace}

        handoff_receipt = self._dispatch_handoff_stage(match_id, dict(lost_row), found_item)
        return {
            "verified": True,
            "score": verdict.score,
            "audit_reason": verdict.audit_reason,
            "questions": resolved_questions,
            "handoff": handoff_receipt,
            "trace": self.trace,
        }
