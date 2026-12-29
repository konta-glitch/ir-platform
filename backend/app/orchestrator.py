"""
IR Orchestrator — thin coordinator.

This is the refactored orchestrator.  It does ONE thing: sequence calls to
the service layer in the right order.  No forensic logic lives here.

Pipeline (analyze_structured):
  1. IncidentService.create()         — allocate incident
  2. PipelineService.run()            — detection + sigma + correlation
     assign_tiers()                   — how well each finding is proven
     review_findings()                — second LLM examiner tries to refute them
  3. EscalationService.run_three_pass() — local LLM + cloud if needed
  4. LocalAnalyzer.generate_narrative() — attack narrative
  5. IncidentService.merge_detection_findings() + elevate_severity()
  6. AgentService.save_data()         — store for investigation agent
  7. IncidentService.create()         — persist final incident

Compare to the old orchestrator: each of those steps used to be 30-80
lines embedded directly in analyze_structured.  Now they're one line each.
"""

from __future__ import annotations
import asyncio
import logging
import re
import uuid
from datetime import datetime

from app.config import get_settings
from app.database import get_db
from app.models import (
    AnalysisResult,
    AnalyzeRequest,
    Incident,
    IncidentStatus,
    PipelineStats,
    Severity,
)
from app.adversarial_review import REVIEW_SCHEMA, review_findings
from app.anonymizer import AnonymizationIncomplete, Anonymizer
from app.confidence_tiers import assign_tiers, recount
from app.detection.remote_access import remote_access_finding
from app.event_content import attach_event_content
from app.finding_gates import gate_narrative, ground_analysis, timeline_from_findings
from app.local_analyzer import LocalAnalyzer
from app.cloud_escalator import CloudEscalator
from app.detection_engine import DetectionEngine, build_llm_context, ENGINE_VERSION
from app.sigma_engine import SigmaEngine
from app.correlation_engine import CorrelationEngine
from app.structured_logging import PipelineTracer, get_audit_logger
from app.services import AgentService, EscalationService, IncidentService, PipelineService

logger = logging.getLogger(__name__)
audit  = get_audit_logger()


class Orchestrator:
    """
    Thin coordinator — sequences service calls, owns nothing else.
    """

    def __init__(self) -> None:
        db = get_db()

        # Infrastructure
        self.anonymizer = Anonymizer()
        self.local      = LocalAnalyzer()
        self.cloud      = CloudEscalator()

        # Engines (forensic logic)
        self.detection   = DetectionEngine()
        self.sigma       = SigmaEngine()
        self.correlation = CorrelationEngine()

        # Services (domain logic)
        self.incidents  = IncidentService(db)
        self.pipeline   = PipelineService(self.detection, self.sigma, self.correlation)
        self.escalation = EscalationService(self.anonymizer, self.local, self.cloud)
        self.agent      = AgentService(self.local, db)

    # ── Public API ─────────────────────────────────────────────────────────────

    async def analyze_structured(
        self,
        structured_data: dict,
        request: AnalyzeRequest,
        job_id: str | None = None,
        evidence: dict | None = None,
    ) -> tuple[Incident, PipelineStats]:
        """
        Main pipeline entry point (collector upload / path-based collection).
        """
        request = request.model_copy(
            update={"incident_id": request.incident_id or str(uuid.uuid4())[:8]})
        try:
            return await self._analyze_structured(structured_data, request, job_id, evidence)
        except Exception as exc:
            # The findings were saved before the language model started. Keep
            # them, and say why the rest is missing.
            incident = self.incidents.get(request.incident_id)
            if incident and incident.raw_artifacts.get("analysis_state") == "running":
                incident.raw_artifacts["analysis_state"] = "failed"
                incident.raw_artifacts["analysis_error"] = f"{type(exc).__name__}: {exc}"[:500]
                self.incidents.update(incident.id)
            raise

    def _save_findings_early(self, incident_id: str, request: AnalyzeRequest,
                             structured_data: dict,
                             detection_result: dict, correlation_result: dict,
                             evidence: dict | None) -> None:
        """Store the incident as soon as detection is done. The language model
        needs from minutes to an hour, and until now nothing was in the list —
        or kept, if it was interrupted — before it finished."""
        analysis = AnalysisResult(
            summary=("Automated detection has finished and its findings are below. The "
                     "local language model has not finished its part yet, so the "
                     "narrative, the review and the recommendations are missing."),
            severity=Severity.INFO, overall_confidence=0.0)
        analysis = IncidentService.elevate_severity(analysis, detection_result)
        analysis = IncidentService.merge_detection_findings(analysis, detection_result)
        analysis.timeline = timeline_from_findings(
            detection_result["findings"], structured_data)
        self.incidents.create(Incident(
            id=incident_id, title=request.title, status=IncidentStatus.TRIAGE,
            severity=analysis.severity, analysis=analysis,
            evidence_integrity=evidence or {}, engine_version=ENGINE_VERSION,
            analyzed_at=datetime.utcnow().isoformat(),
            raw_artifacts={
                "analysis_state": "running",
                **self._detection_artifacts(detection_result, correlation_result),
            },
        ))

    @staticmethod
    def _detection_artifacts(detection_result: dict, correlation_result: dict) -> dict:
        findings = detection_result["findings"]
        return {
            "evidence_tiers":             recount(findings),
            "detection_summary":          detection_result["behavioral_summary"],
            "detection_findings":         findings[:2000],
            "detection_findings_total":   len(findings),
            "detection_statistics":       detection_result["statistics"],
            "coverage":                   detection_result.get("coverage", {}),
            "timeline_clusters":          correlation_result.get("timeline_clusters", [])[:20],
            "suspicious_chains":          correlation_result.get("suspicious_chains", [])[:30],
            "frequency_summary":          correlation_result.get("frequency_summary", {}),
            "timeline":                   correlation_result.get("timeline", [])[:200],
            "entity_graph":               correlation_result.get("entity_graph", {"nodes": [], "edges": []}),
            "engine_version":             ENGINE_VERSION,
            "analyzed_at":                datetime.utcnow().isoformat(),
        }

    async def _analyze_structured(
        self,
        structured_data: dict,
        request: AnalyzeRequest,
        job_id: str | None,
        evidence: dict | None,
    ) -> tuple[Incident, PipelineStats]:
        from app.progress import get_tracker
        tracker  = get_tracker()
        incident_id = request.incident_id
        tracer = PipelineTracer(logger, trace_id=incident_id)
        stats  = PipelineStats()

        total_rows    = sum(len(v) for v in structured_data.values() if isinstance(v, list))
        artifact_types = [k for k in structured_data if not k.startswith("_")]

        audit.record(
            "analysis_started",
            incident_id=incident_id, title=request.title,
            total_rows=total_rows, artifact_count=len(artifact_types),
            artifacts=artifact_types[:30], allow_cloud=request.allow_cloud,
        )

        # ── Step 1: Detection + Sigma + Correlation ────────────────────────────

        def _progress(stage: str, detail: str) -> None:
            if job_id:
                tracker.update(job_id, stage=stage, detail=detail)

        if job_id:
            tracker.update(job_id, stage="detection",
                           detail=f"Scanning {total_rows:,} rows with forensic rules",
                           total_rows=total_rows)

        with tracer.stage("pipeline"):
            pipeline_result = await self.pipeline.run(
                structured_data, job_id=job_id, progress_cb=_progress
            )

        detection_result  = pipeline_result["detection_result"]
        correlation_result = pipeline_result["correlation_result"]

        # Attach correlation summary to behavioral_summary
        detection_result["behavioral_summary"].update({
            "timeline_clusters":         len(correlation_result.get("timeline_clusters", [])),
            "suspicious_process_chains": len(correlation_result.get("suspicious_chains", [])),
            "frequency_outliers":        len(correlation_result.get("frequency_outliers", [])),
        })

        logger.info(
            f"Pipeline complete: {detection_result['total_findings']} findings "
            f"({detection_result['critical_count']} critical, "
            f"{detection_result['high_count']} high)"
        )

        if job_id:
            tracker.update(job_id, detail=f"Found {detection_result['total_findings']} findings",
                           findings_count=detection_result["total_findings"])

        # ── Step 1b: How well is each finding proven? ─────────────────────────

        settings = get_settings()
        with tracer.stage("evidence_tiers"):
            overlap = await asyncio.to_thread(remote_access_finding, structured_data)
            if overlap:
                numbers = [int(f["id"][1:]) for f in detection_result["findings"]
                           if re.fullmatch(r"F\d+", str(f.get("id")))]
                overlap["id"] = f"F{max(numbers, default=0) + 1:04d}"
                detection_result["findings"].append(overlap)
                self.pipeline._recount(detection_result)
            await asyncio.to_thread(
                attach_event_content, detection_result["findings"], structured_data)
            await asyncio.to_thread(
                assign_tiers, detection_result["findings"], structured_data)

        self._save_findings_early(incident_id, request, structured_data,
                                  detection_result, correlation_result, evidence)

        # ── Step 1c: A second examiner tries to refute the serious ones ───────

        review_summary: dict = {}
        if settings.adversarial_review:
            if job_id:
                tracker.update(job_id, stage="llm_analysis",
                               detail="Adversarial review of critical and high findings")
            with tracer.stage("adversarial_review"):
                review_summary = await review_findings(
                    detection_result["findings"], structured_data,
                    ask=lambda system, user: self.local._call_llm(
                        system, user, timeout=settings.narrative_timeout,
                        schema=REVIEW_SCHEMA),
                    parse=self.local._parse_json,
                    severities=settings.review_severities,
                    batch_size=settings.review_batch_size,
                    max_findings=settings.review_max_findings,
                    concurrency=settings.narrative_concurrency,
                    time_limit=settings.review_time_limit,
                    progress=lambda text: _progress("llm_analysis", text),
                )

        # ── Step 2: LLM analysis (local → cloud) ──────────────────────────────

        if job_id:
            tracker.update(job_id, stage="llm_analysis",
                           detail="Local LLM reasoning over detection findings")

        detection_context = build_llm_context(detection_result)

        with tracer.stage("llm_analysis"):
            analysis, escalation_decision = await self.escalation.run_three_pass(
                detection_data=detection_context,
                context=request.context + (
                    "\n\nThis data was pre-processed by an automated detection engine."
                ),
                data_type=request.data_type.value,
                allow_cloud=request.allow_cloud,
                cloud_threshold=request.cloud_threshold,
            )

        # Before the engine's own IOCs are merged in: those are real by
        # construction, the model's have to be checked.
        ungrounded = ground_analysis(analysis, detection_context + "\n" + request.context,
                                     detection_result["findings"])
        # The model mixes up which time belongs to which event, so the timeline
        # comes from the evidence itself.
        analysis.timeline = timeline_from_findings(
            detection_result["findings"], structured_data)

        stats.local_analysis_confidence = analysis.overall_confidence
        stats.gaps_found                = escalation_decision.total_gaps_found
        stats.gaps_resolved_locally     = escalation_decision.resolved_locally
        stats.gaps_sent_to_cloud        = escalation_decision.sent_to_cloud
        stats.cloud_used                = escalation_decision.sent_to_cloud > 0

        # ── Step 3: Attack narrative ───────────────────────────────────────────

        if job_id:
            tracker.update(job_id, stage="llm_analysis",
                           detail="LLM building attack narrative")

        with tracer.stage("llm_narrative"):
            narrative = {}
            try:
                narrative = await self.local.generate_narrative(
                    findings=detection_result["findings"],
                    attack_chains=detection_result["behavioral_summary"].get("attack_chains", []),
                    context=request.context,
                )
            except Exception as exc:
                logger.warning(f"Narrative pass failed: {exc}")
        narrative = gate_narrative(narrative, detection_result["findings"])
        # ── RAG indexing — enable semantic search on this incident's findings ──
        try:
            from app.rag_engine import get_engine
            rag = get_engine(str(incident_id))
            if not rag.is_indexed:
                rag.index_findings(detection_result["findings"])
                logger.info(f"RAG: indexed {rag.finding_count} findings for {incident_id}")
        except Exception as exc:
            logger.warning(f"RAG indexing skipped: {exc}")
        # ── Step 4: Merge findings + severity rollup ───────────────────────────

        analysis = IncidentService.elevate_severity(analysis, detection_result)
        analysis = IncidentService.merge_detection_findings(analysis, detection_result)

        # ── Step 5: Build and persist Incident ────────────────────────────────

        if job_id:
            tracker.update(job_id, stage="report", detail="Building report")

        all_findings = detection_result["findings"]
        incident = Incident(
            id            = incident_id,
            title         = request.title,
            status        = IncidentStatus.TRIAGE,
            severity      = analysis.severity,
            analysis      = analysis,
            escalation    = escalation_decision,
            anonymization_mappings = escalation_decision.anonymization_mappings,
            evidence_integrity = evidence or {},
            engine_version = ENGINE_VERSION,
            analyzed_at   = datetime.utcnow().isoformat(),
            raw_artifacts = {
                **self._detection_artifacts(detection_result, correlation_result),
                "analysis_state":             "complete",
                "review_summary":             review_summary,
                "ungrounded_llm_output":      ungrounded,
                "pipeline_trace":             tracer.summary(),
                "attack_narrative":           narrative,
            },
        )
        self.incidents.create(incident)

        # ── Step 6: Persist agent data ─────────────────────────────────────────

        agent_blob = {
            "structured_data":  await self.agent.save_rows(incident_id, structured_data),
            "detection_result": detection_result,
            "correlation_result": correlation_result,
        }
        await self.agent.save_data(incident_id, agent_blob)

        audit.record(
            "analysis_completed",
            incident_id=incident_id,
            severity=analysis.severity.value,
            total_findings=detection_result["total_findings"],
            critical=detection_result["critical_count"],
            high=detection_result["high_count"],
            iocs=len(analysis.iocs),
            mitre_techniques=len(analysis.mitre_techniques),
            confidence=round(analysis.overall_confidence, 2),
            cloud_used=stats.cloud_used,
            cloud_blocked=escalation_decision.blocked_reason,
            evidence_sha256=(evidence or {}).get("sha256", ""),
            evidence_tiers=recount(all_findings),
            duration_s=tracer.summary()["total_duration_s"],
            engine_version=ENGINE_VERSION,
        )

        return incident, stats

    async def analyze(
        self, request: AnalyzeRequest
    ) -> tuple[Incident, PipelineStats]:
        """Raw-text analysis (manual paste path)."""
        incident_id = request.incident_id or str(uuid.uuid4())[:8]
        stats = PipelineStats()

        analysis, escalation_decision = await self.escalation.run_three_pass(
            detection_data=request.raw_data,
            context=request.context,
            data_type=request.data_type.value,
            allow_cloud=request.allow_cloud,
            cloud_threshold=request.cloud_threshold,
        )

        stats.local_analysis_confidence = analysis.overall_confidence
        stats.gaps_found                = escalation_decision.total_gaps_found
        stats.gaps_resolved_locally     = escalation_decision.resolved_locally
        stats.gaps_sent_to_cloud        = escalation_decision.sent_to_cloud
        stats.cloud_used                = escalation_decision.sent_to_cloud > 0
        stats.pii_items_redacted        = escalation_decision.pii_redacted

        incident = Incident(
            id            = incident_id,
            title         = request.title,
            status        = IncidentStatus.TRIAGE,
            severity      = analysis.severity,
            analysis      = analysis,
            escalation    = escalation_decision,
            anonymization_mappings = escalation_decision.anonymization_mappings,
            engine_version = ENGINE_VERSION,
            raw_artifacts  = {request.data_type.value: request.raw_data[:5000]},
        )
        self.incidents.create(incident)
        return incident, stats

    # ── Investigation / chat ───────────────────────────────────────────────────

    async def run_investigation(
        self, incident_id: str, max_steps: int = 12,
        question: str = "", progress_cb=None,
    ) -> dict:
        incident = self.incidents.get(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")
        result = await self.agent.run_investigation(
            incident, max_steps=max_steps, question=question, progress_cb=progress_cb
        )
        incident.raw_artifacts["investigation"] = result
        incident.updated_at = datetime.utcnow()
        self.incidents.update(incident_id)
        return result

    async def ask_agent(
        self, incident_id: str, question: str, progress_cb=None
    ) -> dict:
        incident = self.incidents.get(incident_id)
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")
        return await self.agent.ask(incident, question, progress_cb=progress_cb)

    def clear_chat(self, incident_id: str) -> None:
        self.agent.clear_chat(incident_id)

    # ── Cloud escalation (manual approval) ────────────────────────────────────

    async def escalate_incident_gaps(self, incident_id: str) -> dict:
        incident = self.incidents.get(incident_id)
        if not incident:
            raise ValueError("Incident not found")
        if not incident.escalation or not incident.escalation.items:
            raise ValueError("No escalation items")
        if not self.cloud.health_check():
            raise ValueError(
                "Claude API key not configured. Add ANTHROPIC_API_KEY to .env and restart."
            )

        # Older versions forgot to mark a question as answered.
        known = incident.analysis.cloud_enrichments if incident.analysis else []
        for i in incident.escalation.items:
            prefix = f"[Cloud] {i.question}: "
            answer = next((k[len(prefix):] for k in known if k.startswith(prefix)), "")
            if answer and not i.resolved_by_cloud:
                i.cloud_answer, i.resolved_by_cloud = answer, True
        unresolved = [
            i for i in incident.escalation.items
            if not i.resolved_by_cloud and not i.resolved_locally
        ]
        if not unresolved:
            return {"message": "All items already resolved", "escalated": 0, "cloud_resolved": 0}

        summary = incident.analysis.summary if incident.analysis else ""
        try:
            anon_gaps, anon_summary, mappings = await self.escalation._anonymize_for_cloud(
                unresolved, summary
            )
        except AnonymizationIncomplete as exc:
            raise ValueError(f"Nothing was sent to the cloud. {exc} "
                             f"Check that LM Studio is running and try again.") from exc
        enriched_anon = await self.cloud.escalate(items=anon_gaps, incident_summary=anon_summary)
        enriched = self.escalation._deanonymize_gaps(enriched_anon, mappings)
        # These are copies. Without this the answered questions stayed "pending"
        # and one more click would have sent them again.
        for gap, answered in zip(unresolved, enriched):
            gap.cloud_answer = answered.cloud_answer
            gap.resolved_by_cloud = answered.resolved_by_cloud
        if getattr(self.cloud, "last_sent", ""):
            incident.escalation.sent_text.append(self.cloud.last_sent)

        cloud_resolved = sum(1 for g in enriched if g.resolved_by_cloud)
        incident.escalation.sent_to_cloud  += len(unresolved)
        incident.escalation.cloud_responded += cloud_resolved

        existing = {(m.original, m.anonymized) for m in incident.escalation.anonymization_mappings}
        for m in mappings:
            if (m.original, m.anonymized) not in existing:
                incident.escalation.anonymization_mappings.append(m)
        incident.escalation.pii_redacted = len(incident.escalation.anonymization_mappings)

        if incident.analysis:
            incident.analysis.analyzed_by = "local+cloud"
            for gap in enriched:
                if gap.resolved_by_cloud and gap.cloud_answer:
                    incident.analysis.cloud_enrichments.append(
                        f"[Cloud] {gap.question}: {gap.cloud_answer}"
                    )
        self.incidents.update(incident_id)

        return {
            "escalated":      len(unresolved),
            "cloud_resolved": cloud_resolved,
            "pii_redacted":   len(mappings),
            "enrichments": [
                {"question": g.question, "answer": g.cloud_answer}
                for g in enriched if g.cloud_answer
            ],
        }

    # ── Incident CRUD (thin pass-through) ─────────────────────────────────────

    def get_incident(self, incident_id: str) -> Incident | None:
        return self.incidents.get(incident_id)

    def list_incidents(self) -> list[Incident]:
        return self.incidents.list_all()

    def update_incident(self, incident_id: str, **kwargs) -> Incident | None:
        return self.incidents.update(incident_id, **kwargs)

    async def regenerate_narrative(self, incident_id: str,
                                   respect_triage: bool = True,
                                   include_enrichment: bool = True) -> Incident | None:
        """Re-run the narrative pass with the latest context.

        IR is iterative: after cloud enrichment answers the knowledge gaps, or
        after an analyst triages findings, the original narrative is stale. This
        regenerates it from the stored findings, optionally:
          - respect_triage: drop findings marked false_positive (and note the
            benign ones) so the story reflects the analyst's calls.
          - include_enrichment: prepend the cloud enrichment answers to the
            context so the narrative can use what Claude found.
        The detection findings themselves are never mutated — only the narrative
        artifact is replaced.
        """
        incident = self.incidents.get(incident_id)
        if not incident:
            return None

        findings = list(incident.raw_artifacts.get("detection_findings", []))
        if not findings:
            return incident

        triage = incident.finding_triage or {}
        if respect_triage and triage:
            kept = []
            dropped_fp = 0
            for f in findings:
                verdict = (triage.get(f.get("id", "")) or {}).get("verdict")
                if verdict == "false_positive":
                    dropped_fp += 1
                    continue
                # Annotate the analyst's call so the LLM can weight it.
                if verdict:
                    f = {**f, "analyst_verdict": verdict}
                kept.append(f)
            findings = kept
            logger.info(
                f"Regenerate narrative [{incident_id}]: {dropped_fp} false-positive "
                f"finding(s) excluded, {len(findings)} kept"
            )

        # Build the context, optionally prepending cloud enrichment answers.
        context_parts = []
        if include_enrichment and incident.analysis and incident.analysis.cloud_enrichments:
            enrich = "\n".join(f"- {e}" for e in incident.analysis.cloud_enrichments)
            context_parts.append(
                "General background from a cloud model that has NOT seen the evidence. It is "
                "not a finding and proves nothing about this host. Do not name a threat "
                "type, group or goal (ransomware, for example) that only appears here:\n"
                + enrich
            )
        prior_context = incident.raw_artifacts.get("analyst_context", "")
        if prior_context:
            context_parts.append(prior_context)
        context = "\n\n".join(context_parts)

        attack_chains = (
            incident.raw_artifacts.get("detection_summary", {}).get("attack_chains", [])
        )

        try:
            narrative = await self.local.generate_narrative(
                findings=findings,
                attack_chains=attack_chains,
                context=context,
            )
        except Exception as exc:
            logger.warning(f"Narrative regeneration failed [{incident_id}]: {exc}")
            return incident

        narrative = gate_narrative(narrative, incident.raw_artifacts.get("detection_findings", []))
        if narrative:
            arts = dict(incident.raw_artifacts)
            arts["attack_narrative"] = narrative
            arts["narrative_regenerated_at"] = datetime.utcnow().isoformat() + "Z"
            arts["narrative_regenerated_with"] = {
                "respect_triage": respect_triage,
                "include_enrichment": include_enrichment,
                "findings_used": len(findings),
            }
            self.incidents.update(incident_id, raw_artifacts=arts)
        return self.incidents.get(incident_id)

    def triage_finding(self, incident_id: str, finding_id: str,
                       verdict: str | None = None,
                       note: str | None = None) -> Incident | None:
        """Set or update one finding's triage (verdict and/or note).

        Merges into the incident's finding_triage map rather than replacing it,
        so marking one finding leaves the others untouched. Passing verdict
        "clear" removes the finding's triage entry entirely.
        """
        from datetime import datetime
        incident = self.incidents.get(incident_id)
        if not incident:
            return None
        triage = dict(incident.finding_triage or {})
        if verdict == "clear":
            triage.pop(finding_id, None)
        else:
            entry = dict(triage.get(finding_id, {}))
            if verdict is not None:
                entry["verdict"] = verdict
            if note is not None:
                entry["note"] = note
            entry["updated_at"] = datetime.utcnow().isoformat() + "Z"
            triage[finding_id] = entry
        return self.incidents.update(incident_id, finding_triage=triage)

    def delete_incident(self, incident_id: str) -> bool:
        self.agent.evict(incident_id)
        return self.incidents.delete(incident_id)

    def deanonymize_report(self, incident_id: str) -> dict | None:
        incident = self.incidents.get(incident_id)
        if not incident or not incident.analysis:
            return None
        return {
            "incident_id": incident_id,
            "deanonymized_summary": self.anonymizer.deanonymize(
                incident.analysis.summary, incident.anonymization_mappings
            ),
            "deanonymized_enrichments": [
                self.anonymizer.deanonymize(e, incident.anonymization_mappings)
                for e in incident.analysis.cloud_enrichments
            ],
            "mappings": [m.model_dump() for m in incident.anonymization_mappings],
        }
