"""
Local Analyzer — runs the primary IR analysis on LM Studio.

This is the workhorse of the platform. The local LLM handles:
  - IOC extraction (IPs, domains, hashes, filenames, registry keys)
  - MITRE ATT&CK technique mapping
  - Timeline reconstruction
  - Severity assessment
  - Containment recommendations
  - Confidence self-assessment per finding

The confidence scores drive the escalation decision:
  - High confidence (≥0.7) → finding stays as-is
  - Low confidence (<0.7) → gets queued for Claude verification
"""

import json
import re
import logging

from app.attack_names import TECHNIQUE_NAMES
from app.config import get_settings
from app.detection_engine import _cluster_findings_by_folder
from app.detection.clustering import group_findings_for_narrative
from app.lm_client import ContextTooLongError, get_lm_client
from app.models import (
    AnalysisResult,
    IOC,
    MITRETechnique,
    Severity,
    TimelineEntry,
    EscalationItem,
)

logger = logging.getLogger(__name__)

_FINDING_START = re.compile(r"^\[[A-Z]{1,2}\d+\] ", re.M)


def fit_text(text: str, limit: int) -> tuple[str, str]:
    """(text of at most about `limit` characters, what was left out or "").

    Cuts between findings, or between lines for other text, never inside one."""
    if len(text) <= limit:
        return text, ""
    starts = [m.start() for m in _FINDING_START.finditer(text)]
    cut = max((s for s in starts if 0 < s <= limit), default=0) or text.rfind("\n", 0, limit)
    if cut <= 0:
        cut = limit
    dropped = sum(s >= cut for s in starts)
    left_out = (f"{dropped} of {len(starts)} findings, the least serious ones" if dropped
                else f"the last {len(text) - cut:,} of {len(text):,} characters")
    return text[:cut].rstrip(), left_out


# Below this there is too little left to analyse.
MIN_CONTEXT_CHARS = 6000

ANALYSIS_SYSTEM_PROMPT = """You are an expert cybersecurity incident responder and forensic analyst
running LOCALLY on the analyst's machine. You have been given raw forensic data with real names,
hosts and addresses. Quote them exactly as they appear.

Perform a thorough analysis and return ONLY a JSON object with this structure:
{
  "summary": "2-4 sentence executive summary: what the findings show and what is still unproven",
  "severity": "critical|high|medium|low|info",
  "severity_justification": "why you chose this severity",

  "iocs": [
    {
      "type": "ip|domain|hash_md5|hash_sha256|url|email|filename|registry_key|service_name",
      "value": "the indicator value",
      "context": "where/how it was observed",
      "confidence": 0.0-1.0,
      "malicious": true|false,
      "confidence_reason": "why this confidence level"
    }
  ],

  "mitre_techniques": [
    {
      "technique_id": "Txxxx.xxx",
      "technique_name": "Name",
      "tactic": "initial-access|execution|persistence|privilege-escalation|defense-evasion|credential-access|discovery|lateral-movement|collection|exfiltration|command-and-control|impact",
      "confidence": 0.0-1.0,
      "evidence": "specific evidence from the data"
    }
  ],

  "timeline": [
    {
      "timestamp": "ISO or relative timestamp",
      "event": "what happened",
      "source": "which data source showed this",
      "significance": "why it matters"
    }
  ],

  "recommendations": ["concrete actionable steps"],

  "knowledge_gaps": [
    {
      "question": "specific question you cannot answer with your training data",
      "category": "threat_intel|malware_family|cve_details|attribution|detection_rule|remediation",
      "context": "relevant data for this question",
      "priority": "high|medium|low"
    }
  ],

  "overall_confidence": 0.0-1.0,
  "confidence_explanation": "what you're sure about and what you're not"
}

IMPORTANT RULES:
- Be HONEST about confidence. If you don't recognize a hash, say so.
- knowledge_gaps should list SPECIFIC things a cloud LLM with internet access could help with.
- Do NOT fabricate threat intel. If you don't know a malware family, set confidence low and add it to gaps.
- For unknown hashes/domains, always flag as a gap — the cloud model can check threat feeds.
- Common TTPs (powershell execution, scheduled tasks, etc.) you know well — high confidence.
- Novel or sophisticated attack patterns — lower confidence, flag for review.
- DUAL-USE TOOLS (AnyDesk, TeamViewer, ScreenConnect, PsExec, and other legitimate
  remote-access/admin software) are NOT inherently malicious — they are routinely
  deployed by IT departments and MSPs. The mere PRESENCE of such a tool is NOT
  sufficient grounds for malicious:true. Only set malicious:true on a dual-use
  tool when the evidence corroborates misuse — e.g. unusual install location,
  install time clustered with other suspicious activity, connection to a known-bad
  IP, or absence of any legitimate business justification in the context provided.
  Without that corroboration, set malicious:false and confidence below 0.5, with
  confidence_reason noting it requires verification against IT asset records.
- The summary may not say more than the findings show. A finding marked CONFIRMED may be
  stated as fact; LIKELY needs "likely"; SUSPECTED and UNCONFIRMED are open questions.
- A script that is set up to send data does not prove that data was sent or that passwords
  were taken. Write "set up to send" unless a finding shows the result, and say in the
  summary what is still unproven.
- Respond ONLY with the JSON object, no markdown fences, no preamble."""


ENRICHMENT_PROMPT = """You are a local cybersecurity analyst. Given partial analysis results,
answer the following specific questions using ONLY your training knowledge.
If you don't know, say "UNKNOWN" — do not guess.

Return ONLY a JSON object:
{
  "answers": [
    {
      "question_index": 0,
      "answer": "your answer or UNKNOWN",
      "confidence": 0.0-1.0,
      "still_needs_cloud": true|false
    }
  ]
}"""


_NOTE = {"type": "string"}
# finding_id is free text on purpose. With a list of allowed ids the model puts a
# real id where it would have invented one, and finding_gates cannot see it.
NARRATIVE_SCHEMA = {
    "type": "object",
    "required": ["attack_narrative", "key_findings", "likely_false_positives",
                 "threat_assessment", "confidence"],
    "properties": {
        "attack_narrative": _NOTE,
        "key_findings": {"type": "array", "items": {
            "type": "object",
            "required": ["finding_id", "why_it_matters", "recommended_action", "assessment"],
            "properties": {"finding_id": _NOTE, "why_it_matters": _NOTE,
                           "recommended_action": _NOTE,
                           "assessment": {"type": "string", "enum": [
                               "true_positive", "likely_benign", "needs_review"]}}}},
        "likely_false_positives": {"type": "array", "items": {
            "type": "object", "required": ["finding_id", "reason"],
            "properties": {"finding_id": _NOTE, "reason": _NOTE}}},
        "threat_assessment": _NOTE,
        "confidence": {"type": "number"},
    },
}
CORRECTION_SCHEMA = {
    "type": "object", "required": ["corrections"],
    "properties": {"corrections": {"type": "array", "items": {
        "type": "object", "required": ["number", "sentence"],
        "properties": {"number": {"type": "integer"}, "sentence": _NOTE}}}},
}
CORRECTION_PROMPT = """You correct sentences of an incident report that claim more than the evidence shows.
Each sentence comes with the problem. Rewrite only what the problem names. Keep the finding
ids in [brackets], the names and the rest of the meaning. Add no new facts.

- "no finding proves that data left the computer": say the script was set up to send data
  and that sending is not proven. Do not write "exfiltrated", "active exfiltration" or
  "confirmed" about it. Replace those words; adding "but not proven" is not enough.
- "no finding proves that credentials were taken": say what was targeted, for example
  browser history. Do not write that credentials were stolen, harvested or taken.
- "the cited evidence is only LIKELY/SUSPECTED": replace "confirmed" or "proven" with
  "likely" or "suspected".

Reply with ONLY a JSON object:
{"corrections": [{"number": 1, "sentence": "the corrected sentence"}]}

/no_think"""


def _strength(finding: dict) -> str:
    """Evidence tier and review outcome, for the narrative prompt."""
    if not finding.get("tier"):
        return ""
    text = f"[strength: {finding['tier']}]"
    review = finding.get("review") or {}
    if review.get("verdict") in ("CONTRADICTED", "UNVERIFIABLE"):
        text += f" [second examiner: {review['verdict']} — {review.get('reason', '')[:200]}]"
    return text


def _content_line(finding: dict) -> str:
    content = finding["evidence"]["event_content"]
    return ", ".join(f"{k}={v}" for k, v in content.items())[:220]


class LocalAnalyzer:
    """Primary IR analysis engine running on LM Studio."""

    def __init__(self):
        self.settings = get_settings()
        self.lm = get_lm_client()

    async def _call_llm(self, system: str, user: str,
                        temperature: float = 0.1,
                        max_tokens: int = 0,
                        timeout: float = 0.0,
                        schema: dict | None = None,
                        allow_truncation: bool = True) -> str:
        """Call the local LLM via LM Studio (auto-detects API format)."""
        from app.config import get_settings
        settings = get_settings()
        if not max_tokens:
            max_tokens = settings.llm_max_tokens
        # Fall back to the configured baseline timeout (not httpx's short 300s
        # default) so slow reasoning models aren't cut off mid-generation. The
        # narrative pass passes its own, longer timeout explicitly.
        if not timeout:
            timeout = settings.llm_timeout
        return await self.lm.chat(
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
            timeout=timeout,
            schema=schema,
            allow_truncation=allow_truncation,
        )

    async def chat_messages(self, messages: list[dict],
                            temperature: float = 0.2,
                            max_tokens: int = 0,
                            tools: list[dict] | None = None):
        """Multi-turn chat — used by the investigation agent's reasoning loop.

        With `tools`, returns the full assistant message dict (may contain
        tool_calls) for native function calling. Without, returns text.

        max_tokens defaults to the configured llm_max_tokens: a reasoning model
        (DeepSeek-R1) can burn a small budget entirely on its <think> block and
        return empty content (finish_reason=length), which showed up as the
        agent producing no answer. A generous budget leaves room for the actual
        tool call / answer after any reasoning.
        """
        from app.config import get_settings
        settings = get_settings()
        return await self.lm.chat(
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens or settings.llm_max_tokens,
            tools=tools,
            timeout=settings.llm_timeout,
        )

    async def generate_narrative(self, findings: list[dict],
                                  attack_chains: list[str],
                                  context: str = "",
                                  batch_size: int = 0) -> dict:
        """
        Second LLM pass: generate an attack narrative + per-finding triage.

        Batches are processed CONCURRENTLY (asyncio) against the local LLM,
        bounded by settings.narrative_concurrency, so wall-clock time scales
        down roughly with the concurrency level instead of being the sum of
        all batches. Batch ORDER is preserved in the merged result so the
        narrative reads in sequence regardless of completion order.

        Severity scope is configurable via settings.narrative_severities and
        defaults to ALL severities — this is an IR tool, so nothing is dropped
        from the narrative. (Set it to "critical,high" only if you explicitly
        want to trade coverage for speed.)
        """
        if not findings:
            return {}

        from app.config import get_settings
        import asyncio

        settings = get_settings()
        if not batch_size:
            batch_size = settings.narrative_batch_size
        concurrency = max(1, settings.narrative_concurrency)

        # Severity scope — defaults to every severity (full coverage).
        allowed = {
            s.strip().lower()
            for s in str(settings.narrative_severities).split(",")
            if s.strip()
        }
        narrative_findings = [
            f for f in findings
            if not allowed or str(f.get("severity", "")).lower() in allowed
        ]
        if not narrative_findings:
            narrative_findings = findings

        logger.info(
            f"Narrative pass: {len(narrative_findings)} findings selected "
            f"(severities: {','.join(sorted(allowed)) or 'all'}) from {len(findings)} total"
        )

        # Cluster over the FULL finding set BEFORE batching so cross-batch
        # clusters are still detected correctly.
        all_clusters = _cluster_findings_by_folder(findings)
        if all_clusters:
            logger.info(
                f"Narrative pass: {len(all_clusters)} same-folder cluster(s) detected "
                f"(e.g. multi-file tool installs) — will be flagged to the LLM per batch"
            )

        # Build batches that keep related findings together (same folder/tool,
        # MITRE technique, or entity) instead of slicing the flat list every
        # batch_size items — so one attack's findings land in one batch and the
        # model writes a coherent story instead of fragments.
        batches = group_findings_for_narrative(narrative_findings, batch_size)
        logger.info(
            f"Narrative pass: {len(narrative_findings)} findings in {len(batches)} batch(es) "
            f"of up to {batch_size} (grouped by relationship), concurrency={concurrency}"
        )

        sem = asyncio.Semaphore(concurrency)

        async def run_batch(batch_num: int, batch: list[dict]):
            batch_ids = {f["id"] for f in batch}
            # Only pass clusters that have at least one member in THIS batch —
            # a cluster split across batches still gets mentioned in each
            # relevant batch, so the LLM sees the connection no matter which
            # batch happens to contain which member.
            relevant_clusters = [
                c for c in all_clusters if batch_ids & set(c["finding_ids"])
            ]
            async with sem:
                return await self._generate_narrative_batch(
                    batch, attack_chains, context,
                    batch_num=batch_num, total_batches=len(batches),
                    clusters=relevant_clusters,
                )

        # Launch all batches; gather preserves input order, so batch_results
        # stays in narrative sequence even though they finish out of order.
        tasks = [run_batch(i, b) for i, b in enumerate(batches, start=1)]
        gathered = await asyncio.gather(*tasks, return_exceptions=True)

        batch_results = []
        for i, res in enumerate(gathered, start=1):
            if isinstance(res, Exception):
                logger.error(f"Narrative batch {i} failed: {res}")
                continue
            if res:
                batch_results.append(res)

        if not batch_results:
            return {}
        if len(batch_results) == 1:
            return await self._correct_overclaims(batch_results[0], findings)
        merged = self._merge_narrative_batches(batch_results)
        # Optionally fold the per-batch narratives into one coherent incident
        # story. Synthesis is additive: on any failure we keep `merged` (the
        # concatenated sections), so we never lose narrative to this step.
        if settings.narrative_synthesize:
            try:
                synthesized = await self._synthesize_narrative(merged, attack_chains, context)
                if synthesized:
                    story, mark, verdict = synthesized.partition("THREAT ASSESSMENT:")
                    if mark and story.strip():
                        synthesized = story.strip(" \n*#")
                        # The batches each judged only their own part, and
                        # joining those judgements contradicts itself.
                        merged["threat_assessment"] = verdict.strip(" \n*#")
                    merged["attack_narrative"] = synthesized
                    merged["synthesized"] = True
            except Exception as e:
                logger.warning(f"Narrative synthesis failed, keeping sections: {e}")
        return await self._correct_overclaims(merged, findings)

    async def correct_analysis_text(self, analysis: AnalysisResult, findings: list[dict]) -> None:
        """Reword, then label, what the summary claims beyond the findings."""
        from app.finding_gates import check_analysis_text
        fields = ("summary", "confidence_explanation")
        out = await self._correct_overclaims(
            {f: getattr(analysis, f) for f in fields}, findings, fields)
        for f in fields:
            setattr(analysis, f, out[f])
        left = check_analysis_text(analysis, findings)
        if left:
            logger.warning(f"Analysis summary: {left} overstated sentence(s) labelled")

    async def _correct_overclaims(self, narrative: dict, findings: list[dict],
                                  fields: tuple = ("attack_narrative", "threat_assessment")) -> dict:
        """Let the model reword sentences that claim more than the evidence shows.

        Optional: whatever is still wrong afterwards is labelled by
        finding_gates, whether or not this call worked."""
        from app.finding_gates import overclaims
        fields = [f for f in fields if narrative.get(f)]
        wrong = list(dict.fromkeys(
            pair for f in fields for pair in overclaims(str(narrative[f]), findings)))[:20]
        if not wrong:
            return narrative
        listing = "\n\n".join(f"{n}. {sentence}\nPROBLEM: {problem}"
                              for n, (sentence, problem) in enumerate(wrong, start=1))
        try:
            raw = await self._call_llm(CORRECTION_PROMPT, listing, temperature=0.1,
                                       timeout=get_settings().narrative_timeout,
                                       schema=CORRECTION_SCHEMA)
            answers = self._parse_json(raw).get("corrections") or []
        except Exception as e:
            logger.warning(f"Could not correct overstated sentences: {e}")
            return narrative
        out, fixed = dict(narrative), 0
        for item in answers if isinstance(answers, list) else []:
            number = item.get("number") if isinstance(item, dict) else None
            new = str(item.get("sentence") or "").strip() if number else ""
            if not isinstance(number, int) or not 1 <= number <= len(wrong) or not new:
                continue
            old = wrong[number - 1][0]
            # Same citations, similar length, and the problem really gone.
            if (set(re.findall(r"\b[A-Z]{1,2}\d{4,}\b", new))
                    != set(re.findall(r"\b[A-Z]{1,2}\d{4,}\b", old))
                    or len(new) > 2 * len(old) + 80 or overclaims(new, findings)):
                continue
            for f in fields:
                out[f] = str(out[f]).replace(old, new)
            fixed += 1
        logger.info(f"Checked {', '.join(fields)}: {len(wrong)} overstated sentence(s), {fixed} reworded")
        return out

    async def _generate_narrative_batch(
        self, findings: list[dict], attack_chains: list[str], context: str,
        batch_num: int = 1, total_batches: int = 1,
        clusters: list[dict] | None = None,
    ) -> dict:
        """Run one narrative pass over a single batch of findings."""
        finding_lines = []
        for f in findings:
            ev = f.get("evidence", {})
            locator = ev.get("locator", f.get("artifact", ""))
            finding_lines.append(
                f"[{f['id']}] {f['severity'].upper()} {f['title']} "
                f"(MITRE {f.get('mitre', 'N/A')}) — {f['description'][:150]} "
                f"[evidence: {locator}] {_strength(f)}"
                + (f"\n    logged: {_content_line(f)}" if ev.get("event_content") else "")
            )
        findings_text = "\n".join(finding_lines)
        chains_text = "\n".join(f"- {c}" for c in attack_chains) or "None detected"

        # Same-folder clusters — e.g. 4 separate "rare executable" findings
        # that are actually 4 binaries from one installed tool. Without this,
        # the narrative pass sees them as N isolated low-confidence items
        # (confirmed: this was exactly how a JWrapper remote-access install,
        # spread across 4 findings, got described as generic noise instead
        # of one coherent tool installation).
        cluster_text = ""
        if clusters:
            cluster_lines = [
                f"  • {c['count']}× findings share folder '{c['folder']}': "
                + ", ".join(f"[{i}]" for i in c["finding_ids"])
                for c in clusters
            ]
            cluster_text = (
                "\n\nIMPORTANT — these findings share a parent folder and very "
                "likely represent ONE installed tool or staging event, not "
                "independent occurrences. Treat each group as a single entity "
                "in your narrative, not as separate low-confidence items:\n"
                + "\n".join(cluster_lines)
            )

        batch_note = (
            f"\nNOTE: This is batch {batch_num} of {total_batches} covering a subset "
            f"of all findings in this incident — other batches cover the rest. Write "
            f"your narrative for THIS batch's findings only; do not assume these are "
            f"the only findings in the incident."
            if total_batches > 1 else ""
        )

        system = f"""You are a senior incident responder writing the analysis section of an IR report.
You are RIGOROUS about false positives — automated detections are leads, not conclusions.
{batch_note}

Given automated detection findings, produce a JSON object with:
{{
  "attack_narrative": "2-4 paragraph plain-language story of what likely happened, in logical order, referencing finding IDs like [F0001]. If the evidence is weak or ambiguous, SAY SO rather than inventing an attack.",
  "key_findings": [{{"finding_id": "F0001", "why_it_matters": "1-2 sentences", "recommended_action": "specific action", "assessment": "true_positive | likely_benign | needs_review"}}],
  "likely_false_positives": [{{"finding_id": "F0002", "reason": "why this is probably benign"}}],
  "threat_assessment": "1 paragraph: severity, attacker sophistication, likely objective — calibrated to the ACTUAL evidence strength",
  "confidence": 0.0-1.0
}}

Critical guidance to avoid false positives:
- Many Sigma matches are low-fidelity (a tool CAN be misused, not that it WAS). Weigh them lightly unless corroborated.
- A single finding type repeated many times (high occurrence count) is often noise or normal system behavior, not N separate attacks.
- Distinguish "an attacker did X" from "X is technically possible here". Only claim compromise when evidence corroborates across artifacts (e.g. process tree + network + log clearing together).
- If findings are mostly isolated medium-severity Sigma hits with no corroboration, the honest verdict is "suspicious indicators requiring review", NOT "active compromise".
- PERSISTENCE MECHANISMS (services, scheduled tasks, autorun/registry Run keys) deserve
  extra scrutiny regardless of the heuristic severity label — a "low" severity service
  binary in a suspicious path can be just as significant as a "high" severity one-off
  command, because persistence is how an attacker survives a reboot. Don't let the
  severity label alone determine how much attention a finding gets in your narrative.
- EVIDENCE STRENGTH is computed from independent sources, not guessed. CONFIRMED may be
  stated as fact. LIKELY needs "likely". SUSPECTED and UNCONFIRMED must be worded as
  open questions, never as what happened — whatever their severity.
- Reference finding IDs in brackets. Technical but readable. Output ONLY valid JSON.
- Use only finding IDs from the list below. They are checked.
- A script that is set up to send data does not prove that data was sent. Browser history
  is not credentials. Say "attempted" or "set up to" unless a finding shows the result."""

        # Reasoning models otherwise spend the whole token budget "thinking"
        # and never emit the JSON. For the narrative pass (formatting, not deep
        # reasoning) tell them to answer directly. Harmless for non-reasoning
        # models, which ignore the directive.
        from app.config import get_settings
        _settings = get_settings()
        if _settings.narrative_disable_thinking:
            system += "\n/no_think"

        user = f"""Analyst context: {context}

Detected attack chains:
{chains_text}
{cluster_text}

Findings{f' (batch {batch_num}/{total_batches})' if total_batches > 1 else ''}:
{findings_text}

Write the IR analysis as JSON. Be rigorous: separate corroborated true positives from
isolated low-confidence hits, and calibrate your confidence to the actual evidence."""

        try:
            logger.info(
                f"Narrative pass batch {batch_num}/{total_batches}: "
                f"analyzing {len(findings)} findings via LLM"
            )
            raw = await self._call_llm(
                system, user, temperature=0.2,
                timeout=_settings.narrative_timeout, schema=NARRATIVE_SCHEMA,
            )
            result = self._parse_json(raw)
            if result:
                logger.info(f"Narrative pass batch {batch_num}/{total_batches}: generated narrative")
            return result
        except Exception as e:
            logger.warning(f"Narrative generation failed for batch {batch_num}/{total_batches}: {e}")
            return {}

    async def _synthesize_narrative(self, merged: dict, attack_chains: list[str],
                                    context: str) -> str:
        """Fold the per-batch narratives into one coherent incident story.

        Input is the already-merged result (concatenated batch narratives +
        key findings), NOT the raw findings — so this is a small "summarise the
        summaries" call, fast even on a reasoning model. Returns the single
        narrative string, or "" to signal the caller to keep the sections.
        """
        sections = merged.get("attack_narrative", "")
        if not sections.strip():
            return ""

        # Give the synthesiser the key findings too, so it can anchor the story
        # in specific finding ids rather than vague prose.
        kf_lines = []
        for kf in merged.get("key_findings", [])[:40]:
            fid = kf.get("finding_id", "")
            why = kf.get("why_it_matters", "")
            if fid:
                kf_lines.append(f"[{fid}] {why}")
        kf_text = "\n".join(kf_lines) or "None highlighted."
        chains_text = "\n".join(f"- {c}" for c in attack_chains) or "None detected."

        system = (
            "You are a senior incident responder writing the FINAL attack "
            "narrative for an IR report. You are given several partial "
            "narratives, each written from a different subset of the findings, "
            "plus the key findings and detected attack chains. Your job is to "
            "synthesise them into ONE coherent story of the whole incident.\n\n"
            "Rules:\n"
            "- Lead with the most serious and best proven activity. Leave out routine "
            "events such as system starts and updates.\n"
            "- Write 3-6 connected paragraphs telling a single chronological/"
            "causal story, not a list of sections.\n"
            "- MERGE activity that the partial narratives describe separately "
            "but that is clearly the same attack (same tool, technique, host, "
            "or entity across batches). This is the whole point.\n"
            "- Reference finding ids in [brackets] so claims stay traceable.\n"
            "- If the partials disagree or evidence is thin, say so rather than "
            "inventing a clean story.\n"
            "- Do NOT introduce findings or facts not present in the inputs.\n"
            "- Keep the certainty of the inputs: do not turn 'likely' or 'suspected' "
            "into fact. A script set up to send data does not prove that data was "
            "sent, and browser history is not credentials.\n"
            "- After the narrative write a line containing only THREAT ASSESSMENT: and then "
            "one short paragraph: how serious this is, what is still unproven, and what "
            "would settle it. One consistent judgement for the whole incident.\n"
            "- Output ONLY that text. No JSON, no other headings, no preamble."
        )
        if get_settings().narrative_disable_thinking:
            system += "\n/no_think"

        user = (
            f"Analyst context: {context or 'N/A'}\n\n"
            f"Detected attack chains:\n{chains_text}\n\n"
            f"Key findings:\n{kf_text}\n\n"
            f"Partial narratives to synthesise:\n{sections}\n\n"
            "Write the single coherent incident narrative now."
        )

        raw = await self._call_llm(
            system, user, temperature=0.3,
            timeout=get_settings().narrative_timeout,
        )
        # The synthesiser returns prose, not JSON — but a reasoning model may
        # still wrap it in a <think> block, so strip that the same way.
        text = raw.strip()
        if "<think>" in text:
            if "</think>" in text:
                text = text.split("</think>", 1)[1].strip()
            else:
                text = text.split("<think>", 1)[1].strip()
        # Guard against the model echoing JSON despite instructions.
        if text.startswith("{") or text.startswith("```"):
            return ""
        return text

    @staticmethod
    def _merge_narrative_batches(batch_results: list[dict]) -> dict:
        """
        Merge multiple per-batch narratives into one coherent result.

        Narratives are concatenated with batch separators (each batch saw a
        different slice of findings, so its narrative is only valid for that
        slice — presenting them as distinct sections is more honest than
        trying to algorithmically blend prose written by separate LLM calls).
        key_findings and likely_false_positives are simple list unions since
        finding_ids are unique across batches. Confidence is averaged.
        """
        narratives = [r.get("attack_narrative", "") for r in batch_results if r.get("attack_narrative")]
        merged_narrative = "\n\n---\n\n".join(
            f"[Findings batch {i+1}]\n{n}" for i, n in enumerate(narratives)
        )

        key_findings = []
        false_positives = []
        threat_assessments = []
        confidences = []
        for r in batch_results:
            key_findings.extend(r.get("key_findings", []))
            false_positives.extend(r.get("likely_false_positives", []))
            if r.get("threat_assessment"):
                threat_assessments.append(r["threat_assessment"])
            if isinstance(r.get("confidence"), (int, float)):
                confidences.append(r["confidence"])

        return {
            "attack_narrative": merged_narrative,
            "key_findings": key_findings,
            "likely_false_positives": false_positives,
            "threat_assessment": " ".join(threat_assessments),
            "confidence": sum(confidences) / len(confidences) if confidences else 0.5,
            "batched": True,
            "batch_count": len(batch_results),
        }

    def _parse_json(self, text: str) -> dict:
        """Safely parse JSON from LLM output."""
        cleaned = text.strip()

        # Reasoning models (DeepSeek-R1, QwQ, etc.) emit a <think>...</think>
        # chain-of-thought block BEFORE the actual answer. That block is prose,
        # often containing stray '{' '}' characters, so it both (a) makes the
        # response not start with JSON and (b) confuses a greedy { ... } regex
        # into grabbing the wrong span. Strip it before doing anything else.
        # Handles a closed block, and the degenerate case where the model only
        # opened <think> and we keep everything after it.
        if "<think>" in cleaned:
            if "</think>" in cleaned:
                cleaned = cleaned.split("</think>", 1)[1].strip()
            else:
                cleaned = cleaned.split("<think>", 1)[1].strip()

        # Strip ```json fences if present.
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
            cleaned = re.sub(r"\s*```$", "", cleaned)

        try:
            return json.loads(cleaned)
        except json.JSONDecodeError as e:
            logger.warning(f"JSON parse failed: {e}")
            # Prefer a brace-balanced extraction over a greedy regex: scan for
            # the first '{' and walk to its matching '}', respecting strings
            # and escapes. This survives reasoning text or trailing prose that
            # contains unbalanced braces, which the old r'\{[\s\S]*\}' caught
            # wrongly (it grabbed from the first '{' to the LAST '}' anywhere).
            candidate = self._extract_balanced_json(cleaned)
            if candidate is None:
                match = re.search(r'\{[\s\S]*\}', cleaned)
                candidate = match.group() if match else None
            if candidate:
                try:
                    parsed = json.loads(candidate)
                    # Guard against the balanced extractor having grabbed a
                    # NESTED object (e.g. the first {...} inside an "iocs":[...]
                    # array) that happens to be valid JSON but is only a
                    # fragment of the real answer. If repairing the full text
                    # yields a strictly richer object, prefer that. This is the
                    # 0-IOC/0-MITRE regression: a valid inner fragment was being
                    # returned as the whole analysis.
                    if isinstance(parsed, dict):
                        try:
                            from json_repair import repair_json
                            full = repair_json(cleaned, return_objects=True)
                            if isinstance(full, dict) and len(full) > len(parsed):
                                logger.info(
                                    f"JSON: full-text repair richer than extracted "
                                    f"fragment ({len(full)} vs {len(parsed)} keys)")
                                return full
                        except Exception:
                            pass
                    return parsed
                except json.JSONDecodeError as e2:
                    # Smaller/weaker local models sometimes emit a raw
                    # newline/tab/control character inside a JSON string
                    # value instead of properly escaping it (e.g. a literal
                    # line break in the middle of "attack_narrative": "..."
                    # text) — valid per how the model "meant" it, but
                    # invalid per the JSON spec, which json.loads() (and
                    # Python's json.JSONDecodeError "Invalid control
                    # character" message) correctly rejects. Escaping
                    # control characters that appear strictly INSIDE a
                    # quoted string (not the structural whitespace between
                    # JSON tokens) recovers these without silently
                    # corrupting otherwise-valid JSON.
                    if "control character" in str(e2).lower():
                        sanitized = self._escape_control_chars_in_strings(candidate)
                        try:
                            result = json.loads(sanitized)
                            logger.info("JSON recovered after escaping control characters in string values")
                            return result
                        except json.JSONDecodeError:
                            pass

            # Last resort: json-repair fixes structural mistakes the model
            # sometimes makes (a missing ':'/',', an unclosed quote, a trailing
            # comma, a truncated tail) that none of the above handles. Tried
            # last because it's the most permissive (and slowest) path; strict
            # json.loads wins whenever the output is already valid.
            #
            # Try it on BOTH the brace-extracted candidate AND the full cleaned
            # text, then keep whichever yields the richer object. The balanced
            # extractor can stop at the first complete-looking '}' and hand
            # json-repair a fragment that parses but is missing everything after
            # it (this is what produced the empty 0-IOC/0-MITRE result); the
            # full text often repairs to the complete object.
            try:
                from json_repair import repair_json
                best: dict = {}
                for source in (candidate, cleaned):
                    if not source:
                        continue
                    try:
                        cand = repair_json(source, return_objects=True)
                    except Exception:
                        continue
                    if isinstance(cand, dict) and len(cand) > len(best):
                        best = cand
                if best:
                    logger.info(
                        f"JSON recovered via json-repair ({len(best)} keys)")
                    return best
            except Exception as e3:
                logger.debug(f"json-repair could not recover output: {e3}")

            logger.warning("JSON unrecoverable — returning empty result")
            return {}

    @staticmethod
    def _extract_balanced_json(text: str) -> str | None:
        """
        Return the first brace-balanced {...} span that actually parses as
        JSON, or None.

        Reasoning text before the real answer can contain balanced-but-junk
        braces like '{stray}'. So we don't just return the first balanced
        span — we try each candidate (scanning successive '{' positions) and
        return the first one json.loads() accepts. This skips prose braces and
        lands on the real object.
        """
        search_from = 0
        while True:
            start = text.find("{", search_from)
            if start == -1:
                return None
            depth = 0
            in_string = False
            escape_next = False
            end = -1
            for i in range(start, len(text)):
                ch = text[i]
                if escape_next:
                    escape_next = False
                    continue
                if ch == "\\":
                    escape_next = True
                    continue
                if ch == '"':
                    in_string = not in_string
                    continue
                if in_string:
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            if end != -1:
                candidate = text[start:end + 1]
                try:
                    json.loads(candidate)
                    return candidate  # parses cleanly — this is the one
                except json.JSONDecodeError:
                    pass  # balanced but not valid JSON (e.g. '{stray}') — keep looking
            # Advance past this '{' and try the next candidate.
            search_from = start + 1

    @staticmethod
    def _escape_control_chars_in_strings(text: str) -> str:
        """
        Walk the text and escape raw control characters (newline, tab,
        carriage return) ONLY when inside a JSON string (between unescaped
        double quotes) — leaves structural JSON whitespace alone so
        indentation/formatting between tokens isn't disturbed.
        """
        out = []
        in_string = False
        escape_next = False
        for ch in text:
            if escape_next:
                out.append(ch)
                escape_next = False
                continue
            if ch == "\\":
                out.append(ch)
                escape_next = True
                continue
            if ch == '"':
                in_string = not in_string
                out.append(ch)
                continue
            if in_string and ch == "\n":
                out.append("\\n")
                continue
            if in_string and ch == "\t":
                out.append("\\t")
                continue
            if in_string and ch == "\r":
                out.append("\\r")
                continue
            out.append(ch)
        return "".join(out)

    async def analyze(self, forensic_data: str, context: str = "",
                      data_type: str = "general") -> tuple[AnalysisResult, list[EscalationItem]]:
        """
        Run primary analysis on the local LLM.

        Returns:
            tuple of (AnalysisResult, list of EscalationItems needing cloud review)
        """
        limit, retried_empty = get_settings().llm_context_chars, False
        while True:
            shown, left_out = fit_text(forensic_data, limit)
            smaller = min(limit, len(forensic_data)) // 2
            note = (f"\n\nNOT SHOWN, because it did not fit: {left_out}. "
                    "Do not conclude that something is absent." if left_out else "")
            user_message = f"""Analyze this forensic data.

Data type: {data_type}
{f"Analyst context: {context}" if context else ""}

--- BEGIN DATA ---
{shown}
--- END DATA ---{note}"""

            logger.info(f"Local analysis: sending {len(shown)} of {len(forensic_data)} chars to LM Studio")
            try:
                # Shortened here, between findings, and not blindly by the client.
                raw = await self._call_llm(ANALYSIS_SYSTEM_PROMPT, user_message,
                                           allow_truncation=False)
            except ContextTooLongError as exc:
                if smaller < MIN_CONTEXT_CHARS:
                    raise
                logger.warning(f"Local analysis: the data does not fit ({exc}). "
                               f"Trying with {smaller} characters.")
                limit = smaller
                continue
            logger.info(f"Local analysis: received {len(raw)} chars")
            data = self._parse_json(raw)
            # The data can fit and still leave no room for the answer.
            if data or retried_empty or smaller < MIN_CONTEXT_CHARS:
                break
            logger.warning(f"Local analysis: no usable answer. Trying once with {smaller} characters.")
            retried_empty, limit = True, smaller
        if left_out:
            logger.warning(f"Local analysis: the model was not shown {left_out}")

        if not data:
            return AnalysisResult(
                summary="Local analysis failed to produce structured output",
                severity=Severity.INFO,
                raw_response=raw,
            ), []

        # Build IOCs
        iocs = []
        for ioc_data in data.get("iocs", []):
            try:
                iocs.append(IOC(**ioc_data))
            except Exception:
                continue

        # Build MITRE techniques
        techniques = []
        for tech_data in data.get("mitre_techniques", []):
            try:
                techniques.append(MITRETechnique(**tech_data))
            except Exception:
                continue

        # Build timeline
        timeline = []
        for entry_data in data.get("timeline", []):
            try:
                timeline.append(TimelineEntry(**entry_data))
            except Exception:
                continue

        # Severity
        try:
            severity = Severity(data.get("severity", "medium").lower())
        except ValueError:
            severity = Severity.MEDIUM

        explanation = str(data.get("confidence_explanation") or "")
        if left_out:
            explanation = (f"The language model was not shown {left_out}: the text did not fit. "
                           + explanation).strip()

        analysis = AnalysisResult(
            summary=data.get("summary", ""),
            severity=severity,
            iocs=iocs,
            mitre_techniques=techniques,
            recommendations=data.get("recommendations", []),
            timeline=timeline,
            overall_confidence=data.get("overall_confidence", 0.5),
            confidence_explanation=explanation,
            raw_response=raw,
        )

        # Extract escalation items (knowledge gaps)
        escalation_items = []
        for gap in data.get("knowledge_gaps", []):
            try:
                escalation_items.append(EscalationItem(
                    question=gap["question"],
                    category=gap.get("category", "general"),
                    context=gap.get("context", ""),
                    priority=gap.get("priority", "medium"),
                ))
            except Exception:
                continue

        # Also escalate low-confidence IOCs
        for ioc in iocs:
            if ioc.confidence < 0.5 and ioc.type in ("hash_md5", "hash_sha256", "domain", "ip"):
                escalation_items.append(EscalationItem(
                    question=f"Is this {ioc.type} known malicious? Value: {ioc.value}",
                    category="threat_intel",
                    context=ioc.context,
                    priority="high" if ioc.type.startswith("hash") else "medium",
                ))

        # Escalate low-confidence MITRE techniques
        for tech in techniques:
            if tech.confidence < 0.5:
                escalation_items.append(EscalationItem(
                    question=f"Confirm {tech.technique_id} ({TECHNIQUE_NAMES.get(tech.technique_id, tech.technique_name)}): {tech.evidence}",
                    category="attribution",
                    context=tech.evidence,
                    priority="medium",
                ))

        logger.info(
            f"Local analysis complete: {len(iocs)} IOCs, {len(techniques)} MITRE techniques, "
            f"{len(escalation_items)} items flagged for escalation, "
            f"overall confidence: {analysis.overall_confidence}"
        )

        return analysis, escalation_items

    async def try_answer_gaps(self, gaps: list[EscalationItem],
                               analysis_context: str) -> list[EscalationItem]:
        """
        Second local pass — try to answer knowledge gaps with more focused prompts.
        Returns only the gaps that still need cloud escalation.
        """
        if not gaps:
            return []

        questions = "\n".join(
            f"{i}. [{g.category}] {g.question}"
            for i, g in enumerate(gaps)
        )

        user_msg = f"""Based on this incident context:
{analysis_context[:5000]}

Try to answer these specific questions:
{questions}"""

        try:
            raw = await self._call_llm(ENRICHMENT_PROMPT, user_msg, max_tokens=3000)
            data = self._parse_json(raw)

            remaining = []
            for answer in data.get("answers", []):
                idx = answer.get("question_index", -1)
                if 0 <= idx < len(gaps):
                    text = str(answer.get("answer") or "").strip()
                    if (answer.get("still_needs_cloud", True)
                            or text.strip(" .").upper() in ("", "UNKNOWN", "N/A", "NONE")):
                        remaining.append(gaps[idx])
                    else:
                        # Local model answered it — store the answer
                        gaps[idx].local_answer = answer.get("answer", "")
                        gaps[idx].resolved_locally = True

            # Add any gaps that weren't addressed
            addressed_indices = {a.get("question_index") for a in data.get("answers", [])}
            for i, gap in enumerate(gaps):
                if i not in addressed_indices:
                    remaining.append(gap)

            logger.info(
                f"Second local pass: {len(gaps) - len(remaining)} gaps resolved locally, "
                f"{len(remaining)} still need cloud"
            )
            return remaining

        except Exception as e:
            logger.warning(f"Second local pass failed: {e}, escalating all gaps")
            return gaps

    async def health_check(self) -> bool:
        """Check if LM Studio is running and has a model loaded."""
        return await self.lm.health_check()

    async def get_loaded_model(self) -> str | None:
        """Return the currently loaded model name in LM Studio."""
        return await self.lm.get_loaded_model()