"""
Sigma Rule Engine — loads and applies Sigma detection rules.

Sigma is the open standard for SIEM detection rules (https://github.com/SigmaHQ/sigma).
This module loads Sigma YAML rules and matches them against parsed artifact rows,
giving the platform access to thousands of community-maintained detections.

Drop any .yml Sigma rules into ./sigma_rules/ and they're loaded automatically.

Sigma rule structure (simplified):
    title: Suspicious PowerShell Download
    level: high
    tags: [attack.execution, attack.t1059.001]
    logsource:
        product: windows
        category: process_creation
    detection:
        selection:
            Image|endswith: powershell.exe
            CommandLine|contains:
                - DownloadString
                - Net.WebClient
        condition: selection

We implement a practical subset of the Sigma spec that covers the vast
majority of process/file/registry/network rules:
  - field modifiers: contains, startswith, endswith, all, re, (none = equals)
  - selections with lists (OR) and dicts (AND)
  - conditions: selection, sel1 and sel2, sel1 or sel2,
    not filter, selection and not filter, 1 of selection*, all of selection*
"""

import base64
import ipaddress
import re
import logging
from functools import lru_cache
from pathlib import Path

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

logger = logging.getLogger(__name__)


# Map Sigma logsource categories to our artifact key patterns
LOGSOURCE_TO_ARTIFACT = {
    "process_creation": ["pslist", "process", "pstree", "4688", "sysmon"],
    "network_connection": ["netstat", "network", "connection", "sysmon"],
    "registry_set": ["registry", "run", "autorun"],
    "registry_event": ["registry", "run", "autorun"],
    "registry_add": ["registry", "run", "autorun"],
    "file_event": ["file", "matches", "searchglobs", "upload", "lnk"],
    "image_load": ["sysmon", "dll"],
    "scheduled_task": ["task", "scheduledtask", "schtasks"],
    "service_creation": ["service", "7045", "executable"],
    "ps_script": ["powershell", "4104", "scriptblock"],
    "ps_module": ["powershell", "4103"],
    "security": ["eventlog", "security", "evtx"],
    "system": ["eventlog", "system", "evtx"],
}

# Which events a category means, for rules that don't name the log themselves
# (SigmaHQ and our own; the Hayabusa set names it in every rule).
_SYSMON = "microsoft-windows-sysmon/operational"
_PSH = "microsoft-windows-powershell/operational"
CATEGORY_EVENTS = {
    "process_creation": {_SYSMON: {1}, "security": {4688}},
    "network_connection": {_SYSMON: {3}}, "driver_load": {_SYSMON: {6}},
    "image_load": {_SYSMON: {7}}, "create_remote_thread": {_SYSMON: {8}},
    "process_access": {_SYSMON: {10}}, "file_event": {_SYSMON: {11}},
    "registry_add": {_SYSMON: {12}}, "registry_delete": {_SYSMON: {12}},
    "registry_set": {_SYSMON: {13}}, "registry_event": {_SYSMON: {12, 13, 14}},
    "pipe_created": {_SYSMON: {17, 18}}, "dns_query": {_SYSMON: {22}},
    "ps_script": {_PSH: {4104}}, "ps_module": {_PSH: {4103}},
}

# Common Sigma field → our parsed field name variations
FIELD_ALIASES = {
    "Image": ["Image", "Exe", "Path", "ExecutablePath", "NewProcessName", "path", "name", "Name"],
    "CommandLine": ["CommandLine", "cmdline", "Cmd", "ProcessCommandLine", "Arguments"],
    "ParentImage": ["ParentImage", "ParentProcessName", "parent_path"],
    "ParentCommandLine": ["ParentCommandLine", "parent_cmdline"],
    "TargetFilename": ["TargetFilename", "FullPath", "path", "Path", "OSPath", "FileName"],
    "Image|endswith": ["Image", "Exe", "Path", "name", "Name"],
    "DestinationPort": ["DestinationPort", "RemotePort", "remote_port", "Raddr"],
    "DestinationIp": ["DestinationIp", "RemoteAddress", "remote", "Raddr"],
    "SourceIp": ["SourceIp", "LocalAddress", "local", "Laddr"],
    "User": ["User", "Username", "user", "account", "SubjectUserName", "TargetUserName"],
    "ServiceName": ["ServiceName", "Name", "name"],
    "ServiceFileName": ["ServiceFileName", "PathName", "ImagePath", "image_path", "path", "ImagePath"],
    "TargetObject": ["TargetObject", "key", "Key", "FullPath"],
    "Details": ["Details", "value", "Value", "Data"],
    "EventID": ["EventID", "event_id", "Id", "ID", "EventId"],
    "Channel": ["Channel", "channel", "LogName", "log_name", "artifact"],
    "Provider": ["Provider", "Provider_Name", "ProviderName", "provider", "SourceName"],
    "ScriptBlockText": ["ScriptBlockText", "data", "Message", "message", "Path"],
    "TaskName": ["TaskName", "Name", "name"],
    "CommandName": ["Command", "command", "Action"],
    "ParentProcessName": ["ParentProcessName", "ParentImage", "parent_path"],
    "NewProcessName": ["NewProcessName", "Image", "Exe", "path"],
    "OriginalFileName": ["OriginalFileName", "original_filename"],
    "Hashes": ["Hashes", "Hash", "sha256", "SHA256", "md5", "MD5"],
    "IntegrityLevel": ["IntegrityLevel", "integrity_level"],
    "LogonType": ["LogonType", "logon_type"],
    "TargetImage": ["TargetImage", "target_image"],
    "SourceImage": ["SourceImage", "source_image"],
    "QueryName": ["QueryName", "query_name", "query"],
    "DestinationHostname": ["DestinationHostname", "dest_hostname", "remote"],
}


@lru_cache(maxsize=50_000)
def _sigma_value(value: str):
    """A Sigma value: plain text, or a pattern when it has wildcards (* and ?).
    A backslash before *, ? or another backslash takes away its meaning."""
    parts, plain, i, wild = [], "", 0, False
    while i < len(value):
        c = value[i]
        if c == "\\" and value[i + 1:i + 2] in ("*", "?", "\\") and value[i + 1:]:
            c, i = value[i + 1], i + 1
            plain += c
            parts.append(re.escape(c.replace("\\", "/")))
        elif c in "*?":
            wild = True
            parts.append(".*" if c == "*" else ".")
        else:
            plain += c
            parts.append(re.escape(c.replace("\\", "/")))
        i += 1
    return "".join(parts) if wild else None, plain


def _norm(text: str) -> str:
    """Lower case, and one kind of slash, so C:\\x and C:/x are the same path."""
    return text.lower().replace("\\", "/")


class _Event:
    """One event, with every looked-up field prepared once for all rules."""
    __slots__ = ("row", "_lower", "_fields", "_text")

    def __init__(self, row: dict):
        self.row, self._lower, self._fields, self._text = row, None, {}, None

    def field(self, name: str) -> tuple | None:
        """(value as text, the same normalised), or None when absent."""
        if name not in self._fields:
            value = self._find(name)
            text = None if value is None else str(value)
            self._fields[name] = None if text is None else (text, _norm(text))
        return self._fields[name]

    def _find(self, name: str):
        row = self.row
        if name in row:
            return row[name]
        for alias in FIELD_ALIASES.get(name, ()):
            if alias in row:
                return row[alias]
        if self._lower is None:
            self._lower = {}
            for k, v in row.items():
                self._lower.setdefault(str(k).lower(), v)
        if name.lower() in self._lower:
            return self._lower[name.lower()]
        # For process rules, fall back to the whole row for these fields.
        return str(row) if name in ("CommandLine", "Image", "ScriptBlockText") else None

    def text(self) -> tuple:
        if self._text is None:
            joined = " ".join(str(v) for v in self.row.values())
            self._text = (joined, _norm(joined))
        return self._text


def _selection_test(selection):
    """selection -> function(event) -> bool."""
    if isinstance(selection, list):         # any of them
        tests = [_selection_test(s) for s in selection]
        return lambda e: any(t(e) for t in tests)
    if isinstance(selection, dict):         # all fields
        tests = [_field_test(spec, expected) for spec, expected in selection.items()]
        if len(tests) == 1:
            return tests[0]

        def every(event):                   # a plain loop: this runs millions of times
            for test in tests:
                if not test(event):
                    return False
            return True
        return every
    if isinstance(selection, str):          # a keyword, anywhere in the event
        test = _value_test(selection, ("contains",))
        return lambda e: test(*e.text())
    return lambda e: False


def _field_test(spec: str, expected):
    name, *modifiers = spec.split("|")
    unknown = set(modifiers) - _MODIFIERS
    if unknown:
        # Ignoring one makes the test false, and inside "not filter" that means
        # an alarm for every event. Better to say the rule is off.
        raise ValueError(f"modifier not supported: {', '.join(sorted(unknown))}")
    values = expected if isinstance(expected, list) else [expected]
    if "fieldref" in modifiers:             # compare with another field
        def same(event):
            found, other = event.field(name), event.field(str(expected))
            if not found or not other or not other[1]:
                return False
            if "endswith" in modifiers:
                return found[1].endswith(other[1])
            if "startswith" in modifiers:
                return found[1].startswith(other[1])
            return other[1] in found[1] if "contains" in modifiers else found[1] == other[1]
        return same
    tests = [_value_test(str(v), modifiers) for v in values if v is not None]
    absent = any(v is None for v in values)     # "Field: null" = absent or empty
    combine = all if "all" in modifiers else any
    only = tests[0] if len(tests) == 1 else None

    def test(event):
        found = event.field(name)
        if found is None or found[0] == "":
            if absent:
                return True
            if found is None:
                return False
        if only:
            return only(*found)
        return combine(t(*found) for t in tests) if tests else False
    return test


def _value_test(expected: str, modifiers):
    """One expected value -> function(text, normalised text) -> bool."""
    if "re" in modifiers:
        try:
            search = re.compile(expected, re.IGNORECASE).search
        except re.error:
            return lambda text, norm: False
        return lambda text, norm: search(text) is not None
    if "base64offset" in modifiers:
        # The text can start at any of three positions inside a Base64 string.
        raw = expected.encode("utf-16-le" if {"wide", "utf16le"} & set(modifiers) else "utf-8")
        forms = [base64.b64encode(b" " * n + raw).decode()[(0, 2, 3)[n]:
                 (None, -3, -2)[(len(raw) + n) % 3]] for n in range(3)]
        return lambda text, norm: any(f in text for f in forms)
    if "cidr" in modifiers:
        try:
            network = ipaddress.ip_network(expected.strip(), strict=False)
        except ValueError:
            return lambda text, norm: False
        return lambda text, norm: _in_network(text, network)

    pattern, plain = _sigma_value(expected)
    contains, starts, ends = ("contains" in modifiers, "startswith" in modifiers, "endswith" in modifiers)
    dash = "windash" in modifiers           # -x, /x and –x are the same switch
    if pattern is not None:
        if dash:
            pattern = re.sub(r"(?<=\\ )(?:\\-|/|\u2013|\u2014)", "[-/\u2013\u2014]", pattern)
        find = re.compile(("" if contains or ends else r"\A") + "(?:" + pattern + ")"
                          + ("" if contains or starts else r"\Z"), re.I | re.S).search
        return lambda text, norm: find(norm) is not None
    if "\\\\" in plain:
        # A network path (\\\\server). With one kind of slash it would also match
        # the // of every web address, so compare it as written.
        want = plain.lower()
        where = (str.__contains__ if contains else str.startswith if starts
                 else str.endswith if ends else str.__eq__)
        return lambda text, norm: where(text.lower(), want)
    want = _norm(plain)
    if dash:
        want = _DASHES.sub("-", want)
        if contains:
            return lambda text, norm: want in _DASHES.sub("-", norm)
        if ends:
            return lambda text, norm: _DASHES.sub("-", norm).endswith(want)
    if contains:
        return lambda text, norm: want in norm
    if starts:
        return lambda text, norm: norm.startswith(want)
    if ends:
        return lambda text, norm: norm.endswith(want)
    try:
        number = float(plain)               # EventID: 4688 matches "4688"
    except ValueError:
        return lambda text, norm: norm == want

    def equals(text, norm):
        if norm == want:
            return True
        if text.isdecimal() and plain.isdecimal() and text[0] != "0" != plain[0]:
            return False                    # two whole numbers written differently
        try:
            return float(text) == number
        except ValueError:
            return False
    return equals


_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "windash", "fieldref",
              "base64offset", "wide", "utf16le"}
_DASHES = re.compile("[/\u2013\u2014]")


def _in_network(text: str, network) -> bool:
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    return address.version == network.version and address in network


class SigmaRule:
    """A parsed Sigma rule ready for matching."""

    def __init__(self, raw: dict, source_file: str = ""):
        self.raw = raw
        self.source_file = source_file
        self.title = raw.get("title", "Untitled Sigma rule")
        self.id = raw.get("id", "")
        self.level = raw.get("level", "medium")
        self.description = raw.get("description", "")
        self.tags = raw.get("tags") or []
        self.status = raw.get("status", "")

        logsource = raw.get("logsource") or {}
        if not isinstance(logsource, dict):
            logsource = {}
        self.category = logsource.get("category", "")
        self.product = logsource.get("product", "")
        self.service = logsource.get("service", "")

        self.detection = raw.get("detection") or {}
        if not isinstance(self.detection, dict):
            self.detection = {}
        self.condition = self.detection.get("condition", "")
        self._required_fields = None  # lazily computed + cached
        self._program = None          # the same

        # Aggregation rules (Sigma "near"/correlation syntax) use a pipe to a
        # count/sum/etc. over a GROUP, e.g.
        #   "selection | count() by ServiceName < 5"
        #   "selection | near other within 30s"
        # These can't be evaluated per-row — they need grouping/correlation
        # across the whole dataset — so this row-based engine can't support
        # them. We flag them once here and skip at load time, rather than
        # failing closed on every single row (which floods the logs). Any
        # condition containing an aggregation pipe ("| count", "| near", etc.)
        # qualifies.
        self.is_aggregation = bool(
            re.search(r"\|\s*(count|sum|avg|min|max|near|values|base64)",
                      self.condition, re.IGNORECASE)
        )

        self.log_events = self._log_events()

        # Extract MITRE technique from tags
        self.mitre = ""
        for tag in self.tags:
            m = re.match(r"attack\.t(\d+(?:\.\d+)?)", str(tag), re.IGNORECASE)
            if m:
                self.mitre = f"T{m.group(1)}"
                break

    def _log_events(self) -> dict | None:
        """{log name: event ids, or None for all} this rule can match, or None
        when it does not say. Read only from a selection that must be true for
        the whole rule, so leaving other events out cannot lose a match."""
        first = re.match(r"\s*(\w+)\s*(?:$|and\b)", self.condition, re.I)
        base = self.detection.get(first.group(1)) if first else None
        if (isinstance(base, dict) and base.get("Channel")
                and not re.search(r"\bor\b", re.sub(r"\([^()]*\)", "", self.condition), re.I)):
            def listed(value):
                return value if isinstance(value, list) else [value]
            try:
                ids = {int(i) for i in listed(base["EventID"])} if "EventID" in base else None
            except (TypeError, ValueError):
                ids = None
            return {str(c).lower(): ids for c in listed(base["Channel"])}
        return CATEGORY_EVENTS.get(self.category)

    def applies_to_event(self, artifact_key: str, log: str, event_id: int | None) -> bool:
        """Does this rule concern this event? Decided by the log and event id
        written in the record, not by what the file happens to be called."""
        if self.log_events is not None:
            ids = self.log_events.get(log, ())
            return ids is None or event_id in ids
        return self.applies_to_artifact(artifact_key) or self.applies_to_artifact(log)

    def applies_to_artifact(self, artifact_key: str) -> bool:
        """Check if this rule's logsource matches the artifact type."""
        artifact_lower = artifact_key.lower()
        patterns = LOGSOURCE_TO_ARTIFACT.get(self.category, [])
        if patterns:
            return any(p in artifact_lower for p in patterns)
        # No category mapping. Only consider it applicable if the rule has a
        # service that names a specific channel matching the artifact. We do
        # NOT blanket-match every windows rule to every artifact — that made
        # thousands of process rules scan every event log (massive slowdown
        # and false positives).
        if self.service:
            return self.service.lower().replace("-", "") in artifact_lower.replace("-", "")
        # Category-less, service-less rules are too generic to apply safely.
        return False

    def required_fields(self) -> set:
        """The set of field names this rule actually inspects (cached)."""
        if self._required_fields is not None:
            return self._required_fields
        fields = set()
        def walk(sel):
            if isinstance(sel, dict):
                for k in sel:
                    if k != "condition":
                        fields.add(k.split("|")[0].lower())
            elif isinstance(sel, list):
                for item in sel:
                    walk(item)
        for name, val in self.detection.items():
            if name != "condition":
                walk(val)
        self._required_fields = fields
        return fields

    # Fields that carry the actual malicious signal in a process rule.
    # If a rule keys on any of these, the row must HAVE at least one of them —
    # otherwise we'd match a state-snapshot row (PsList: Name/Image only, no
    # command line or parent) on the image name alone, which fires Ryuk/Mint
    # Sandstorm/etc. on benign svchost.exe & lsass.exe. (Major false positives.)
    DISCRIMINATOR_FIELDS = {
        "commandline", "parentimage", "parentcommandline",
        "originalfilename", "targetfilename", "imageloaded",
        "scriptblocktext", "parentprocessname", "processcommandline",
    }
    DISCRIMINATOR_ALIASES = {
        "commandline", "cmdline", "processcommandline",
        "parentimage", "parentprocessname", "parentcommandline",
        "originalfilename", "targetfilename", "imageloaded",
        "scriptblocktext",
    }

    def only_says_it_happened(self) -> bool:
        """A Sysmon rule that asks for nothing but an event number: "a thread
        was created in another process". Windows does that all day. Our own
        Sysmon checks look at who did it to whom."""
        return (bool(self.log_events) and set(self.log_events) == {_SYSMON}
                and self.required_fields() <= {"channel", "eventid", "rulename"})

    def could_match_fields(self, row_fields: set) -> bool:
        """
        Cheap field-presence pre-check, given a row's lowercased field-name set.

        Returns False when this rule provably cannot match the row (no shared
        inspected field, or a missing discriminator field). The caller computes
        `row_fields` ONCE per row and reuses it across all rules, avoiding the
        per-rule recomputation that match_row() would otherwise do on every
        (row x rule) pair. This is a pure performance gate — it never turns a
        non-match into a match, so detection results are identical.
        """
        req = self.required_fields()
        if req:
            if not (req & row_fields) and not self._has_aliased_field(req, row_fields):
                return False
        rule_discriminators = req & self.DISCRIMINATOR_FIELDS
        if rule_discriminators:
            if not (self.DISCRIMINATOR_ALIASES & row_fields):
                return False
        return True

    def match_row(self, row: dict) -> bool:
        """Evaluate this rule's detection logic against a single row."""
        if not isinstance(row, dict):
            return False
        # Fast pre-filter (shared with the engine's per-row gate).
        if not self.could_match_fields({str(k).lower() for k in row}):
            return False
        return self.matches(_Event(row))

    def matches(self, event: "_Event") -> bool:
        """The rule's logic, for an event that passed could_match_fields().
        Selections are evaluated only when the condition needs them."""
        if self._program is None:
            self._program = self._compile()
        code, tests = self._program
        if code is None:
            return False
        known: dict[int, bool] = {}

        def S(i: int) -> bool:
            if i not in known:
                known[i] = tests[i](event)
            return known[i]

        return bool(code(S))

    def _compile(self) -> tuple:
        """(condition as code, one test per selection). Done once per rule:
        doing this work again for every event took hours on a large log."""
        names = [n for n in self.detection if n != "condition"]
        try:
            tests = [_selection_test(self.detection[n]) for n in names]
        except ValueError as exc:
            logger.debug(f"Sigma rule is off: {self.title}: {exc}")
            return None, []
        index = {n.lower(): i for i, n in enumerate(names)}

        def quantifier(match):
            pattern = match.group(2).strip().rstrip("*")
            chosen = [i for n, i in index.items() if pattern == "them" or n.startswith(pattern)]
            word = " and " if match.group(1) == "all" else " or "
            return "(" + word.join(f"S({i})" for i in chosen) + ")" if chosen else "False"

        # Quantifiers first, so that they work inside parentheses and next to
        # and/or/not ('selection and ( all of child_* )').
        expr = re.sub(r"\b(1|any|all)\s+of\s+([a-z0-9_*]+)", quantifier, self.condition.strip().lower())
        expr = re.sub(r"\b[a-z_][\w-]*\b(?!\()", lambda m: (
            f"S({index[m.group()]})" if m.group() in index else m.group()), expr)
        # FAIL CLOSED: an unresolved name or unknown construct used to fall back
        # to "any selection matched", which made false positives.
        rest = re.sub(r"S\(\d+\)|\bFalse\b|\b(?:and|or|not)\b|[\s()]", "", expr)
        try:
            if not expr.strip() or rest:
                raise ValueError(rest or "empty")
            # Only S(n), and/or/not and parentheses are left (checked above).
            return eval(f"lambda S: ({expr.strip()})", {"__builtins__": {}}), tests
        except (ValueError, SyntaxError) as exc:
            logger.debug(f"Sigma condition not understood, rule is off: {self.title}: "
                         f"{self.condition!r} ({exc})")
            return None, tests

    @staticmethod
    def _has_aliased_field(req: set, row_fields: set) -> bool:
        """Check if any required field maps to a present field via aliases."""
        ALIASES = {
            "image": {"newprocessname", "processname", "exe", "path", "image"},
            "commandline": {"commandline", "cmdline", "processcommandline"},
            "parentimage": {"parentprocessname", "parentimage"},
            "targetfilename": {"targetfilename", "filename", "ospath", "path"},
            "eventid": {"eventid", "event_id", "id"},
        }
        for r in req:
            aliases = ALIASES.get(r, set())
            if aliases & row_fields:
                return True
        return False


class SigmaEngine:
    """Loads Sigma rules and applies them to collected data."""

    def __init__(self, rules_dir: str = "/app/sigma_rules"):
        self.rules_dir = Path(rules_dir)
        self.rules: list[SigmaRule] = []
        self._loaded = False

    # Rules that fire on an event TYPE alone (every process creation, every
    # DLL load, etc.) without any suspicious indicator. These aren't threat
    # detections — they're "an event happened" alerts and flood the report
    # with hundreds of meaningless high-severity findings. The most reliable
    # signal is the source filename: these come from a generic Sysmon
    # event-mirroring rule pack (Sysmon_N_*_RuleAlert.yml etc.), not from
    # curated threat-detection rules.
    NOISE_SOURCE_MARKERS = (
        "_rulealert", "rulealert.yml",
        "sysmon_1_high_procexec", "sysmon_1_high_proc",
        "_nonexeprocexec", "_sysmonalert",
    )
    # Exact generic descriptions that mean "this event type occurred".
    NOISE_DESC_EXACT = (
        "sysmon process creation", "sysmon file create", "sysmon dll load",
        "sysmon network connection", "sysmon registry event",
        "sysmon process access", "sysmon raw access read",
        "sysmon pipe created", "sysmon image loaded",
    )

    def _is_noise_rule(self, rule: "SigmaRule") -> bool:
        """True for generic 'an event occurred' rules with no real signal."""
        src = (rule.source_file or "").lower()
        if any(m in src for m in self.NOISE_SOURCE_MARKERS):
            return True
        desc = (rule.description or "").lower().strip()
        if desc in self.NOISE_DESC_EXACT:
            return True
        return False

    def load_rules(self) -> int:
        """Load all Sigma YAML rules from the rules directory."""
        if not HAS_YAML:
            logger.warning("PyYAML not available — Sigma rules disabled")
            return 0

        self.rules = []
        if not self.rules_dir.exists():
            self.rules_dir.mkdir(parents=True, exist_ok=True)
            logger.info(f"Created Sigma rules dir: {self.rules_dir}")
            return 0

        yml_files = list(self.rules_dir.rglob("*.yml")) + list(self.rules_dir.rglob("*.yaml"))
        skipped = 0
        noise_skipped = 0
        agg_skipped = 0
        for yml in yml_files:
            try:
                with open(yml) as f:
                    for doc in yaml.safe_load_all(f):
                        if not (doc and isinstance(doc, dict) and doc.get("detection")):
                            continue
                        rule = SigmaRule(doc, str(yml.name))
                        # Only keep rules with a usable detection block and condition
                        if not (rule.detection and rule.condition):
                            skipped += 1
                            continue
                        # Aggregation/correlation rules ("| count() by ...")
                        # need cross-dataset grouping this row-based engine
                        # can't do. Skip once here instead of failing closed on
                        # every row (which floods the logs).
                        if rule.is_aggregation:
                            agg_skipped += 1
                            continue
                        # Drop generic event-type "alert" rules — they fire on
                        # every Sysmon event and produce pure noise.
                        if self._is_noise_rule(rule):
                            noise_skipped += 1
                            continue
                        self.rules.append(rule)
            except Exception as e:
                skipped += 1
                logger.debug(f"Skipped Sigma rule {yml.name}: {e}")

        self._loaded = True
        logger.info(f"Loaded {len(self.rules)} Sigma rules from {self.rules_dir} "
                    f"({skipped} skipped — unsupported/empty, "
                    f"{noise_skipped} skipped — generic event-type noise, "
                    f"{agg_skipped} skipped — aggregation/correlation rules)")
        return len(self.rules)

    def analyze(self, data: dict, max_matches_per_rule: int = 20,
                progress_cb=None, max_rows_per_artifact: int = 0) -> list[dict]:
        """
        Apply all Sigma rules to the collected data.

        IR REQUIREMENT: every applicable row is scanned — no row caps.
        max_rows_per_artifact=0 means unlimited (default). A non-zero value
        is only a last-resort safety valve.

        Performance: we still skip applying Sigma rules to bulk FILE-METADATA
        artifacts (raw file listings), because Sigma rules target Windows
        event/process records by logsource — a process_creation rule cannot
        match a file-listing row by construction. Those bulk artifacts ARE
        fully scanned by the detection engine's file-anomaly rules instead,
        so no row goes unexamined across the platform.
        """
        if not self._loaded:
            self.load_rules()
        if not self.rules:
            return []

        findings = []
        # Sigma matches are lower-fidelity leads: a rule firing means "this
        # COULD be malicious", not "this IS an attack". We cap Sigma severity
        # at HIGH (never auto-critical) so a single uncorroborated rule can't
        # dominate the report, and tag findings as needing corroboration.
        from app.detection.thresholds import SIGMA_SEVERITY_CAP, SIGMA_SCORE_BY_LEVEL
        sev_map = SIGMA_SEVERITY_CAP
        score_map = SIGMA_SCORE_BY_LEVEL

        # Bulk file-metadata artifacts: scanned by detection_engine, not Sigma
        # (Sigma event/process rules cannot match file-listing rows).
        BULK_SKIP = ["matches", "searchglobs", "upload", "metadata"]

        artifacts = [(k, v) for k, v in data.items()
                     if not k.startswith("_") and isinstance(v, list)]
        # Rules for Windows say nothing about a Linux or macOS computer.
        info = data.get("system_info")
        info = info[0] if isinstance(info, list) and info else info
        unix = isinstance(info, dict) and info.get("os") in ("Linux", "Darwin")

        for key, rows in artifacts:
            key_lower = key.lower()

            # Skip bulk metadata artifacts (covered by detection engine)
            if any(b in key_lower for b in BULK_SKIP) and not key_lower.startswith("evtx"):
                logger.info(f"Sigma: {key} ({len(rows)} rows) scanned by detection engine, not Sigma")
                continue

            by_name = [r for r in self.rules if r.applies_to_artifact(key)
                       and not (unix and r.product == "windows")]
            by_event: dict[tuple, list] = {}
            by_shape: dict[tuple, list] = {}

            def candidates(row: dict) -> list:
                """rules_for(row) that also have the fields they need."""
                rules = rules_for(row)
                shape = (id(rules), frozenset(row))
                if shape not in by_shape:
                    fields = {str(k).lower() for k in row}
                    by_shape[shape] = [r for r in rules if r.could_match_fields(fields)]
                return by_shape[shape]

            def rules_for(row: dict) -> list:
                log = str(row.get("channel") or row.get("Channel") or "").lower()
                if not log:
                    return by_name
                try:
                    eid = int(row.get("event_id") or row.get("EventID") or 0)
                except (TypeError, ValueError):
                    eid = None
                if (log, eid) not in by_event:
                    by_event[log, eid] = [r for r in self.rules if r.applies_to_event(key, log, eid)]
                return by_event[log, eid]

            applicable = by_name or next(
                (found for r in rows[:200] if isinstance(r, dict) and (found := rules_for(r))), [])
            if not applicable and not any(isinstance(r, dict) and rules_for(r) for r in rows):
                continue

            # Scan ALL rows — no sampling. Safety valve only if explicitly set.
            scan_rows = rows
            if max_rows_per_artifact and len(rows) > max_rows_per_artifact:
                logger.warning(f"Sigma: {key} hit safety cap {max_rows_per_artifact} of {len(rows)} rows")
                scan_rows = rows[:max_rows_per_artifact]

            if progress_cb:
                progress_cb(key, len(applicable), len(scan_rows))

            # Iterate rows in outer loop (each row tested against all rules),
            # so we touch each row once and can early-exit per rule via counts.
            # PERF: which rules can concern an event is worked out once per kind
            # of event (log, id, fields present), not for every row.
            rule_match_counts = {}
            for idx, row in enumerate(scan_rows):
                if not isinstance(row, dict):
                    continue
                event = _Event(row)
                for rule in candidates(row):
                    rid = id(rule)
                    count = rule_match_counts.get(rid, 0)
                    if count > max_matches_per_rule:
                        continue  # already have enough samples from this rule
                    if rule.matches(event):
                        rule_match_counts[rid] = count + 1
                        if count < max_matches_per_rule:
                            findings.append({
                                "category": "sigma_detection",
                                "severity": ("low" if rule.only_says_it_happened() and rule.level != "informational"
                                             else sev_map.get(rule.level, "medium")),
                                "title": f"Sigma: {rule.title}",
                                "description": (rule.description or rule.title)[:300],
                                "artifact": key,
                                "evidence": {
                                    "row_index": idx,
                                    "rule_id": rule.id,
                                    "rule_source": rule.source_file,
                                    "matched_data": str(row)[:300],
                                },
                                "score": score_map.get(rule.level, 50),
                                "mitre": rule.mitre,
                            })

        logger.info(f"Sigma engine: {len(findings)} findings from {len(self.rules)} rules")
        return findings

    def rule_count(self) -> int:
        if not self._loaded:
            self.load_rules()
        return len(self.rules)
