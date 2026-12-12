from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from app.detection.rules import entities_for
from app.models.schemas import DetectionResult, SecurityEvent, Severity

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "windash", "cidr"}
DASHES = ["-", "/", "–", "—", "―"]
LEVELS = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
TACTIC_TAGS = {
    "reconnaissance": "Reconnaissance", "resource_development": "Resource Development",
    "initial_access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation", "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access", "discovery": "Discovery", "lateral_movement": "Lateral Movement",
    "collection": "Collection", "command_and_control": "Command and Control", "exfiltration": "Exfiltration",
    "impact": "Impact",
}


class SigmaError(ValueError):
    pass


def sigma_fields(ev: SecurityEvent) -> dict[str, Any]:
    f = ev.fields
    hashes = ",".join(f"{k.upper()}={v}" for k, v in ev.hashes.items()) or None
    return {
        "EventID": ev.event_id,
        "Image": ev.process,
        "ParentImage": ev.parent_process,
        "CommandLine": ev.command_line,
        "ParentCommandLine": f.get("parent_command_line"),
        "User": ev.user,
        "TargetUserName": ev.user if ev.channel == "security" else None,
        "SubjectUserName": ev.subject_user,
        "IpAddress": ev.src_ip,
        "SourceIp": ev.src_ip,
        "DestinationIp": ev.dst_ip,
        "DestinationPort": ev.dst_port,
        "LogonType": ev.logon_type,
        "ScriptBlockText": f.get("script_block"),
        "TargetObject": f.get("target_object"),
        "Details": f.get("details"),
        "SourceImage": f.get("source_image") or (ev.process if ev.event_id == "10" else None),
        "TargetImage": f.get("target_image"),
        "GrantedAccess": f.get("granted_access"),
        "TaskName": f.get("task_name"),
        "ServiceName": f.get("service_name"),
        "ImagePath": f.get("image_path"),
        "QueryName": f.get("query_name"),
        "TargetFilename": f.get("target_filename"),
        "TargetSid": f.get("group_sid") or f.get("target_sid"),
        "MemberSid": f.get("member_sid"),
        "Hashes": hashes,
    }


def _logsource_predicate(ls: dict) -> Callable[[SecurityEvent], bool]:
    product = (ls.get("product") or "").lower()
    service = (ls.get("service") or "").lower()
    category = (ls.get("category") or "").lower()
    if product and product != "windows":
        raise SigmaError(f"unsupported logsource product '{product}'")

    def sysmon(*ids: str) -> Callable[[SecurityEvent], bool]:
        return lambda e: e.channel == "sysmon" and e.event_id in ids

    categories: dict[str, Callable[[SecurityEvent], bool]] = {
        "process_creation": lambda e: (e.channel == "sysmon" and e.event_id == "1")
        or (e.channel == "security" and e.event_id == "4688"),
        "process_access": sysmon("10"),
        "registry_set": sysmon("13"),
        "registry_event": sysmon("12", "13", "14"),
        "network_connection": sysmon("3"),
        "dns_query": sysmon("22"),
        "file_event": sysmon("11"),
        "ps_script": lambda e: e.channel == "powershell" and e.event_id == "4104",
    }
    services: dict[str, Callable[[SecurityEvent], bool]] = {
        "security": lambda e: e.channel == "security",
        "system": lambda e: e.channel == "system",
        "sysmon": lambda e: e.channel == "sysmon",
        "powershell": lambda e: e.channel == "powershell",
    }
    if category:
        if category not in categories:
            raise SigmaError(f"unsupported logsource category '{category}'")
        return categories[category]
    if service:
        if service not in services:
            raise SigmaError(f"unsupported logsource service '{service}'")
        return services[service]
    raise SigmaError("logsource needs a supported category or service")


def _wildcard_regex(value: str) -> re.Pattern:
    return re.compile(fnmatch.translate(value.replace("[", "[[]")), re.IGNORECASE | re.DOTALL)


def _windash_variants(value: str) -> list[str]:
    out = {value}
    for d in DASHES:
        out.add(re.sub(r"(^|\s)-", lambda m, d=d: m.group(1) + d, value))
    return sorted(out)


@dataclass
class FieldMatcher:
    field: str
    values: list[Any]
    modifiers: list[str]

    def __post_init__(self):
        bad = [m for m in self.modifiers if m not in SUPPORTED_MODIFIERS]
        if bad:
            raise SigmaError(f"unsupported modifier(s) {bad} on field {self.field}")
        mods = set(self.modifiers)
        self.require_all = "all" in mods
        self._tests: list[Callable[[Any], bool]] = []
        for raw in self.values:
            variants = _windash_variants(str(raw)) if ("windash" in mods and raw is not None) else [raw]
            group = [self._compile(v, mods) for v in variants]
            self._tests.append(lambda actual, g=group: any(t(actual) for t in g))

    def _compile(self, value: Any, mods: set[str]) -> Callable[[Any], bool]:
        if value is None:
            return lambda actual: actual in (None, "")
        sval = str(value)
        if "re" in mods:
            rx = re.compile(sval, re.IGNORECASE)
            return lambda actual: actual is not None and rx.search(str(actual)) is not None
        if "cidr" in mods:
            net = ipaddress.ip_network(sval, strict=False)

            def in_net(actual):
                try:
                    return actual is not None and ipaddress.ip_address(str(actual)) in net
                except ValueError:
                    return False
            return in_net
        if "contains" in mods:
            pattern = f"*{sval}*"
        elif "startswith" in mods:
            pattern = f"{sval}*"
        elif "endswith" in mods:
            pattern = f"*{sval}"
        else:
            pattern = sval
        if "*" in pattern or "?" in pattern:
            rx = _wildcard_regex(pattern)
            return lambda actual: actual is not None and rx.fullmatch(str(actual)) is not None
        low = pattern.lower()
        return lambda actual: actual is not None and str(actual).lower() == low

    def match(self, fields: dict[str, Any]) -> bool:
        actual = fields.get(self.field)
        results = (t(actual) for t in self._tests)
        return all(results) if self.require_all else any(results)


@dataclass
class Selection:
    alternatives: list[list[FieldMatcher]]

    def match(self, fields: dict[str, Any]) -> bool:
        return any(all(m.match(fields) for m in group) for group in self.alternatives)


def _compile_map(spec: dict) -> list[FieldMatcher]:
    matchers = []
    for key, value in spec.items():
        parts = str(key).split("|")
        values = value if isinstance(value, list) else [value]
        matchers.append(FieldMatcher(parts[0], values, parts[1:]))
    return matchers


def _compile_selection(name: str, spec: Any) -> Selection:
    if isinstance(spec, dict):
        return Selection([_compile_map(spec)])
    if isinstance(spec, list) and all(isinstance(x, dict) for x in spec):
        return Selection([_compile_map(x) for x in spec])
    raise SigmaError(f"selection '{name}': only maps or lists of maps are supported (keyword lists are not)")


_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenize(cond: str) -> list[str]:
    if "|" in cond:
        raise SigmaError("aggregation conditions (| count() ...) are not supported; use a Python rule")
    pos, out = 0, []
    while pos < len(cond):
        m = _TOKEN.match(cond, pos)
        if not m:
            if cond[pos:].strip() == "":
                break
            raise SigmaError(f"cannot parse condition near '{cond[pos:]}'")
        out.append(m.group(1))
        pos = m.end()
    return out


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]):
        self.t, self.i, self.names = tokens, 0, names

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaError("unexpected end of condition")
        self.i += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.peek() is not None:
            raise SigmaError(f"unexpected token '{self.peek()}'")
        return node

    def expr(self):
        nodes = [self.term()]
        while (self.peek() or "").lower() == "or":
            self.take()
            nodes.append(self.term())
        return ("or", nodes) if len(nodes) > 1 else nodes[0]

    def term(self):
        nodes = [self.factor()]
        while (self.peek() or "").lower() == "and":
            self.take()
            nodes.append(self.factor())
        return ("and", nodes) if len(nodes) > 1 else nodes[0]

    def factor(self):
        tok = self.take()
        low = tok.lower()
        if low == "not":
            return ("not", self.factor())
        if tok == "(":
            node = self.expr()
            if self.take() != ")":
                raise SigmaError("missing ')'")
            return node
        if low in ("1", "any", "all") and (self.peek() or "").lower() == "of":
            self.take()
            target = self.take()
            pool = self.names if target.lower() == "them" else [n for n in self.names if fnmatch.fnmatchcase(n, target)]
            if not pool:
                raise SigmaError(f"'{tok} of {target}' matches no selection")
            return ("all" if low == "all" else "or", [("sel", n) for n in pool])
        if tok not in self.names:
            raise SigmaError(f"condition references unknown selection '{tok}'")
        return ("sel", tok)


def _evaluate(node, sel_results: Callable[[str], bool]) -> bool:
    kind = node[0]
    if kind == "sel":
        return sel_results(node[1])
    if kind == "not":
        return not _evaluate(node[1], sel_results)
    if kind == "and" or kind == "all":
        return all(_evaluate(n, sel_results) for n in node[1])
    if kind == "or":
        return any(_evaluate(n, sel_results) for n in node[1])
    raise SigmaError(f"bad node {kind}")


@dataclass
class SigmaRule:
    rule_id: str
    title: str
    level: str
    description: str
    techniques: list[str]
    tactics: list[str]
    falsepositives: list[str]
    path: str
    logsource: Callable[[SecurityEvent], bool]
    selections: dict[str, Selection]
    condition: Any
    host_scoped: bool = True

    def matches(self, ev: SecurityEvent) -> bool:
        if not self.logsource(ev):
            return False
        fields = sigma_fields(ev)
        cache: dict[str, bool] = {}

        def sel(name: str) -> bool:
            if name not in cache:
                cache[name] = self.selections[name].match(fields)
            return cache[name]

        return _evaluate(self.condition, sel)

    def to_detection(self, ev: SecurityEvent) -> DetectionResult:
        key_material = f"{ev.user}|{ev.command_line or ''}|{ev.fields.get('task_name', '')}|{ev.fields.get('target_object', '')}"
        digest = hashlib.sha256(key_material.encode()).hexdigest()[:10]
        return DetectionResult(
            rule_id=self.rule_id, rule_name=self.title, engine="sigma", severity=Severity(self.level),
            confidence=0.75, description=self.description or self.title, mitre_techniques=self.techniques,
            tactics=self.tactics,
            matched_fields={k: v for k, v in sigma_fields(ev).items() if v not in (None, "")},
            evidence_ids=[ev.evidence_id] if ev.evidence_id else [], entities=entities_for(ev),
            timestamp=ev.timestamp, dedup_key=f"{self.rule_id}|host:{ev.host.lower()}|{digest}",
            host_scoped=self.host_scoped, tags=[f"sigma:{Path(self.path).name}"],
        )


@dataclass
class LoadReport:
    loaded: list[str] = field(default_factory=list)
    rejected: list[tuple[str, str]] = field(default_factory=list)


def parse_rule(doc: dict, path: str) -> SigmaRule:
    if "correlation" in doc:
        raise SigmaError("correlation rules are not supported by this engine (see rules.py)")
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise SigmaError("missing detection/condition")
    if "timeframe" in det:
        raise SigmaError("timeframe is not supported; use a Python rule")
    cond = det["condition"]
    if isinstance(cond, list):
        if len(cond) != 1:
            raise SigmaError("multiple conditions are not supported")
        cond = cond[0]
    selections = {k: _compile_selection(k, v) for k, v in det.items() if k != "condition"}
    condition = _Parser(_tokenize(str(cond)), list(selections)).parse()
    tags = [str(t).lower() for t in doc.get("tags", [])]
    techniques = [t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
    tactics = [TACTIC_TAGS[t.split(".", 1)[1]] for t in tags if t.startswith("attack.") and t.split(".", 1)[1] in TACTIC_TAGS]
    level = LEVELS.get(str(doc.get("level", "medium")).lower())
    if not level:
        raise SigmaError(f"unknown level {doc.get('level')}")
    rid = doc.get("name") or ("SIGMA-" + str(doc.get("id", Path(path).stem))[:8])
    return SigmaRule(
        rule_id=str(rid), title=str(doc.get("title", rid)), level=level, description=str(doc.get("description", "")),
        techniques=techniques, tactics=tactics, falsepositives=[str(x) for x in doc.get("falsepositives", [])],
        path=path, logsource=_logsource_predicate(doc.get("logsource") or {}), selections=selections,
        condition=condition,
    )


def load_rules(directory: str | Path) -> tuple[list[SigmaRule], LoadReport]:
    report = LoadReport()
    rules: list[SigmaRule] = []
    d = Path(directory)
    if not d.is_dir():
        return rules, report
    for path in sorted(d.glob("*.yml")) + sorted(d.glob("*.yaml")):
        try:
            docs = [x for x in yaml.safe_load_all(path.read_text(encoding="utf-8")) if x]
            if len(docs) != 1:
                raise SigmaError("multi-document files are not supported")
            if str(docs[0].get("status", "")).lower() == "deprecated":
                raise SigmaError("status: deprecated")
            rule = parse_rule(docs[0], str(path))
            rules.append(rule)
            report.loaded.append(rule.rule_id)
        except (SigmaError, yaml.YAMLError, re.error, ValueError) as exc:
            report.rejected.append((path.name, str(exc)))
    return rules, report
