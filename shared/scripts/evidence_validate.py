#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rudrabha Mukherjee
# Part of "Organic Visibility Audit Skill by Rudrabha Mukherjee". See ../policies/NOTICE.md.
"""Validation of a report model (evidence_model.py): schema version, manifest, observations, findings,
coverage, gaps and actions. Kept in its own module so each module stays short; evidence_model.validate_model
calls this. Python 3.8+ standard library only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evidence_model import (  # noqa: E402
    BUCKETS,
    CATALOGUE_KEYS,
    EXPECTED_TOTALS,
    FINDING_ID_RE,
    GAP_KINDS,
    ID_RE,
    MAX_ACTIONS,
    ModelError,
    OBS_ID_RE,
    RENDER_STATES,
    RUN_ID_RE,
    RUN_STATES,
    RUN_STATUSES,
    SCAN_STATUSES,
    SCHEMA,
    SEVERITIES,
    SUPPORTED_MAJOR,
    VERDICTS,
    VERSION_RE,
    _iso_ok,
    catalogue_of,
)


def check_schema_version(model, label="model"):
    v = model.get("schema_version") if isinstance(model, dict) else None
    m = VERSION_RE.match(v) if isinstance(v, str) else None
    if not m:
        raise ModelError([f"{label}: schema_version {v!r} must look like '1.0'"])
    major = int(m.group(1))
    if major > SUPPORTED_MAJOR:
        raise ModelError([f"{label}: schema_version {v} is newer than this tool supports (schema {SUPPORTED_MAJOR}); update the tool"])
    if major < SUPPORTED_MAJOR:
        raise ModelError([f"{label}: schema_version {v} is below the schema this tool reads (schema {SUPPORTED_MAJOR})"])


def validate_model(model, catalogue=None, label="model"):
    """Reject a malformed model with one clear sentence per problem. A newer minor version is read (unknown keys
    are ignored); a newer major version is refused."""
    if not isinstance(model, dict):
        raise ModelError([f"{label}: must be a JSON object"])
    if model.get("schema") != SCHEMA:
        raise ModelError([f"{label}: schema is {model.get('schema')!r}, expected {SCHEMA!r}"])
    check_schema_version(model, label)
    p = []
    for key, typ in (("manifest", dict), ("observations", list), ("findings", list), ("coverage", dict),
                     ("gaps", list), ("actions", list), ("summary", dict)):
        if not isinstance(model.get(key), typ):
            p.append(f"{label}: '{key}' must be a {'JSON object' if typ is dict else 'list'}")
    if p:
        raise ModelError(p)
    man = model["manifest"]
    if not isinstance(man.get("run_id"), str) or not RUN_ID_RE.match(man["run_id"]):
        p.append(f"{label}: manifest.run_id must be 32 lower-case hex characters (uuid4 hex)")
    if not isinstance(man.get("tool_version"), str) or not man["tool_version"]:
        p.append(f"{label}: manifest.tool_version must be text")
    for k in ("started_at", "generated_at"):
        if not _iso_ok(man.get(k)):
            p.append(f"{label}: manifest.{k} must be ISO 8601 with a UTC offset, like 2026-12-11T10:00:00+00:00")
    if not _iso_ok(man.get("finished_at"), allow_none=True):
        p.append(f"{label}: manifest.finished_at must be ISO 8601 with a UTC offset, or null")
    if man.get("run_state") not in RUN_STATES:
        p.append(f"{label}: manifest.run_state must be one of {', '.join(RUN_STATES)}")
    elif man["run_state"] != "complete" and not man.get("run_state_reason"):
        p.append(f"{label}: manifest.run_state_reason is required when the run is not complete")
    if man.get("run_state") == "partial" and man.get("finished_at"):
        pass                                           # a partial run may still carry the time it stopped
    if not isinstance(man.get("inputs"), dict) or not isinstance(man.get("collectors"), list):
        p.append(f"{label}: manifest.inputs (object) and manifest.collectors (list) are required")
    if not isinstance(man.get("audit_defects", []), list):
        p.append(f"{label}: manifest.audit_defects must be a list")

    obs_ids = set()
    for i, o in enumerate(model["observations"]):
        if not isinstance(o, dict):
            p.append(f"{label}: observations[{i}] is not an object")
            continue
        oid = o.get("obs_id")
        if not isinstance(oid, str) or not OBS_ID_RE.match(oid):
            p.append(f"{label}: observations[{i}].obs_id {oid!r} is not like O-0123456789ab")
        elif oid in obs_ids:
            p.append(f"{label}: observation id {oid} is used twice")
        obs_ids.add(oid)
        if o.get("raw_status") not in SCAN_STATUSES:
            p.append(f"{label}: observations[{i}].raw_status {o.get('raw_status')!r} is not allowed")
        if o.get("render_state") not in RENDER_STATES:
            p.append(f"{label}: observations[{i}].render_state must be one of {', '.join(RENDER_STATES)}")
        if not isinstance(o.get("locator"), dict) or not o["locator"].get("artefact"):
            p.append(f"{label}: observations[{i}] needs a locator with its source file")
        if not _iso_ok(o.get("observed_at"), allow_none=True):
            p.append(f"{label}: observations[{i}].observed_at must be ISO 8601 with a UTC offset")

    fids, factor_seen = set(), {}
    for i, f in enumerate(model["findings"]):
        where = f"{label}: findings[{i}]"
        if not isinstance(f, dict):
            p.append(f"{where} is not an object")
            continue
        fid = f.get("factor_id")
        if not isinstance(fid, str) or not ID_RE.match(fid):
            p.append(f"{where}: factor_id {fid!r} is not a catalogue ID like F038 or F104.01")
        elif catalogue is not None and catalogue_of(fid, catalogue) is None:
            p.append(f"{where}: factor_id {fid} is not in catalogue {catalogue['id']} v{catalogue['version']}")
        elif fid in factor_seen:
            p.append(f"{where}: factor {fid} has two findings; group its observations into one")
        factor_seen[fid] = True
        fdid = f.get("finding_id")
        if not isinstance(fdid, str) or not FINDING_ID_RE.match(fdid):
            p.append(f"{where}: finding_id {fdid!r} is not like FD-F038-0a1b2c")
        elif fdid in fids:
            p.append(f"{where}: finding_id {fdid} is used twice")
        fids.add(fdid)
        st = f.get("status")
        if st not in RUN_STATUSES:
            p.append(f"{where}: status {st!r} is not one of {', '.join(RUN_STATUSES)}"
                     + (" (ERROR belongs in manifest.audit_defects)" if st == "ERROR" else ""))
        if f.get("severity") is not None and f.get("severity") not in SEVERITIES:
            p.append(f"{where}: severity {f.get('severity')!r} is not one of {', '.join(SEVERITIES)}")
        ev = f.get("evidence_ids")
        if not isinstance(ev, list):
            p.append(f"{where}: evidence_ids must be a list")
            ev = []
        if st in VERDICTS and not ev:
            p.append(f"{where}: a {st} finding needs at least one evidence id")
        for e in ev + list(f.get("contradictions") or []):
            if e not in obs_ids:
                p.append(f"{where}: evidence id {e!r} does not exist in observations")
        if st in ("NOT-APPLICABLE", "NOT-VERIFIABLE") and not f.get("exception_reason"):
            p.append(f"{where}: a {st} finding needs an exception_reason")
        for k in ("title", "fix", "retest"):
            if not isinstance(f.get(k), str) or not f.get(k):
                p.append(f"{where}: '{k}' must be non-empty text")
        plain = f.get("plain")                           # schema 1.1; a 1.0 model has none
        if plain is not None and (not isinstance(plain, dict) or not all(isinstance(v, str) for v in plain.values())):
            p.append(f"{where}: 'plain' must be an object of texts")

    gap_ids = set()
    for i, g in enumerate(model["gaps"]):
        if not isinstance(g, dict) or g.get("kind") not in GAP_KINDS or not isinstance(g.get("gap_id"), str) \
                or not isinstance(g.get("factor_ids"), list) or not isinstance(g.get("text"), str):
            p.append(f"{label}: gaps[{i}] needs gap_id, a kind from {', '.join(GAP_KINDS)}, factor_ids and text")
            continue
        if g["gap_id"] in gap_ids:
            p.append(f"{label}: gap id {g['gap_id']} is used twice")
        gap_ids.add(g["gap_id"])

    acts = model["actions"]
    if len(acts) > MAX_ACTIONS:
        p.append(f"{label}: {len(acts)} actions; the report shows at most {MAX_ACTIONS}")
    for i, a in enumerate(acts):
        if not isinstance(a, dict):
            p.append(f"{label}: actions[{i}] is not an object")
            continue
        if a.get("bucket") not in BUCKETS:
            p.append(f"{label}: actions[{i}].bucket must be one of {', '.join(BUCKETS)}")
        links = list(a.get("finding_ids") or []) + list(a.get("gap_ids") or [])
        if not links:
            p.append(f"{label}: actions[{i}] must link to at least one finding or gap")
        for x in a.get("finding_ids") or []:
            if x not in fids:
                p.append(f"{label}: actions[{i}] links to unknown finding {x!r}")
        for x in a.get("gap_ids") or []:
            if x not in gap_ids:
                p.append(f"{label}: actions[{i}] links to unknown gap {x!r}")
        for k in ("action_id", "action", "retest"):
            if not isinstance(a.get(k), str) or not a.get(k):
                p.append(f"{label}: actions[{i}].{k} must be non-empty text")

    cov = model["coverage"]
    for key in CATALOGUE_KEYS:
        block = cov.get(key)
        if not isinstance(block, dict):
            p.append(f"{label}: coverage.{key} is missing")
            continue
        total, assessed, un = block.get("total"), block.get("assessed"), block.get("unassessed")
        if not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in (total, assessed, un)):
            p.append(f"{label}: coverage.{key} needs whole-number total, assessed and unassessed")
            continue
        expected = len(catalogue[key]) if catalogue is not None else EXPECTED_TOTALS[key]
        if total != expected:
            p.append(f"{label}: coverage.{key}.total is {total} but the catalogue has {expected}")
        if assessed + un != total:
            p.append(f"{label}: coverage.{key}: assessed ({assessed}) + unassessed ({un}) must equal total ({total})")
        n = sum(1 for f in model["findings"] if isinstance(f, dict) and _cat_key_of(f.get("factor_id"), catalogue) == key)
        if assessed != n:
            p.append(f"{label}: coverage.{key}.assessed is {assessed} but the findings hold {n} {key} factor(s)")
    if p:
        raise ModelError(p)


def _cat_key_of(fid, catalogue):
    if not isinstance(fid, str):
        return None
    if catalogue is not None:
        return catalogue_of(fid, catalogue)
    return "field_checks" if "." in fid else "website"
