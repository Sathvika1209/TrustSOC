"""Safe NVD/CVE corpus suitability checks and candidate matching boundary."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from pathlib import Path
import re
from typing import Any

from decision.contracts import (
    EvidenceItem,
    EvidenceKind,
    InvestigationContext,
    RetrievalArtifactError,
    is_factual_evidence_eligible,
)


PROJECT_DIR = Path(__file__).resolve().parents[1]
NVD_PILOT_PATH = (
    PROJECT_DIR
    / "data"
    / "knowledge_base"
    / "nvd_cve"
    / "nvd_cve_documents_pilot.json"
)
_CVE_PATTERN = re.compile(r"^CVE-(\d{4})-(\d{4,})$", re.IGNORECASE)
_VERSION_TOKEN_RE = re.compile(r"[0-9]+|[a-zA-Z]+")
_PRERELEASE_INLINE_RE = re.compile(
    r"^([0-9]+(?:\.[0-9]+)*)[._-]?(rc|alpha|beta|pre|preview|dev|milestone)[._-]?([a-zA-Z0-9.]*)$",
    re.IGNORECASE,
)
_POSTRELEASE_SUFFIX_RE = re.compile(
    r"^([0-9]+(?:\.[0-9]+)*)([a-zA-Z][a-zA-Z0-9.]*)$"
)
_NUMERIC_CORE_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_INVALID_PLACEHOLDERS = {
    "", "*", "-", "unknown", "n/a", "na", "none", "null", "latest", "any", "all",
}
_MIN_VALID_PRODUCT_RATIO = 0.80
_MIN_VERSIONED_RATIO = 0.80
_MIN_MODERN_YEAR_RATIO = 0.50


def _normalize_text(value: Any) -> str:
    return " ".join(str(value).split()).strip().casefold() if isinstance(value, str) else ""


def _canonical_product_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = re.sub(r"[_\s-]+", " ", value.strip().casefold()).strip()
    return cleaned


def _is_valid_version_string(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if cleaned.casefold() in _INVALID_PLACEHOLDERS:
        return False
    if any(ch.isspace() for ch in cleaned):
        return False
    return bool(_parse_version(cleaned) is not None)


def _parse_version(
    version: str,
) -> tuple[tuple[int, ...], int, tuple[tuple[int, int | str], ...]] | None:
    """Parse a version string into (core_ints, release_stage, tag_tokens).

    release_stage: 0 = prerelease (e.g. 2.4.0-rc1), 1 = standard release (2.4.0),
    2 = post-release letter/patch suffix (e.g. 1.1.1k, 2.4.0p1).
    """
    if not isinstance(version, str):
        return None
    cleaned = version.strip()
    if cleaned.casefold() in _INVALID_PLACEHOLDERS or any(ch.isspace() for ch in cleaned):
        return None
    if cleaned.lower().startswith("v") and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]
    base = cleaned.split("+", 1)[0]
    if not base or not base[0].isdigit():
        return None

    release_stage = 1
    tag = ""
    if "-" in base:
        core_str, tag = base.split("-", 1)
        if not tag:
            return None
        release_stage = 0
    else:
        pre_match = _PRERELEASE_INLINE_RE.fullmatch(base)
        if pre_match:
            core_str = pre_match.group(1)
            tag = f"{pre_match.group(2)}.{pre_match.group(3)}".strip(".")
            release_stage = 0
        else:
            post_match = _POSTRELEASE_SUFFIX_RE.fullmatch(base)
            if post_match:
                core_str = post_match.group(1)
                tag = post_match.group(2)
                release_stage = 2
            else:
                core_str = base

    if not _NUMERIC_CORE_RE.fullmatch(core_str):
        return None
    core_list = [int(part) for part in core_str.split(".")]
    while len(core_list) > 1 and core_list[-1] == 0:
        core_list.pop()

    tag_parts: list[tuple[int, int | str]] = []
    for token in _VERSION_TOKEN_RE.findall(tag):
        if token.isdigit():
            tag_parts.append((0, int(token)))
        else:
            tag_parts.append((1, token.casefold()))
    return (tuple(core_list), release_stage, tuple(tag_parts))


def _version_matches_constraint(version: str, product_entry: Mapping[str, Any]) -> bool | None:
    """Return True if version matches entry constraints, False if excluded, None if unverifiable."""
    target_key = _parse_version(version)
    if target_key is None:
        return None

    exact_versions = product_entry.get("versions")
    if isinstance(exact_versions, Sequence) and not isinstance(exact_versions, (str, bytes)):
        parsed_list = {
            parsed
            for item in exact_versions
            if isinstance(item, str)
            for parsed in (_parse_version(item),)
            if parsed is not None
        }
        if parsed_list:
            return target_key in parsed_list

    single_version = product_entry.get("version")
    if isinstance(single_version, str):
        parsed_single = _parse_version(single_version)
        if parsed_single is not None:
            return target_key == parsed_single

    bounds = (
        ("version_start_including", product_entry.get("version_start_including")),
        ("version_start_excluding", product_entry.get("version_start_excluding")),
        ("version_end_including", product_entry.get("version_end_including")),
        ("version_end_excluding", product_entry.get("version_end_excluding")),
    )
    active_bounds: dict[str, tuple[tuple[int, ...], int, tuple[tuple[int, int | str], ...]]] = {}
    for key, raw_bound in bounds:
        if raw_bound is None or (isinstance(raw_bound, str) and not raw_bound.strip()):
            continue
        parsed_bound = _parse_version(raw_bound) if isinstance(raw_bound, str) else None
        if parsed_bound is None:
            return None
        active_bounds[key] = parsed_bound

    if not active_bounds:
        return None

    if "version_start_including" in active_bounds and target_key < active_bounds["version_start_including"]:
        return False
    if "version_start_excluding" in active_bounds and target_key <= active_bounds["version_start_excluding"]:
        return False
    if "version_end_including" in active_bounds and target_key > active_bounds["version_end_including"]:
        return False
    if "version_end_excluding" in active_bounds and target_key >= active_bounds["version_end_excluding"]:
        return False
    return True


def load_cve_documents(path: str | Path = NVD_PILOT_PATH) -> list[dict[str, Any]]:
    """Load an NVD/CVE JSON corpus or raise RetrievalArtifactError if invalid/missing."""
    corpus_path = Path(path)
    if not corpus_path.exists():
        raise RetrievalArtifactError(
            f"CVE corpus file not found: {corpus_path}",
            public_message="CVE reference corpus is unavailable.",
        )
    try:
        raw = json.loads(corpus_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RetrievalArtifactError(
            f"CVE corpus could not be read: {error}",
            public_message="CVE reference corpus is invalid or corrupted.",
        ) from error
    if not isinstance(raw, list) or not all(isinstance(item, Mapping) for item in raw):
        raise RetrievalArtifactError(
            "CVE corpus must be a JSON array of CVE objects.",
            public_message="CVE reference corpus is invalid or corrupted.",
        )
    return [dict(item) for item in raw]


def assess_cve_corpus_suitability(
    documents: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Check whether an NVD/CVE corpus has adequate metadata and coverage for safe matching.

    Requires zero invalid CVE identifiers, zero Rejected entries, named product
    entries on >=80% of records, parseable version constraints on >=80% of
    records, and modern (>=2015) CVE coverage on >=50% of records.
    """
    if not isinstance(documents, Sequence) or isinstance(documents, (str, bytes)):
        return {
            "suitable": False,
            "blockers": ["CVE corpus is not a sequence of CVE records."],
            "record_count": 0,
            "valid_product_count": 0,
            "versioned_product_count": 0,
            "modern_year_count": 0,
            "rejected_count": 0,
            "years": [],
        }

    record_count = len(documents)
    if record_count == 0:
        return {
            "suitable": False,
            "blockers": ["CVE corpus is empty."],
            "record_count": 0,
            "valid_product_count": 0,
            "versioned_product_count": 0,
            "modern_year_count": 0,
            "rejected_count": 0,
            "years": [],
        }

    blockers: list[str] = []
    valid_product_records = 0
    versioned_product_records = 0
    modern_year_records = 0
    rejected_count = 0
    invalid_id_count = 0
    years: set[int] = set()

    for doc in documents:
        if not isinstance(doc, Mapping):
            invalid_id_count += 1
            continue
        cve_id = doc.get("cve_id")
        match = _CVE_PATTERN.fullmatch(cve_id.strip()) if isinstance(cve_id, str) else None
        if not match:
            invalid_id_count += 1
        else:
            year = int(match.group(1))
            years.add(year)
            if year >= 2015:
                modern_year_records += 1

        if isinstance(doc.get("status"), str) and doc["status"].strip().casefold() == "rejected":
            rejected_count += 1

        products = doc.get("affected_products")
        has_named_product = False
        has_version = False
        if isinstance(products, Sequence) and not isinstance(products, (str, bytes)):
            for entry in products:
                if not isinstance(entry, Mapping):
                    continue
                product_name = _canonical_product_name(entry.get("product"))
                entry_has_product = bool(product_name and product_name not in _INVALID_PLACEHOLDERS)
                if entry_has_product:
                    has_named_product = True
                else:
                    continue
                if any(
                    _is_valid_version_string(entry.get(key))
                    for key in (
                        "version",
                        "version_start_including",
                        "version_start_excluding",
                        "version_end_including",
                        "version_end_excluding",
                    )
                ) or (
                    isinstance(entry.get("versions"), Sequence)
                    and not isinstance(entry.get("versions"), (str, bytes))
                    and any(_is_valid_version_string(v) for v in entry.get("versions"))
                ):
                    has_version = True
        if has_named_product:
            valid_product_records += 1
        if has_version:
            versioned_product_records += 1

    valid_product_ratio = valid_product_records / record_count
    versioned_ratio = versioned_product_records / record_count
    modern_ratio = modern_year_records / record_count

    if invalid_id_count:
        blockers.append(f"{invalid_id_count} CVE records lack valid CVE identifiers.")
    if valid_product_records == 0:
        blockers.append(
            "No CVE records include named product entries in affected_products (all entries are unknown)."
        )
    elif valid_product_ratio < _MIN_VALID_PRODUCT_RATIO:
        blockers.append(
            f"Only {valid_product_records}/{record_count} ({valid_product_ratio:.0%}) CVE records include "
            f"named products (minimum {_MIN_VALID_PRODUCT_RATIO:.0%} required)."
        )
    if versioned_product_records == 0:
        blockers.append(
            "No CVE records include parseable affected version constraints or CPE version ranges for version validation."
        )
    elif versioned_ratio < _MIN_VERSIONED_RATIO:
        blockers.append(
            f"Only {versioned_product_records}/{record_count} ({versioned_ratio:.0%}) CVE records include "
            f"valid version constraints (minimum {_MIN_VERSIONED_RATIO:.0%} required)."
        )
    if rejected_count:
        blockers.append(
            f"Corpus includes {rejected_count} Rejected CVE record(s) that must be filtered before indexing."
        )
    if years and max(years) < 2015:
        blockers.append(
            f"Corpus only covers legacy CVE years ({min(years)}-{max(years)}), lacking modern vulnerability coverage."
        )
    elif modern_ratio < _MIN_MODERN_YEAR_RATIO:
        blockers.append(
            f"Only {modern_year_records}/{record_count} ({modern_ratio:.0%}) CVE records are from 2015+ "
            f"(minimum {_MIN_MODERN_YEAR_RATIO:.0%} required)."
        )

    return {
        "suitable": len(blockers) == 0,
        "blockers": blockers,
        "record_count": record_count,
        "valid_product_count": valid_product_records,
        "versioned_product_count": versioned_product_records,
        "modern_year_count": modern_year_records,
        "valid_product_ratio": round(valid_product_ratio, 4),
        "versioned_product_ratio": round(versioned_ratio, 4),
        "modern_year_ratio": round(modern_ratio, 4),
        "rejected_count": rejected_count,
        "years": sorted(years),
    }


def _extract_factual_cve_inputs(
    alert: Mapping[str, Any],
    context: InvestigationContext | None = None,
) -> dict[str, Any]:
    cves: list[str] = []
    products: list[str] = []
    versions: list[str] = []
    invalid_versions: list[str] = []

    def _record_product(raw_val: str) -> None:
        cleaned = raw_val.strip()
        canon = _canonical_product_name(cleaned)
        if canon and canon not in _INVALID_PLACEHOLDERS:
            products.append(cleaned)

    def _record_version(raw_val: str) -> None:
        cleaned = raw_val.strip()
        if not cleaned:
            return
        if _is_valid_version_string(cleaned):
            versions.append(cleaned)
        else:
            invalid_versions.append(cleaned)

    if context is not None:
        eligible = [
            item for item in context.evidence
            if item.kind in {EvidenceKind.OBSERVED, EvidenceKind.ANALYST_SUPPLIED}
            and is_factual_evidence_eligible(item)
        ]
        for item in eligible:
            field_path = str(item.provenance.get("field_path") or "")
            leaf = field_path.split(".")[-1]
            values = (
                item.value
                if isinstance(item.value, Sequence) and not isinstance(item.value, (str, bytes))
                else [item.value]
            )
            for raw_val in values:
                if not isinstance(raw_val, str) or not raw_val.strip():
                    continue
                cleaned = raw_val.strip()
                if leaf == "cve_id" and _CVE_PATTERN.fullmatch(cleaned):
                    cves.append(cleaned.upper())
                elif leaf in {"affected_product", "software"}:
                    _record_product(cleaned)
                elif leaf == "software_version":
                    _record_version(cleaned)
    else:
        for raw_cve in (
            alert.get("cve_id")
            if isinstance(alert.get("cve_id"), Sequence)
            and not isinstance(alert.get("cve_id"), (str, bytes))
            else [alert.get("cve_id")]
        ):
            if isinstance(raw_cve, str) and _CVE_PATTERN.fullmatch(raw_cve.strip()):
                cves.append(raw_cve.strip().upper())
        for key in ("affected_product", "software"):
            raw = alert.get(key)
            vals = raw if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)) else [raw]
            for val in vals:
                if isinstance(val, str) and val.strip():
                    _record_product(val)
        raw_ver = alert.get("software_version")
        ver_vals = raw_ver if isinstance(raw_ver, Sequence) and not isinstance(raw_ver, (str, bytes)) else [raw_ver]
        for val in ver_vals:
            if isinstance(val, str) and val.strip():
                _record_version(val)

    return {
        "cve_ids": list(dict.fromkeys(cves)),
        "products": list(dict.fromkeys(products)),
        "versions": list(dict.fromkeys(versions)),
        "invalid_versions": list(dict.fromkeys(invalid_versions)),
    }


def _product_matches_entry(product_norms: Sequence[str], entry: Mapping[str, Any]) -> bool:
    entry_prod = _canonical_product_name(entry.get("product"))
    if not entry_prod or entry_prod in _INVALID_PLACEHOLDERS:
        return False
    entry_vendor = _canonical_product_name(entry.get("vendor"))
    entry_tokens = entry_prod.split()
    vendor_prefixed = (
        f"{entry_vendor} {entry_prod}"
        if entry_vendor and entry_vendor not in _INVALID_PLACEHOLDERS
        else ""
    )
    for prod in product_norms:
        if prod == entry_prod or (vendor_prefixed and prod == vendor_prefixed):
            return True
        prod_tokens = prod.split()
        if len(prod_tokens) >= 2 and len(entry_tokens) >= 2:
            if (
                tuple(prod_tokens[: len(entry_tokens)]) == tuple(entry_tokens)
                or tuple(entry_tokens[: len(prod_tokens)]) == tuple(prod_tokens)
            ):
                return True
    return False


def _candidate_record(
    doc: Mapping[str, Any],
    *,
    match_classification: str,
    match_reason: str,
    retrieval_status: str = "candidate_retrieved",
) -> dict[str, Any]:
    cvss = doc.get("cvss") if isinstance(doc.get("cvss"), Mapping) else {}
    return {
        "source": str(doc.get("source") or "NVD"),
        "cve_id": doc.get("cve_id"),
        "status": doc.get("status"),
        "published": doc.get("published"),
        "last_modified": doc.get("last_modified"),
        "description": doc.get("description", ""),
        "weaknesses": list(doc.get("weaknesses", ())) if isinstance(doc.get("weaknesses"), Sequence) else [],
        "affected_products": list(doc.get("affected_products", ())) if isinstance(doc.get("affected_products"), Sequence) else [],
        "cvss": dict(cvss),
        "retrieval_status": retrieval_status,
        "match_classification": match_classification,
        "applicability": "candidate_reference_unverified",
        "reason": match_reason,
    }


def match_cve_candidates(
    alert: Mapping[str, Any],
    cve_documents: Sequence[Mapping[str, Any]] | None = None,
    *,
    context: InvestigationContext | None = None,
    corpus_path: str | Path = NVD_PILOT_PATH,
    allow_unsuitable: bool = False,
    cve_corpus_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Match factual alert CVE/product/version cues against a validated NVD corpus.

    By default, the committed pilot corpus is inspected for suitability and NOT
    forced into runtime matching when its blockers fail suitability gates.
    When pre-evaluated ``cve_corpus_status`` indicates the corpus is unsuitable
    or unavailable, disk reloading is skipped completely. Retrieved CVEs remain
    non-factual reference candidates and never confirm vulnerability applicability.
    """
    inputs = _extract_factual_cve_inputs(alert, context=context)
    has_inputs = bool(
        inputs["cve_ids"]
        or inputs["products"]
        or inputs["versions"]
        or inputs["invalid_versions"]
    )

    if cve_documents is None and not has_inputs:
        return {
            "status": "not_requested",
            "corpus_suitable": False,
            "blockers": (
                list(cve_corpus_status.get("blockers", ()))
                if isinstance(cve_corpus_status, Mapping)
                else []
            ),
            "inputs": inputs,
            "candidates": [],
        }

    if (
        cve_documents is None
        and not allow_unsuitable
        and isinstance(cve_corpus_status, Mapping)
        and not cve_corpus_status.get("suitable", False)
    ):
        return {
            "status": "corpus_not_suitable",
            "corpus_suitable": False,
            "blockers": list(cve_corpus_status.get("blockers", ())),
            "inputs": inputs,
            "candidates": [],
        }

    if cve_documents is None:
        try:
            docs = load_cve_documents(corpus_path)
        except RetrievalArtifactError as error:
            return {
                "status": "corpus_unavailable" if has_inputs else "not_requested",
                "corpus_suitable": False,
                "blockers": [error.public_message],
                "inputs": inputs,
                "candidates": [],
            }
    else:
        if not isinstance(cve_documents, Sequence) or isinstance(cve_documents, (str, bytes)):
            raise RetrievalArtifactError(
                "CVE corpus must be a sequence of CVE records.",
                public_message="CVE reference corpus is invalid or corrupted.",
            )
        docs = list(cve_documents)

    suitability = assess_cve_corpus_suitability(docs)
    if not suitability["suitable"] and not allow_unsuitable:
        return {
            "status": "corpus_not_suitable" if has_inputs else "not_requested",
            "corpus_suitable": False,
            "blockers": suitability["blockers"],
            "inputs": inputs,
            "candidates": [],
        }

    if not has_inputs:
        return {
            "status": "not_requested",
            "corpus_suitable": suitability["suitable"],
            "blockers": suitability["blockers"],
            "inputs": inputs,
            "candidates": [],
        }

    active_docs: dict[str, Mapping[str, Any]] = {}
    rejected_docs: dict[str, Mapping[str, Any]] = {}
    for doc in docs:
        cve_id = doc.get("cve_id")
        if not isinstance(cve_id, str) or not _CVE_PATTERN.fullmatch(cve_id.strip()):
            continue
        key = cve_id.strip().upper()
        if isinstance(doc.get("status"), str) and doc["status"].strip().casefold() == "rejected":
            rejected_docs[key] = doc
        else:
            active_docs[key] = doc

    candidates: list[dict[str, Any]] = []
    seen_cves: set[str] = set()
    product_norms = [
        canon
        for item in inputs["products"]
        for canon in (_canonical_product_name(item),)
        if canon and canon not in _INVALID_PLACEHOLDERS
    ]
    version_norms = [item.strip() for item in inputs["versions"] if item.strip()]
    invalid_versions = list(inputs["invalid_versions"])

    # 1. Explicit CVE identifier lookup
    for cve_id in inputs["cve_ids"]:
        if cve_id in rejected_docs:
            candidates.append(_candidate_record(
                rejected_docs[cve_id],
                match_classification="rejected_cve_reference",
                match_reason=(
                    f"Alert referenced {cve_id}, which is marked Rejected in NVD; "
                    "not usable as vulnerability evidence."
                ),
            ))
            seen_cves.add(cve_id)
            continue
        doc = active_docs.get(cve_id)
        if doc is None:
            continue
        seen_cves.add(cve_id)
        doc_products = doc.get("affected_products") or ()
        named_entries = [
            entry for entry in doc_products
            if isinstance(entry, Mapping)
            and _canonical_product_name(entry.get("product")) not in _INVALID_PLACEHOLDERS
        ]
        if not product_norms or not named_entries:
            classification = "exact_cve_id" if not named_entries else "partial_product_unverified"
            reason = (
                f"CVE identifier {cve_id} matched NVD reference metadata, but asset applicability "
                "requires independent vulnerability/patch verification."
            )
            candidates.append(_candidate_record(doc, match_classification=classification, match_reason=reason))
            continue

        product_matched_entries = [
            entry for entry in named_entries
            if _product_matches_entry(product_norms, entry)
        ]
        if not product_matched_entries:
            candidates.append(_candidate_record(
                doc,
                match_classification="partial_product_mismatch",
                match_reason=(
                    f"CVE identifier {cve_id} matched NVD record, but observed product "
                    f"{inputs['products']} does not match documented NVD product entries."
                ),
            ))
            continue
        if not version_norms:
            if invalid_versions:
                candidates.append(_candidate_record(
                    doc,
                    match_classification="partial_version_unverified",
                    match_reason=(
                        f"CVE {cve_id} and product matched, but supplied version {invalid_versions} "
                        "could not be parsed as a concrete software version."
                    ),
                ))
            else:
                candidates.append(_candidate_record(
                    doc,
                    match_classification="partial_version_missing",
                    match_reason=(
                        f"CVE {cve_id} and product matched NVD reference, but software version "
                        "was not supplied to confirm vulnerable version range."
                    ),
                ))
            continue
        version_checks = [
            _version_matches_constraint(ver, entry)
            for ver in version_norms
            for entry in product_matched_entries
        ]
        if any(result is True for result in version_checks):
            candidates.append(_candidate_record(
                doc,
                match_classification="exact",
                match_reason=(
                    f"Exact CVE, product, and version range match for {cve_id}; "
                    "remains a reference candidate until verified on the host."
                ),
            ))
        elif all(result is False for result in version_checks):
            candidates.append(_candidate_record(
                doc,
                match_classification="partial_version_mismatch",
                match_reason=(
                    f"CVE {cve_id} and product matched, but supplied version {inputs['versions']} "
                    "is outside the documented NVD affected version constraint."
                ),
            ))
        else:
            candidates.append(_candidate_record(
                doc,
                match_classification="partial_version_unconstrained",
                match_reason=(
                    f"CVE {cve_id} and product matched, but NVD entry lacks parseable version "
                    "constraints to verify the observed version."
                ),
            ))

    # 2. Product/version lookup for documents not already matched by explicit CVE ID
    if product_norms:
        product_matches: list[tuple[Mapping[str, Any], str, str]] = []
        for cve_id, doc in active_docs.items():
            if cve_id in seen_cves:
                continue
            named_entries = [
                entry for entry in (doc.get("affected_products") or ())
                if isinstance(entry, Mapping)
                and _canonical_product_name(entry.get("product")) not in _INVALID_PLACEHOLDERS
            ]
            matched_entries = [
                entry for entry in named_entries
                if _product_matches_entry(product_norms, entry)
            ]
            if not matched_entries:
                continue
            if not version_norms:
                if invalid_versions:
                    product_matches.append((
                        doc,
                        "partial_version_unverified",
                        f"Product {inputs['products']} matches {cve_id}, but version {invalid_versions} is unparseable.",
                    ))
                else:
                    product_matches.append((
                        doc,
                        "partial_version_missing",
                        f"Product {inputs['products']} matches {cve_id} reference, but software version is missing.",
                    ))
                continue
            checks = [
                _version_matches_constraint(ver, entry)
                for ver in version_norms
                for entry in matched_entries
            ]
            if any(res is True for res in checks):
                product_matches.append((
                    doc,
                    "exact_product_version",
                    f"Product and version match NVD candidate {cve_id}; independent patch check required.",
                ))
            elif all(res is False for res in checks):
                continue
            else:
                product_matches.append((
                    doc,
                    "partial_version_unconstrained",
                    f"Product matches NVD candidate {cve_id}, but version constraint is absent or unparseable.",
                ))

        is_ambiguous = len(product_matches) > 1
        for doc, base_class, reason in product_matches:
            classification = (
                f"ambiguous_{base_class}" if is_ambiguous else base_class
            )
            full_reason = (
                f"Ambiguous product/version match across {len(product_matches)} CVEs: {reason}"
                if is_ambiguous
                else reason
            )
            candidates.append(_candidate_record(
                doc,
                match_classification=classification,
                match_reason=full_reason,
            ))

    if not candidates:
        status = "unmatched"
    elif any(item["match_classification"].startswith("ambiguous") for item in candidates):
        status = "ambiguous"
    elif any(item["match_classification"] in {"exact", "exact_cve_id", "exact_product_version"} for item in candidates):
        status = "matched"
    else:
        status = "partial"

    return {
        "status": status,
        "corpus_suitable": suitability["suitable"],
        "blockers": suitability["blockers"],
        "inputs": inputs,
        "candidates": candidates,
    }
