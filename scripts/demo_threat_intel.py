
from pathlib import Path
import json
import argparse
import csv
from collections.abc import Mapping
import math
import numbers
import os
import re
import sys

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import numpy as np
import pandas as pd
import faiss
from sentence_transformers import SentenceTransformer
from retrieval_artifacts import (
    ArtifactError,
    DOCS_PATH as SHARED_DOCS_PATH,
    MODEL_NAME,
    NORMALIZE_EMBEDDINGS,
    _l2_normalize_matrix,
    build_or_reuse_index,
    validate_corpus_documents,
    validate_embeddings,
)
from agents.cve_enrichment import match_cve_candidates
from decision.contracts import (
    RetrievalArtifactError,
    RetrievalEmbeddingError,
    RetrievalIndexError,
    RetrievalModelError,
    RetrievalServiceError,
    evidence_support_issue,
    investigation_context_from_alert,
    is_factual_evidence_eligible,
)
from decision.provenance import (
    build_sample_provenance,
    copy_provenance,
    scrub_label_keys,
)

MITRE_DOCS_PATH = SHARED_DOCS_PATH

LEGACY_SAMPLE_DATA_PATH = (
    PROJECT_DIR / "data" / "processed"
    / "Friday-WorkingHours-Morning.pcap_ISCX_recovered.csv"
)
DEFAULT_NORMALIZED_SAMPLE_PATH = (
    Path(os.environ.get(
        "TRUSTSOC_PROCESSED_DATA_DIR",
        PROJECT_DIR / "data" / "processed" / "cicids2017_phase1",
    ))
    / "Friday-WorkingHours-Morning.pcap_ISCX.normalized.csv"
)
ALTERNATE_NORMALIZED_SAMPLE_PATH = (
    PROJECT_DIR
    / "data"
    / "processed"
    / "cicids2017"
    / "Friday-WorkingHours-Morning.pcap_ISCX.normalized.csv"
)
_sample_path_candidates = [DEFAULT_NORMALIZED_SAMPLE_PATH]
if "TRUSTSOC_PROCESSED_DATA_DIR" not in os.environ:
    _sample_path_candidates.append(ALTERNATE_NORMALIZED_SAMPLE_PATH)
_sample_path_candidates.append(LEGACY_SAMPLE_DATA_PATH)
SAMPLE_DATA_PATH = next(
    (path for path in _sample_path_candidates if path.exists()),
    DEFAULT_NORMALIZED_SAMPLE_PATH,
)

DETECTION_EVIDENCE_PATH = (
    PROJECT_DIR
    / "data"
    / "knowledge_base"
    / "mitre_attack"
    / "detection_evidence.json"
)

def load_mitre_documents():
    if not MITRE_DOCS_PATH.exists():
        raise RetrievalArtifactError(
            f"MITRE documents not found: {MITRE_DOCS_PATH}",
            public_message="Threat intelligence knowledge-base corpus is unavailable.",
        )

    try:
        with open(MITRE_DOCS_PATH, "r", encoding="utf-8") as file:
            documents = json.load(file)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RetrievalArtifactError(
            f"MITRE documents could not be loaded: {error}",
        ) from error

    try:
        return validate_corpus_documents(documents)
    except ArtifactError as error:
        raise RetrievalArtifactError(str(error)) from error


def _embedding_runtime_options():
    options = {}
    device = os.environ.get("TRUSTSOC_EMBEDDING_DEVICE", "").strip()
    if device:
        options["device"] = device
    cache_dir = os.environ.get("TRUSTSOC_EMBEDDING_CACHE_DIR", "").strip()
    if cache_dir:
        options["cache_folder"] = cache_dir
    offline_raw = os.environ.get("TRUSTSOC_EMBEDDING_OFFLINE", "").strip().lower()
    if offline_raw in {"1", "true", "yes", "on"}:
        options["local_files_only"] = True
    return options


def create_embedding_model(model_name=MODEL_NAME):
    options = _embedding_runtime_options()
    try:
        model = (
            SentenceTransformer(model_name, **options)
            if options
            else SentenceTransformer(model_name)
        )
    except (ImportError, OSError, RuntimeError, ValueError, TypeError) as error:
        raise RetrievalModelError(
            f"Failed to initialize embedding model {model_name!r}: {error}"
        ) from error

    if hasattr(model, "get_sentence_embedding_dimension") and callable(
        model.get_sentence_embedding_dimension
    ):
        dim = model.get_sentence_embedding_dimension()
        if not isinstance(dim, int) or isinstance(dim, bool) or dim <= 0:
            raise RetrievalModelError(
                f"Embedding model returned invalid dimension: {dim!r}"
            )
    return model


def build_mitre_index(documents, model):
    if model is None or not hasattr(model, "encode"):
        raise RetrievalModelError("Embedding model is unavailable for index initialization.")
    try:
        validate_corpus_documents(documents)
        index = build_or_reuse_index(
            faiss,
            documents,
            model,
            MODEL_NAME,
            normalize_embeddings=NORMALIZE_EMBEDDINGS,
        )
        if hasattr(model, "get_sentence_embedding_dimension") and callable(
            model.get_sentence_embedding_dimension
        ):
            model_dim = model.get_sentence_embedding_dimension()
            if (
                isinstance(model_dim, int)
                and not isinstance(model_dim, bool)
                and isinstance(getattr(index, "d", None), int)
                and index.d != model_dim
            ):
                raise RetrievalArtifactError(
                    f"FAISS index dimension {index.d} does not match model dimension {model_dim}."
                )
        return index
    except ArtifactError as error:
        raise RetrievalArtifactError(str(error)) from error
    except (OSError, RuntimeError, ValueError) as error:
        raise RetrievalIndexError(
            f"Could not initialize FAISS retrieval index: {error}",
            public_message="Threat intelligence retrieval index could not be initialized.",
        ) from error


_QUERY_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "att", "be", "by", "ck", "find",
    "for", "from", "in", "into", "is", "it", "mitre", "of", "on", "or",
    "other", "over", "related", "such", "system", "technique", "techniques",
    "that", "the", "this", "through", "to", "using", "with",
})

_BEHAVIOR_QUERY_EXPANSIONS = (
    (
        ("lateral movement", "remote service", "remote services", "ssh", "rdp", "smb", "winrm", "telnet"),
        "remote login interactive remote access valid accounts session telnet VNC RDP SMB SSH",
    ),
    (
        ("automatically transferring", "automated exfiltration", "automated transfer", "exfiltrat"),
        "automated processing transfer gathered collected data exfiltration channel",
    ),
    (
        ("discovering other computers", "discovering systems", "remote system", "network hosts", "computers and systems"),
        "remote system discovery listing systems IP address hostname logical identifier network",
    ),
    (
        ("scheduled task", "scheduled job", "schtasks", "crontab", "cron job", "task scheduler"),
        "scheduled task job scheduler recurring execution startup persistence schtasks cron",
    ),
)


def expand_retrieval_query(query):
    """Apply conservative behavior-oriented expansion without injecting attack verdicts."""
    if not isinstance(query, str) or not query.strip():
        return ""
    lowered = query.casefold()
    additions = []
    for triggers, expansion in _BEHAVIOR_QUERY_EXPANSIONS:
        if any(trigger in lowered for trigger in triggers):
            additions.append(expansion)
    if not additions:
        return query
    return f"{query}\nBehavior concepts: {'; '.join(additions)}"


def _tokenize_for_rerank(text):
    tokens = [
        tok for tok in re.findall(r"[a-z0-9]{2,}", str(text or "").casefold())
        if tok not in _QUERY_STOPWORDS
    ]
    bigrams = [f"{tokens[i]} {tokens[i + 1]}" for i in range(len(tokens) - 1)]
    return set(tokens), set(bigrams)


def _rerank_mitre_candidates(query, candidates):
    """Combine normalized vector similarity with lightweight lexical alignment."""
    if len(candidates) <= 1:
        return candidates
    q_tokens, q_bigrams = _tokenize_for_rerank(query)
    if not q_tokens:
        return candidates

    scored = []
    any_lexical_hit = False
    for index_pos, item in enumerate(candidates):
        name = str(item.get("name", ""))
        description = str(item.get("description", ""))
        tactics_text = " ".join(str(t) for t in (item.get("tactics") or ()))
        platforms_text = " ".join(str(p) for p in (item.get("platforms") or ()))

        name_tokens, name_bigrams = _tokenize_for_rerank(name)
        body_tokens, body_bigrams = _tokenize_for_rerank(
            f"{description} {tactics_text} {platforms_text}"
        )

        token_union = name_tokens | body_tokens
        token_recall = (len(q_tokens & token_union) / len(q_tokens)) if q_tokens else 0.0
        name_token_hit = (
            (len(q_tokens & name_tokens) / len(name_tokens))
            if name_tokens
            else 0.0
        )
        bigram_overlap = (
            (len(q_bigrams & (name_bigrams | body_bigrams)) / len(q_bigrams))
            if q_bigrams
            else 0.0
        )
        name_phrase_bonus = 0.25 if (q_bigrams & name_bigrams) else 0.0
        lexical_score = min(
            1.0,
            (0.45 * token_recall)
            + (0.35 * name_token_hit)
            + (0.20 * bigram_overlap)
            + name_phrase_bonus,
        )
        if lexical_score > 0.0:
            any_lexical_hit = True

        distance = float(item.get("distance", 0.0))
        semantic_sim = max(0.0, 1.0 - (distance / 2.0))
        hybrid_score = (0.72 * semantic_sim) + (0.28 * lexical_score)
        scored.append((hybrid_score, -distance, -index_pos, item))

    if not any_lexical_hit:
        return candidates

    scored.sort(key=lambda entry: (entry[0], entry[1], entry[2]), reverse=True)
    return [entry[3] for entry in scored]


def _check_query_embedding(query_embedding, index):
    if query_embedding is None:
        raise RetrievalEmbeddingError("Embedding model returned no embedding vector.")
    if getattr(query_embedding, "size", None) == 0:
        raise RetrievalEmbeddingError("Embedding model returned an empty embedding vector.")

    index_dim = getattr(index, "d", None)
    expected_dim = (
        index_dim
        if isinstance(index_dim, int) and not isinstance(index_dim, bool) and index_dim > 0
        else None
    )

    ndim = getattr(query_embedding, "ndim", None)
    if ndim is not None:
        if ndim != 2:
            raise RetrievalEmbeddingError(
                f"Query embedding must be 2D; got {ndim}D."
            )
        shape = getattr(query_embedding, "shape", None)
        if not isinstance(shape, (tuple, list)) or len(shape) != 2 or shape[0] != 1 or shape[1] <= 0:
            raise RetrievalEmbeddingError(
                f"Unexpected query embedding shape: {shape!r}."
            )
        if expected_dim is not None and int(shape[1]) != expected_dim:
            raise RetrievalEmbeddingError(
                f"Query embedding dimension {int(shape[1])} does not match FAISS index dimension {expected_dim}."
            )
    elif isinstance(query_embedding, (list, tuple)):
        if not query_embedding or not isinstance(query_embedding[0], (list, tuple)) or not query_embedding[0]:
            raise RetrievalEmbeddingError("Query embedding list must be a non-empty 2D vector.")
        if expected_dim is not None and len(query_embedding[0]) != expected_dim:
            raise RetrievalEmbeddingError(
                f"Query embedding dimension {len(query_embedding[0])} does not match FAISS index dimension {expected_dim}."
            )

    try:
        validate_embeddings(
            query_embedding,
            expected_count=1 if ndim is not None or isinstance(query_embedding, (list, tuple)) else None,
            expected_dimension=expected_dim,
        )
    except ArtifactError as error:
        if ndim is None and not isinstance(query_embedding, (list, tuple)):
            pass
        else:
            raise RetrievalEmbeddingError(str(error)) from error

    isfinite = getattr(np, "isfinite", None)
    all_fn = getattr(np, "all", None)
    if callable(isfinite) and callable(all_fn) and hasattr(query_embedding, "ndim"):
        try:
            if not bool(all_fn(isfinite(query_embedding))):
                raise RetrievalEmbeddingError("Embedding vector contained non-finite values.")
        except TypeError:
            pass
    if isinstance(query_embedding, (list, tuple)):
        for val in query_embedding[0]:
            try:
                if not math.isfinite(float(val)):
                    raise RetrievalEmbeddingError("Embedding vector contained non-finite values.")
            except (TypeError, ValueError) as error:
                raise RetrievalEmbeddingError("Embedding vector contained non-numeric values.") from error


def retrieve_mitre_evidence(
    query,
    documents,
    model,
    index,
    top_k=5,
    *,
    expand_query=True,
    rerank=True,
):
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        raise ValueError("top_k must be at least 1.")
    if not isinstance(documents, list) or not documents:
        raise RetrievalArtifactError(
            "MITRE document corpus is missing or empty.",
            public_message="Threat intelligence knowledge-base corpus is unavailable.",
        )
    seen_tids = set()
    for pos, doc in enumerate(documents):
        if not isinstance(doc, Mapping):
            raise RetrievalArtifactError(
                f"MITRE document at index {pos} must be a mapping."
            )
        tid = doc.get("technique_id")
        if tid is not None:
            if not isinstance(tid, str) or not tid.strip():
                raise RetrievalArtifactError(
                    f"MITRE document at index {pos} has invalid technique_id."
                )
            norm_tid = tid.strip().upper()
            if norm_tid in seen_tids:
                raise RetrievalArtifactError(
                    f"Duplicate technique_id detected in retrieval corpus: {tid}"
                )
            seen_tids.add(norm_tid)

    if model is None or not hasattr(model, "encode"):
        raise RetrievalModelError()
    if index is None or not hasattr(index, "search"):
        raise RetrievalIndexError(
            "Retrieval index is unavailable.",
            public_message="Threat intelligence retrieval index is unavailable.",
        )

    effective_query = expand_retrieval_query(query) if expand_query else query

    try:
        try:
            query_embedding = model.encode(
                [effective_query],
                convert_to_numpy=True,
                normalize_embeddings=NORMALIZE_EMBEDDINGS,
            )
        except TypeError:
            query_embedding = model.encode(
                [effective_query],
                convert_to_numpy=True,
            )
        query_embedding = np.asarray(query_embedding, dtype="float32")
    except RetrievalServiceError:
        raise
    except (RuntimeError, OSError, ValueError, TypeError) as error:
        raise RetrievalEmbeddingError(f"Query encoding failed: {error}") from error

    _check_query_embedding(query_embedding, index)
    if NORMALIZE_EMBEDDINGS:
        query_embedding = _l2_normalize_matrix(query_embedding)

    pool_k = (
        min(max(top_k * 4, 20), len(documents))
        if rerank and len(documents) > top_k and hasattr(index, "ntotal")
        else min(top_k, len(documents))
    )

    try:
        distances, indices = index.search(query_embedding, pool_k)
    except RetrievalServiceError:
        raise
    except (RuntimeError, OSError, ValueError) as error:
        raise RetrievalIndexError(f"FAISS index search failed: {error}") from error

    if len(distances) == 0 or len(indices) == 0:
        return []

    raw_candidates = []
    for distance, document_index in zip(distances[0], indices[0]):
        if document_index < 0:
            continue

        idx_int = int(document_index)
        if idx_int >= len(documents):
            raise RetrievalArtifactError(
                f"FAISS index returned out-of-range document index {idx_int} for corpus size {len(documents)}."
            )
        document = documents[idx_int]
        dist_val = float(distance)
        sim_score = max(0.0, 1.0 - (dist_val / 2.0))
        raw_candidates.append({
            "source": document.get("source", "MITRE ATT&CK"),
            "technique_id": document.get("technique_id"),
            "name": document.get("name", "Unknown technique"),
            "description": document.get("description", ""),
            "distance": dist_val,
            "similarity_score": round(sim_score, 6),
            "tactics": list(document.get("tactics", [])),
            "platforms": list(document.get("platforms", [])),
            "is_subtechnique": document.get("is_subtechnique"),
        })

    ranked = (
        _rerank_mitre_candidates(effective_query, raw_candidates)
        if rerank
        else raw_candidates
    )[:top_k]

    results = []
    for rank, item in enumerate(ranked, start=1):
        results.append({"rank": rank, **item})
    return results


def create_soc_alert(row, alert_id, evidence_provenance=None):
    def replace_missing(value):
        if isinstance(value, Mapping):
            return {key: replace_missing(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [replace_missing(item) for item in value]
        scalar = getattr(value, "item", None)
        if callable(scalar):
            value = scalar()
        return None if _is_missing(value) else value

    return replace_missing({
        "alert_id": alert_id,
        "evidence_provenance": (
            build_sample_provenance(row)
            if evidence_provenance is None
            else copy_provenance(evidence_provenance)
        ),
        "service": {
            "destination_port": row.get("Destination Port")
        },
        "flow": {
            "duration": row.get("Flow Duration"),
            "forward_packets": row.get("Total Fwd Packets"),
            "backward_packets": row.get("Total Backward Packets"),
            "forward_bytes": row.get("Total Length of Fwd Packets"),
            "backward_bytes": row.get("Total Length of Bwd Packets")
        },
        "traffic": {
            "bytes_per_second": row.get("Flow Bytes/s"),
            "packets_per_second": row.get("Flow Packets/s"),
            "forward_packets_per_second": row.get("Fwd Packets/s"),
            "backward_packets_per_second": row.get("Bwd Packets/s")
        },
        "packet_characteristics": {
            "forward_length_mean": row.get("Fwd Packet Length Mean"),
            "backward_length_mean": row.get("Bwd Packet Length Mean"),
            "packet_length_mean": row.get("Packet Length Mean"),
            "packet_length_std": row.get("Packet Length Std")
        },
        "timing": {
            "flow_iat_mean": row.get("Flow IAT Mean"),
            "flow_iat_std": row.get("Flow IAT Std"),
            "flow_iat_max": row.get("Flow IAT Max"),
            "flow_iat_min": row.get("Flow IAT Min")
        },
        "tcp_flags": {
            "fin": row.get("FIN Flag Count"),
            "syn": row.get("SYN Flag Count"),
            "rst": row.get("RST Flag Count"),
            "psh": row.get("PSH Flag Count"),
            "ack": row.get("ACK Flag Count"),
            "urg": row.get("URG Flag Count")
        },
        "connection": {
            "init_window_forward": row.get("Init_Win_bytes_forward"),
            "init_window_backward": row.get("Init_Win_bytes_backward"),
            "active_mean": row.get("Active Mean"),
            "idle_mean": row.get("Idle Mean")
        }
    })



def _eligible_alert_view(alert, context=None):
    cleaned = scrub_label_keys(alert)
    provenance = cleaned.get("evidence_provenance")
    has_provenance = isinstance(provenance, Mapping) and bool(provenance)
    if context is None and not has_provenance:
        return cleaned

    resolved_context = context
    if resolved_context is None:
        context_input = dict(cleaned)
        if not context_input.get("investigation_id") and not context_input.get("alert_id"):
            context_input["alert_id"] = "transient-alert"
        resolved_context = investigation_context_from_alert(context_input)

    view = {}
    for meta_key in ("alert_id", "investigation_id", "source_type", "source_system", "evidence_provenance"):
        if meta_key in cleaned:
            view[meta_key] = cleaned[meta_key]

    for item in resolved_context.evidence:
        if not is_factual_evidence_eligible(item):
            continue
        field_path = item.provenance.get("field_path")
        if not isinstance(field_path, str) or not field_path.strip():
            continue
        parts = field_path.split(".")
        target = view
        for part in parts[:-1]:
            child = target.get(part)
            if not isinstance(child, dict):
                child = {}
                target[part] = child
            target = child
        target[parts[-1]] = item.value
    return view


def _derive_behavior_descriptors(alert):
    """Derive concise behavior-oriented retrieval cues strictly from observed telemetry."""
    descriptors = []
    service = alert.get("service") if isinstance(alert.get("service"), Mapping) else {}
    flow = alert.get("flow") if isinstance(alert.get("flow"), Mapping) else {}
    dst_port = service.get("destination_port")
    text_blob = " ".join(
        str(val)
        for val in (
            alert.get("process"),
            alert.get("process_tree"),
            alert.get("command_line"),
            alert.get("endpoint_events"),
            alert.get("user"),
            alert.get("authentication_events"),
            alert.get("event_type"),
            alert.get("rule_name"),
            alert.get("detection_reason"),
            alert.get("source_alert"),
            alert.get("security_event_context"),
        )
        if not _is_missing(val)
    ).casefold()

    if dst_port in {22, 23, 3389, 445, 5985, 5986} or any(
        tok in text_blob
        for tok in ("sshd", "ssh ", "rdp", "smb", "winrm", "telnet", "remote service", "remote logon", "psexec")
    ):
        descriptors.append(
            "remote service connection, remote login session, or valid accounts administration"
        )
    if any(
        tok in text_blob
        for tok in ("schtasks", "task scheduler", "crontab", "cron", "scheduled task", "scheduled job", "at.exe")
    ):
        descriptors.append("scheduled task or recurring job execution")
    if any(
        tok in text_blob
        for tok in ("ipconfig", "ifconfig", "arp", "route", "nltest", "net view", "nmap", "whoami", "discovery")
    ):
        descriptors.append(
            "system configuration, local process, user account, or remote system enumeration"
        )
    if any(tok in text_blob for tok in ("powershell", "cmd.exe", "/bin/sh", "bash", "script", "encodedcommand")):
        descriptors.append("command and scripting interpreter execution")
    fwd_bytes = flow.get("forward_bytes")
    bwd_bytes = flow.get("backward_bytes")
    if (
        isinstance(fwd_bytes, numbers.Real)
        and isinstance(bwd_bytes, numbers.Real)
        and fwd_bytes > max(100_000, bwd_bytes * 5)
    ) or any(tok in text_blob for tok in ("exfiltrat", "outbound transfer", "automated transfer")):
        descriptors.append("automated or outbound network data transfer")
    return descriptors


def build_retrieval_query(alert, *, context=None):
    if not isinstance(alert, Mapping):
        raise TypeError("Alert must be a mapping.")
    alert = _eligible_alert_view(alert, context=context)

    def section(name):
        value = alert.get(name, {})
        if _is_missing(value):
            return {}
        if not isinstance(value, Mapping):
            raise TypeError(f"Alert field '{name}' must be a mapping.")
        return scrub_label_keys(value)

    def clean_value(value):
        if _is_missing(value):
            return None
        if isinstance(value, Mapping):
            cleaned = {}
            for key, item in scrub_label_keys(value).items():
                cleaned_item = clean_value(item)
                if cleaned_item is not None and not _is_missing(cleaned_item):
                    cleaned[key] = cleaned_item
            return cleaned or None
        if isinstance(value, (list, tuple)):
            cleaned = []
            for item in value:
                cleaned_item = clean_value(item)
                if cleaned_item is not None and not _is_missing(cleaned_item):
                    cleaned.append(cleaned_item)
            return cleaned or None
        return value

    service = section("service")
    flow = section("flow")
    traffic = section("traffic")
    flags = section("tcp_flags")
    timing = section("timing")
    packet = section("packet_characteristics")
    connection = section("connection")

    known_flow_keys = {
        "duration",
        "forward_packets",
        "backward_packets",
        "forward_bytes",
        "backward_bytes",
        "source_port",
        "protocol",
        "source_ip",
        "destination_ip",
    }
    known_traffic_keys = {"bytes_per_second", "packets_per_second"}
    extra_flow = {
        key: value for key, value in flow.items() if key not in known_flow_keys
    }
    extra_traffic = {
        key: value
        for key, value in traffic.items()
        if key not in known_traffic_keys
    }

    fields = [
        ("Destination port", service.get("destination_port")),
        ("Source port", flow.get("source_port")),
        ("Protocol", flow.get("protocol")),
        ("Flow duration", flow.get("duration")),
        ("Forward packets", flow.get("forward_packets")),
        ("Backward packets", flow.get("backward_packets")),
        ("Forward bytes", flow.get("forward_bytes")),
        ("Backward bytes", flow.get("backward_bytes")),
        ("Additional flow telemetry", extra_flow),
        ("Bytes per second", traffic.get("bytes_per_second")),
        ("Packets per second", traffic.get("packets_per_second")),
        ("Additional traffic telemetry", extra_traffic),
        ("TCP flags", flags),
        ("Packet characteristics", packet),
        ("Flow timing", timing),
        ("Connection telemetry", connection),
        ("Process", alert.get("process")),
        ("Process tree", alert.get("process_tree")),
        ("Command line", alert.get("command_line")),
        ("Endpoint events", alert.get("endpoint_events")),
        ("Endpoint", alert.get("endpoint")),
        ("User", alert.get("user")),
        ("Account", alert.get("account")),
        ("Authentication events", alert.get("authentication_events")),
        ("Asset", alert.get("asset")),
        ("Software", alert.get("software")),
        ("Software version", alert.get("software_version")),
        ("CVE ID", alert.get("cve_id")),
        ("Affected product", alert.get("affected_product")),
        ("Security event context", alert.get("security_event_context")),
        ("Event type", alert.get("event_type")),
        ("Rule name", alert.get("rule_name")),
        ("Detection reason", alert.get("detection_reason")),
        ("Source alert", alert.get("source_alert")),
    ]
    observations = [
        f"{label}: {cleaned}"
        for label, value in fields
        if (cleaned := clean_value(value)) is not None
    ]
    if not observations:
        return "No usable telemetry or event context supplied."

    source_meta = []
    if not _is_missing(alert.get("source_type")):
        source_meta.append(f"Source format: {alert.get('source_type')}")
    if not _is_missing(alert.get("source_system")):
        source_meta.append(f"Source system: {alert.get('source_system')}")
    descriptors = _derive_behavior_descriptors(alert)
    lines = [*source_meta, *observations]
    if descriptors:
        lines.append(f"Observed activity profile: {'; '.join(descriptors)}")
    return "\n".join(lines)


def _is_missing(value):
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, Mapping):
        return all(_is_missing(item) for item in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return all(_is_missing(item) for item in value)
    try:
        missing = pd.isna(value)
    except (TypeError, ValueError):
        return False
    return isinstance(missing, (bool, np.bool_)) and bool(missing)


def inspect_alert_evidence(alert, *, context=None):
    if not isinstance(alert, Mapping):
        raise TypeError("Alert must be a mapping.")

    cleaned_alert = _eligible_alert_view(alert, context=context)

    evidence_categories = {
        "network_flow": [
            "flow", "traffic", "service", "tcp_flags",
            "timing", "packet_characteristics", "connection"
        ],
        "endpoint_telemetry": [
            "process", "process_tree", "command_line",
            "endpoint_events", "endpoint"
        ],
        "identity_telemetry": [
            "user", "account", "authentication_events"
        ],
        "asset_and_vulnerability_context": [
            "software", "software_version", "cve_id",
            "affected_product", "asset"
        ],
        "security_event_context": [
            "security_event_context", "event_type", "rule_name",
            "detection_reason", "source_alert"
        ]
    }

    inventory = {}

    for category, keys in evidence_categories.items():
        present = []

        for key in keys:
            value = cleaned_alert.get(key)
            if not _is_missing(value):
                present.append(key)

        inventory[category] = {"present": present}

    return inventory


def get_investigation_hint(technique_id):
    hints = {
        "T1016": (
            "Look for endpoint or network-device configuration discovery "
            "events, such as relevant command execution or configuration "
            "queries. Flow statistics alone do not establish discovery."
        ),
        "T1016.001": (
            "Look for endpoint evidence of connectivity checks, such as "
            "relevant ping, traceroute, or HTTP request activity. A flow "
            "record alone does not establish an internet connectivity check."
        ),
        "T1048": (
            "Look for evidence of data transfer, the protocol used, and "
            "whether the transfer was unauthorized or involved exfiltration. "
            "Byte counts alone do not establish data theft."
        ),
        "T1040": (
            "Look for packet-capture activity, interface monitoring, or "
            "other evidence of traffic sniffing. Network flow statistics "
            "alone do not establish packet capture."
        ),
        "T1070.007": (
            "Look for host or application logs and artifacts showing that "
            "network connection history or configuration evidence was "
            "removed. Flow statistics alone do not establish removal."
        ),
        "T1205.002": (
            "Look for evidence of socket-filter installation and packets "
            "matching the relevant filter conditions. A TCP flag or flow "
            "record alone does not establish socket-filter signaling."
        ),
        "T1005": (
            "Look for endpoint evidence of local file, database, or memory "
            "collection. Network-flow statistics alone do not establish "
            "local data collection."
        ),
    }

    return hints.get(
        technique_id,
        "Review the MITRE technique description and identify the "
        "specific host, network, or other telemetry needed to test "
        "its behavior. Do not infer applicability from retrieval alone."
    )


def _read_csv_headers(path):
    try:
        with path.open(newline="", encoding="utf-8-sig") as csv_file:
            raw_headers = next(csv.reader(csv_file), None)
    except (csv.Error, UnicodeDecodeError) as error:
        raise ValueError(f"Processed sample CSV is malformed: {path}") from error
    if not raw_headers:
        raise ValueError("Processed sample CSV has no columns.")
    headers = [name.strip() for name in raw_headers]
    if any(not name for name in headers):
        raise ValueError(
            "Processed sample CSV has an empty or malformed column name."
        )
    if len(set(headers)) != len(headers):
        raise ValueError(
            "Processed sample CSV has duplicate columns after trimming whitespace."
        )
    return headers


def load_detection_evidence():
    """Load structured MITRE detection guidance indexed by technique ID."""
    if not DETECTION_EVIDENCE_PATH.exists():
        raise RetrievalArtifactError(
            f"Detection evidence file not found: {DETECTION_EVIDENCE_PATH}",
            public_message="Threat intelligence detection reference artifacts are unavailable.",
        )

    try:
        with DETECTION_EVIDENCE_PATH.open("r", encoding="utf-8") as file:
            records = json.load(file)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RetrievalArtifactError(
            f"Detection evidence could not be loaded: {error}",
        ) from error

    if not isinstance(records, list):
        raise RetrievalArtifactError("Detection evidence file is malformed.")

    evidence_by_technique = {}

    for record in records:
        if not isinstance(record, Mapping):
            raise RetrievalArtifactError("Detection evidence entry is malformed.")
        technique_id = record.get("technique_id")

        if not technique_id:
            continue

        if technique_id in evidence_by_technique:
            raise RetrievalArtifactError(
                f"Duplicate detection evidence for {technique_id}"
            )

        evidence_by_technique[technique_id] = record

    return evidence_by_technique



_BENIGN_DISPOSITIONS = frozenset({
    "false_positive",
    "benign",
    "authorized",
    "authorized_activity",
    "expected_maintenance",
})
_CONTRADICTION_STR_FIELDS = frozenset({
    "verdict",
    "disposition",
    "resolution",
    "assessment",
    "status",
    "classification",
    "conclusion",
})
_CONTRADICTION_BOOL_FIELDS = frozenset({
    "allowlisted",
    "authorized",
    "authorized_activity",
    "false_positive",
    "benign",
})
_NON_TRIVIAL_DATA_COMPONENTS = frozenset({
    "Process Creation",
    "Process Metadata",
    "Process Termination",
    "Process Access",
    "Process Modification",
    "Command Execution",
    "Script Execution",
    "OS API Execution",
    "Module Load",
    "File Creation",
    "File Modification",
    "File Access",
    "File Metadata",
    "File Deletion",
    "Windows Registry Key Modification",
    "User Account Authentication",
    "Logon Session Creation",
    "Logon Session Metadata",
    "User Account Modification",
    "Service Creation",
    "Network Traffic Content",
    "Application Log Content",
})


def _evidence_index(resolved_context):
    eligible = [
        item for item in resolved_context.evidence
        if is_factual_evidence_eligible(item)
    ]
    by_path = {}
    for item in eligible:
        field_path = item.provenance.get("field_path")
        if isinstance(field_path, str) and field_path:
            by_path.setdefault(field_path, []).append(item)
    return eligible, by_path


def _matching_evidence_ids(eligible, predicate):
    return [item.evidence_id for item in eligible if predicate(item)]


def _component_satisfaction(eligible):
    def has_prefix(*prefixes):
        return _matching_evidence_ids(
            eligible,
            lambda item: any(
                (item.provenance.get("field_path") or "").startswith(prefix)
                for prefix in prefixes
            ),
        )

    def has_endpoint_key(*keys):
        return _matching_evidence_ids(
            eligible,
            lambda item: any(
                (item.provenance.get("field_path") or "").split(".")[-1] in keys
                for _ in (0,)
            )
            and (item.provenance.get("field_path") or "").startswith(
                ("endpoint_events.", "process.", "process_tree.")
            ),
        )

    process_ids = has_prefix("process.", "process_tree.") + has_endpoint_key(
        "process_name", "process_id", "image_path", "parent_process", "parent_process_name"
    )
    command_ids = has_prefix("command_line.") + _matching_evidence_ids(
        eligible,
        lambda item: (item.provenance.get("field_path") or "")
        in {"process.command_line", "endpoint_events.command_line"},
    )
    module_ids = has_endpoint_key("module_load", "loaded_modules", "dlls", "module_path")
    file_ids = has_endpoint_key(
        "file_creation", "file_modification", "file_access", "file_deletion",
        "file_hash", "file_path", "image_path", "file_name",
    )
    registry_ids = has_endpoint_key("registry", "registry_events", "registry_key")
    api_ids = has_endpoint_key("api_calls", "os_api", "api_call")
    auth_ids = has_prefix("authentication_events.")
    user_ids = has_prefix("user.", "account.") + auth_ids
    network_flow_ids = has_prefix("flow.", "connection.", "traffic.", "service.")
    network_content_ids = has_prefix("packet_characteristics.") + _matching_evidence_ids(
        eligible,
        lambda item: (item.provenance.get("field_path") or "").startswith(
            ("endpoint_events.network_content", "endpoint_events.http", "endpoint_events.payload")
        ),
    )
    app_log_ids = _matching_evidence_ids(
        eligible,
        lambda item: (item.provenance.get("field_path") or "")
        in {"security_event_context.description", "source_alert"}
        or (item.provenance.get("field_path") or "").startswith("source_alert."),
    )

    return {
        "Process Creation": process_ids,
        "Process Metadata": process_ids,
        "Process Termination": process_ids,
        "Process Access": process_ids,
        "Process Modification": process_ids,
        "Command Execution": command_ids,
        "Script Execution": command_ids,
        "OS API Execution": api_ids or (process_ids if command_ids else []),
        "Module Load": module_ids,
        "File Creation": file_ids,
        "File Modification": file_ids,
        "File Access": file_ids,
        "File Metadata": file_ids,
        "File Deletion": file_ids,
        "Windows Registry Key Modification": registry_ids,
        "User Account Authentication": auth_ids,
        "Logon Session Creation": auth_ids,
        "Logon Session Metadata": auth_ids,
        "User Account Modification": auth_ids,
        "User Account Metadata": user_ids,
        "Network Traffic Flow": network_flow_ids,
        "Network Connection Creation": network_flow_ids,
        "Network Traffic Content": network_content_ids,
        "Application Log Content": app_log_ids,
    }


def _contradiction_evidence_ids(eligible):
    ids = []
    for item in eligible:
        field_path = item.provenance.get("field_path") or ""
        leaf = field_path.split(".")[-1].casefold()
        value = item.value
        if (
            leaf in _CONTRADICTION_STR_FIELDS
            and isinstance(value, str)
            and value.strip().casefold() in _BENIGN_DISPOSITIONS
        ):
            ids.append(item.evidence_id)
        elif leaf in _CONTRADICTION_BOOL_FIELDS and value is True:
            ids.append(item.evidence_id)
    return list(dict.fromkeys(ids))


def _detection_signal_evidence_ids(eligible):
    signal_leaves = {
        "detection_name",
        "signature",
        "rule_id",
        "rule_name",
        "detection_reason",
    }
    ids = []
    for item in eligible:
        field_path = item.provenance.get("field_path") or ""
        category = item.provenance.get("category")
        leaf = field_path.split(".")[-1]
        if category == "security_event_context" and leaf in signal_leaves:
            ids.append(item.evidence_id)
    return list(dict.fromkeys(ids))


def validate_mitre_evidence(
    alert,
    evidence,
    detection_evidence=None,
    *,
    context=None,
    cve_documents=None,
    cve_corpus_status=None,
    mitre_enabled=True,
):
    resolved_context = context
    cleaned = scrub_label_keys(alert)
    if resolved_context is None:
        provenance = cleaned.get("evidence_provenance")
        if isinstance(provenance, Mapping) and provenance:
            ctx_input = dict(cleaned)
            if not ctx_input.get("investigation_id") and not ctx_input.get("alert_id"):
                ctx_input["alert_id"] = "transient-alert"
            resolved_context = investigation_context_from_alert(ctx_input)

    inventory = inspect_alert_evidence(alert, context=resolved_context)

    missing_context = [
        category
        for category, details in inventory.items()
        if not details["present"]
    ]

    eligible, _ = (
        _evidence_index(resolved_context)
        if resolved_context is not None
        else ([], {})
    )
    component_map = _component_satisfaction(eligible) if eligible else {}
    detection_ids = _detection_signal_evidence_ids(eligible)
    contradiction_ids = _contradiction_evidence_ids(eligible)
    detection_source_ids = {
        item.source_id for item in eligible if item.evidence_id in detection_ids
    }
    contradiction_sources = {
        item.source_id for item in eligible if item.evidence_id in contradiction_ids
    }
    same_source_contradiction = bool(
        not detection_source_ids or (contradiction_sources & detection_source_ids)
    )
    item_by_id = {item.evidence_id: item for item in eligible}

    candidates = []
    all_satisfied_evidence_ids = []

    for item in (evidence if mitre_enabled else ()):
        technique_id = item.get("technique_id")
        detection_record = (
            detection_evidence.get(technique_id, {})
            if detection_evidence is not None
            else {}
        )

        strategies = detection_record.get("detection_strategies", [])

        analytics = []
        satisfied_analytics = []
        candidate_satisfied_ids = []
        for strategy in strategies:
            for analytic in strategy.get("analytics", []):
                log_sources = analytic.get("log_sources", [])
                analytics.append({
                    "analytic_id": analytic.get("analytic_id"),
                    "name": analytic.get("name"),
                    "description": analytic.get("description", ""),
                    "platforms": analytic.get("platforms", []),
                    "log_sources": log_sources,
                })
                required_components = [
                    ls.get("data_component")
                    for ls in log_sources
                    if isinstance(ls, Mapping) and ls.get("data_component")
                ]
                if not required_components or not eligible:
                    continue
                if not any(
                    comp in _NON_TRIVIAL_DATA_COMPONENTS
                    for comp in required_components
                ):
                    continue
                matched_for_analytic = []
                all_matched = True
                for comp in required_components:
                    ids_for_comp = component_map.get(comp, [])
                    if not ids_for_comp:
                        all_matched = False
                        break
                    matched_for_analytic.extend(ids_for_comp)
                if all_matched:
                    satisfied_analytics.append(
                        analytic.get("name") or analytic.get("analytic_id") or "matched_analytic"
                    )
                    candidate_satisfied_ids.extend(matched_for_analytic)

        telemetry_matched = bool(satisfied_analytics)
        if telemetry_matched and detection_ids and (
            not contradiction_ids or not same_source_contradiction
        ):
            all_satisfied_evidence_ids.extend(candidate_satisfied_ids)
            applicability = "candidate_telemetry_matched"
            reason = (
                "Semantic retrieval returned this candidate and supplied alert "
                "telemetry satisfies at least one linked detection analytic's "
                "required data components alongside an explicit detection "
                "signal; analyst confirmation is still required."
            )
        else:
            applicability = "insufficient_information"
            reason = (
                "Semantic retrieval returned this candidate. Its linked "
                "detection guidance is reference material, not proof that "
                "the described behavior occurred. The available alert "
                "does not establish technique applicability."
            )

        candidates.append({
            "source": item.get("source", "MITRE ATT&CK"),
            "technique_id": technique_id,
            "technique_name": item.get("name"),
            "description": item.get("description", ""),
            "tactics": list(item.get("tactics", [])),
            "platforms": list(item.get("platforms", [])),
            "is_subtechnique": item.get("is_subtechnique"),
            "retrieval_rank": item.get("rank"),
            "retrieval_distance": item.get("distance"),
            "similarity_score": item.get("similarity_score"),
            "retrieval_status": "candidate_retrieved",
            "applicability": applicability,
            "investigation_priority": "unassessed",
            "investigation_hint": get_investigation_hint(technique_id),
            "detection_guidance": {
                "metadata_available": bool(strategies),
                "strategy_names": [
                    strategy.get("name", "")
                    for strategy in strategies
                ],
                "analytics": analytics,
                "telemetry_requirements_satisfied": telemetry_matched,
                "satisfied_analytics": satisfied_analytics,
            },
            "reason": reason,
        })

    threat_claims = []
    if contradiction_ids:
        if same_source_contradiction:
            threat_claims.append({
                "finding_id": "threat-activity-contradicted",
                "claim_id": "threat_activity:detection",
                "status": "refuted",
                "statement": (
                    "Observed or analyst-supplied evidence explicitly contradicts "
                    "malicious threat activity for the primary detection claim."
                ),
                "evidence_ids": list(dict.fromkeys(contradiction_ids)),
            })
        elif detection_ids and all_satisfied_evidence_ids:
            detection_source_ev_ids = [
                eid for eid in (*detection_ids, *all_satisfied_evidence_ids)
                if eid in item_by_id and item_by_id[eid].source_id in detection_source_ids
            ]
            cited = list(dict.fromkeys(
                detection_source_ev_ids or (*detection_ids, *all_satisfied_evidence_ids)
            ))
            threat_claims.append({
                "finding_id": "threat-activity-detection",
                "claim_id": "threat_activity:detection",
                "status": "supported",
                "statement": (
                    "Observed security detection context and corroborating telemetry "
                    "satisfy ATT&CK analytic data requirements for threat-activity "
                    "investigation."
                ),
                "evidence_ids": cited,
            })
    elif detection_ids and all_satisfied_evidence_ids:
        same_source_ev_ids = [
            eid for eid in all_satisfied_evidence_ids
            if eid in item_by_id and item_by_id[eid].source_id in detection_source_ids
        ]
        # Prefer detection-source evidence when it already satisfies telemetry so an
        # independent secondary sensor can still corroborate separately.
        analytic_cited = same_source_ev_ids if same_source_ev_ids else all_satisfied_evidence_ids
        cited = list(dict.fromkeys((*detection_ids, *analytic_cited)))
        threat_claims.append({
            "finding_id": "threat-activity-detection",
            "claim_id": "threat_activity:detection",
            "status": "supported",
            "statement": (
                "Observed security detection context and corroborating telemetry "
                "satisfy ATT&CK analytic data requirements for threat-activity "
                "investigation."
            ),
            "evidence_ids": cited,
        })

    if threat_claims:
        overall_assessment = "completed" if not missing_context else "partial"
    else:
        overall_assessment = "insufficient_information"

    cve_disabled_by_policy = (
        isinstance(cve_corpus_status, Mapping)
        and bool(cve_corpus_status.get("disabled_by_policy"))
    )
    if cve_disabled_by_policy:
        cve_result = {
            "status": "disabled_by_policy",
            "corpus_suitable": False,
            "blockers": list(cve_corpus_status.get("blockers", ())),
            "candidates": [],
        }
    else:
        cve_result = match_cve_candidates(
            cleaned,
            cve_documents=cve_documents,
            context=resolved_context,
            cve_corpus_status=cve_corpus_status,
        )

    return {
        "alert_id": alert.get("alert_id"),
        "agent": "Threat Intelligence Agent",
        "overall_assessment": overall_assessment,
        "observed_telemetry": {
            category: details["present"]
            for category, details in inventory.items()
        },
        "evidence_provenance": copy_provenance(
            alert.get("evidence_provenance", {})
        ),
        "missing_context": missing_context,
        "mitre_candidates": candidates,
        "mitre_enrichment": {
            "status": "enabled" if mitre_enabled else "disabled_by_policy",
            "candidates_count": len(candidates),
        },
        "cve_candidates": cve_result["candidates"],
        "cve_enrichment": {
            "status": cve_result["status"],
            "corpus_suitable": cve_result["corpus_suitable"],
            "blockers": cve_result["blockers"],
        },
        "threat_claims": threat_claims,
    }


def load_sample_alert(sample_number):
    if (
        isinstance(sample_number, bool)
        or not isinstance(sample_number, numbers.Integral)
        or sample_number < 1
    ):
        raise ValueError("Invalid sample number: must be a positive integer.")

    if not SAMPLE_DATA_PATH.exists():
        raise FileNotFoundError(
            f"Processed sample CSV not found: {SAMPLE_DATA_PATH}"
        )

    headers = _read_csv_headers(SAMPLE_DATA_PATH)
    if "Destination Port" not in headers:
        raise ValueError(
            "Processed sample CSV is missing required column: Destination Port."
        )

    try:
        rows_seen = 0
        frame = None
        with pd.read_csv(
            SAMPLE_DATA_PATH,
            chunksize=4096,
            low_memory=False,
            encoding="utf-8-sig",
        ) as chunks:
            for chunk in chunks:
                chunk.columns = chunk.columns.str.strip()
                next_row = sample_number - rows_seen
                if next_row <= len(chunk):
                    frame = chunk.iloc[[next_row - 1]]
                    break
                rows_seen += len(chunk)
    except (pd.errors.EmptyDataError, pd.errors.ParserError, UnicodeDecodeError) as error:
        raise ValueError(
            f"Processed sample CSV is empty or malformed: {SAMPLE_DATA_PATH}"
        ) from error

    if frame is None:
        raise ValueError(
            f"No data row found for sample number {sample_number}."
        )

    # The label is deliberately excluded from the alert.
    row = frame.iloc[0].drop(labels=["Label"], errors="ignore")
    return create_soc_alert(row, f"ALERT_{sample_number:04d}")



def create_deterministic_explanation(report):
    available = [
        category.replace("_", " ")
        for category, fields in report["observed_telemetry"].items()
        if fields
    ]

    missing = [
        category.replace("_", " ")
        for category in report["missing_context"]
    ]

    candidate_count = len(report["mitre_candidates"])
    available_text = ", ".join(available) if available else "none"
    missing_text = ", ".join(missing) if missing else "none"

    return (
        f'Alert {report["alert_id"]} has an overall assessment of '
        f'{report["overall_assessment"]}. Available telemetry includes '
        f'{available_text}. Missing context includes {missing_text}. '
        f'{candidate_count} MITRE ATT&CK candidates were retrieved, but '
        f'none is established as applicable by this assessment. '
        f'Insufficient information does not mean the alert is benign.'
    )


def print_report(alert, report):
    print("\n" + "=" * 72)
    print("TRUSTSOC | THREAT INTELLIGENCE AGENT")
    print("=" * 72)

    print("\nAlert ID:", alert["alert_id"])
    print("Destination port:", alert["service"]["destination_port"])
    print("Flow duration:", alert["flow"]["duration"])
    print("Forward packets:", alert["flow"]["forward_packets"])
    print("Backward packets:", alert["flow"]["backward_packets"])
    print("Forward bytes:", alert["flow"]["forward_bytes"])
    print("Backward bytes:", alert["flow"]["backward_bytes"])
    print("Traffic rate (bytes/sec):", alert["traffic"]["bytes_per_second"])
    print("TCP flags:", alert["tcp_flags"])

    print("\nOVERALL ASSESSMENT:", report["overall_assessment"])

    print("\nRETRIEVED MITRE ATT&CK CANDIDATES")

    for item in report["mitre_candidates"]:
        print("\n" + "-" * 60)
        print(f'{item["technique_id"]} — {item["technique_name"]}')
        print("Applicability:", item["applicability"])
        print("Reason:", item["reason"])

        if item.get("retrieval_distance") is not None:
            print("Retrieval distance:", f'{item["retrieval_distance"]:.4f}')

        print("Retrieval status:", item.get(
            "retrieval_status", "candidate_retrieved"
        ))
        print("Investigation priority:", item.get(
            "investigation_priority", "unassessed"
        ))

        guidance = item.get("detection_guidance", {})
        print("\n  DETECTION GUIDANCE")
        print("  Metadata available:", guidance.get("metadata_available", False))

        strategies = guidance.get("strategy_names", [])
        if strategies:
            for strategy_name in strategies[:3]:
                print("  Strategy:", strategy_name)
            if len(strategies) > 3:
                print(f"  ... and {len(strategies) - 3} more strategies")
        else:
            print("  No linked detection strategy was loaded.")

        analytics = guidance.get("analytics", [])
        if analytics:
            print("  Analytics linked:", len(analytics))

            for analytic in analytics[:2]:
                print("  Analytic:", analytic.get("name", "Unnamed analytic"))

                description = analytic.get("description", "").strip()
                if description:
                    print("    Description:", description[:350])

                platforms = analytic.get("platforms", [])
                if platforms:
                    print("    Platforms:", ", ".join(platforms))

                sources = analytic.get("log_sources", [])
                if sources:
                    print("    Example log sources:")
                    for source in sources[:3]:
                        component = source.get("data_component") or "Unresolved component"
                        name = source.get("name") or "Unnamed source"
                        channel = source.get("channel") or "Channel unspecified"
                        print(
                            f"      - {name} | {component} | {channel[:160]}"
                        )

            if len(analytics) > 2:
                print(f"  ... and {len(analytics) - 2} more analytics")
        else:
            print("  No analytics available for this candidate.")

        print(
            "  Interpretation: Detection guidance describes what to investigate; "
            "it does not confirm this technique occurred."
        )

    print("\nEVIDENCE GAP SUMMARY")
    print("Observed in this alert:")
    print("- Network-flow summary: duration, packet counts, byte counts, and traffic rate")
    print("- TCP flag summary")

    print("Not supplied in this alert:")
    print("- Endpoint process and command-line events")
    print("- Identity and user activity events")
    print("- Asset inventory and vulnerability context")
    print("- Additional security-event logs needed to test specific detection analytics")

    print("Recommended next step:")
    print(
        "Collect relevant endpoint, identity, asset, and security-event context "
        "before determining whether a retrieved technique applies."
    )
    print(
        "The example log sources listed under detection guidance are references; "
        "their availability in this alert has not been verified."
    )

    print("\nMISSING CONTEXT")
    for category in report["missing_context"]:
        print("-", category.replace("_", " "))

    print("\nANALYST EXPLANATION")
    print(create_deterministic_explanation(report))

    print("\nLIMITATIONS")
    print(
        "Semantic retrieval identifies candidate knowledge, "
        "not proof of technique applicability."
    )
    print(
        "Detection analytics are investigation guidance. This prototype "
        "does not verify their detection conditions against raw endpoint "
        "or identity events."
    )
    print(
        "This prototype does not establish that a specific technique "
        "occurred or that the alert is benign."
    )

    print("\n" + "=" * 72)

def main():
    parser = argparse.ArgumentParser(
        description="Run the TrustSOC Threat Intelligence demo."
    )
    parser.add_argument(
        "--sample",
        type=int,
        default=1,
        help="One-based row number from the recovered CSV (default: 1)."
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=5,
        help="Number of MITRE candidates to retrieve."
    )
    args = parser.parse_args()

    if args.sample < 1:
        parser.error("--sample must be at least 1.")
    if args.top_k < 1:
        parser.error("--top-k must be at least 1.")

    print("Loading MITRE ATT&CK documents...")
    documents = load_mitre_documents()
    print(f"Loaded {len(documents)} documents.")

    print(f"Loading embedding model: {MODEL_NAME}")
    model = create_embedding_model(MODEL_NAME)

    print("Building FAISS index...")
    index = build_mitre_index(documents, model)
    print(f"Index ready: {index.ntotal} vectors.")

    print("Loading sample alert...")
    alert = load_sample_alert(args.sample)

    query = build_retrieval_query(alert)
    evidence = retrieve_mitre_evidence(
        query, documents, model, index, top_k=args.top_k
    )

    detection_evidence = load_detection_evidence()
    print(
        "Loaded detection evidence for "
        f"{len(detection_evidence)} techniques."
    )
    report = validate_mitre_evidence(alert, evidence, detection_evidence)
    print_report(alert, report)


if __name__ == "__main__":
    main()
