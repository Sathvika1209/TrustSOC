"""Threat Intelligence Agent wrapper.

Reuses the tested implementation in scripts/demo_threat_intel.py unchanged.
Heavy resources are loaded once; analyze_alert can then run for many alerts.
"""
import logging
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import demo_threat_intel as demo  # noqa: E402
from agents.cve_enrichment import (  # noqa: E402
    assess_cve_corpus_suitability,
    load_cve_documents,
)
from decision.contracts import (  # noqa: E402
    RetrievalArtifactError,
    RetrievalEmbeddingError,
    RetrievalIndexError,
    RetrievalModelError,
    RetrievalServiceError,
)
from policy.conflicts import PolicyConflictError, detect_policy_conflicts  # noqa: E402
from policy.models import (  # noqa: E402
    OrganizationPolicy,
    ThreatIntelSourceId,
    build_default_policy,
)
from policy.validation import require_valid_policy  # noqa: E402


logger = logging.getLogger(__name__)


class ThreatIntelAgent:
    def __init__(self):
        try:
            self.documents = demo.load_mitre_documents()
        except RetrievalServiceError:
            logger.exception("Failed to load MITRE ATT&CK corpus artifacts.")
            raise
        except (FileNotFoundError, OSError, UnicodeDecodeError, ValueError) as error:
            logger.exception("Failed to load MITRE ATT&CK corpus artifacts.")
            raise RetrievalArtifactError(
                "Threat intelligence corpus artifacts are unavailable or invalid."
            ) from error

        try:
            self.model = demo.create_embedding_model(demo.MODEL_NAME)
        except RetrievalModelError:
            logger.exception("Failed to load MITRE embedding model.")
            raise
        except (ImportError, OSError, RuntimeError, ValueError) as error:
            logger.exception("Failed to load MITRE embedding model.")
            raise RetrievalModelError() from error

        try:
            self.index = demo.build_mitre_index(self.documents, self.model)
        except RetrievalServiceError:
            logger.exception("Failed to initialize MITRE FAISS index.")
            raise
        except demo.ArtifactError as error:
            logger.exception("MITRE retrieval artifacts failed validation.")
            raise RetrievalArtifactError() from error
        except (FileNotFoundError, OSError, RuntimeError, ValueError) as error:
            logger.exception("Failed to build or load MITRE FAISS index.")
            raise RetrievalIndexError(
                "Threat intelligence retrieval index could not be initialized.",
                public_message="Threat intelligence retrieval index could not be initialized.",
            ) from error

        try:
            self.detection_evidence = demo.load_detection_evidence()
        except RetrievalServiceError:
            logger.exception("Failed to load MITRE detection guidance artifacts.")
            raise
        except (FileNotFoundError, OSError, UnicodeDecodeError, ValueError) as error:
            logger.exception("Failed to load MITRE detection guidance artifacts.")
            raise RetrievalArtifactError(
                "Threat intelligence detection reference artifacts are unavailable or invalid."
            ) from error

        self.cve_documents = None
        try:
            pilot_docs = load_cve_documents()
            self.cve_corpus_status = assess_cve_corpus_suitability(pilot_docs)
            if self.cve_corpus_status["suitable"]:
                self.cve_documents = pilot_docs
            else:
                logger.warning(
                    "Pilot NVD CVE corpus excluded from runtime retrieval: %s",
                    "; ".join(self.cve_corpus_status["blockers"]),
                )
        except RetrievalArtifactError:
            self.cve_corpus_status = {
                "suitable": False,
                "blockers": ["Pilot NVD CVE corpus is unavailable or unreadable."],
            }

    def load_alert(self, sample_number, data_path=None):
        if data_path is None:
            return demo.load_sample_alert(sample_number)
        original = demo.SAMPLE_DATA_PATH
        demo.SAMPLE_DATA_PATH = Path(data_path)
        try:
            return demo.load_sample_alert(sample_number)
        finally:
            demo.SAMPLE_DATA_PATH = original

    def analyze_alert(self, alert, top_k=5, *, policy: OrganizationPolicy | None = None):
        effective_policy = (
            require_valid_policy(policy)
            if policy is not None
            else build_default_policy()
        )
        policy_conflicts = detect_policy_conflicts(effective_policy)
        if policy_conflicts.has_conflicts:
            raise PolicyConflictError(policy_conflicts.conflicts)
        mitre_approved = effective_policy.threat_intel.is_source_approved(
            ThreatIntelSourceId.MITRE_ATTACK.value
        )
        cve_approved = effective_policy.threat_intel.is_source_approved(
            ThreatIntelSourceId.NVD_CVE.value
        )

        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
            raise ValueError("top_k must be at least 1.")

        if mitre_approved:
            if not getattr(self, "documents", None):
                logger.error("ThreatIntelAgent documents corpus is not initialized.")
                raise RetrievalArtifactError(
                    "Threat intelligence knowledge-base corpus is unavailable.",
                    public_message="Threat intelligence knowledge-base corpus is unavailable.",
                )
            if getattr(self, "detection_evidence", None) is None:
                logger.error("ThreatIntelAgent detection guidance is not initialized.")
                raise RetrievalArtifactError(
                    "Threat intelligence detection reference artifacts are unavailable.",
                    public_message="Threat intelligence detection reference artifacts are unavailable.",
                )

            query = demo.build_retrieval_query(alert)
            try:
                evidence = demo.retrieve_mitre_evidence(
                    query, self.documents, self.model, self.index, top_k=top_k
                )
            except RetrievalServiceError:
                logger.exception("Threat intelligence retrieval failed.")
                raise
            except demo.ArtifactError as error:
                logger.exception("Threat intelligence retrieval artifact validation failed.")
                raise RetrievalArtifactError() from error
            except (OSError, RuntimeError) as error:
                logger.exception("Threat intelligence retrieval execution failed.")
                raise RetrievalServiceError() from error
        else:
            evidence = []

        if cve_approved:
            cve_documents = getattr(self, "cve_documents", None)
            cve_corpus_status = getattr(self, "cve_corpus_status", None)
        else:
            cve_documents = None
            cve_corpus_status = {
                "suitable": False,
                "disabled_by_policy": True,
                "blockers": [
                    "NVD CVE threat-intelligence source is disabled by organization policy."
                ],
            }

        result = demo.validate_mitre_evidence(
            alert,
            evidence,
            getattr(self, "detection_evidence", None),
            cve_documents=cve_documents,
            cve_corpus_status=cve_corpus_status,
            mitre_enabled=mitre_approved,
        )
        result["threat_intel_policy"] = {
            "organization_id": effective_policy.organization_id,
            "policy_id": effective_policy.policy_id,
            "policy_version": effective_policy.version,
            "mitre_attack_enabled": mitre_approved,
            "nvd_cve_enabled": cve_approved,
            "treat_as_factual_evidence": False,
        }
        return result
