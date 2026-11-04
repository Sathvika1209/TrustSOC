"""Diagnose selected ATT&CK retrieval misses without changing retrieval behavior."""

import argparse
import importlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOCS_PATH = ROOT / "data" / "knowledge_base" / "mitre_attack" / "mitre_attack_documents.json"
MANIFEST_PATH = ROOT / "data" / "knowledge_base" / "mitre_attack" / "mitre_attack.current.json"
MODEL_NAME = "all-MiniLM-L6-v2"
TOP_K = 5

KNOWN_MISSES = (
    ("LAT-001", "T1021"),
    ("EXFIL-002", "T1020"),
    ("DISC-004", "T1018"),
)


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_cases(benchmark_path):
    cases = {
        case["case_id"]: case
        for case in load_json(benchmark_path)["cases"]
    }
    missing = [case_id for case_id, _ in KNOWN_MISSES if case_id not in cases]
    if missing:
        raise ValueError(f"Benchmark cases are missing: {', '.join(missing)}")
    return cases


def inspect_source(documents, expected_id):
    """Return the indexed source document for an expected technique, if any."""
    for position, document in enumerate(documents):
        if document.get("technique_id") == expected_id:
            return {
                "exists": True,
                "position": position,
                "technique_id": expected_id,
                "name": document.get("name", ""),
                "description": document.get("description", ""),
                "text": document.get("text", ""),
            }
    return {
        "exists": False,
        "position": None,
        "technique_id": expected_id,
        "name": "",
        "description": "",
        "text": "",
    }


def inspect_artifacts(manifest_path=MANIFEST_PATH):
    """Inspect generated artifact paths without loading FAISS or a model."""
    if not manifest_path.exists():
        return {
            "available": False,
            "reason": f"FAISS manifest is missing: {manifest_path}",
            "manifest": None,
            "index_path": None,
            "metadata_path": None,
        }

    try:
        manifest = load_json(manifest_path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return {
            "available": False,
            "reason": f"FAISS manifest is malformed or unreadable: {error}",
            "manifest": None,
            "index_path": None,
            "metadata_path": None,
        }

    generation = manifest.get("generation") if isinstance(manifest, dict) else None
    if not isinstance(generation, str) or not generation:
        return {
            "available": False,
            "reason": "FAISS manifest does not contain a generation identifier.",
            "manifest": manifest,
            "index_path": None,
            "metadata_path": None,
        }

    index_path = manifest_path.parent / f"mitre_attack.{generation}.faiss"
    metadata_path = manifest_path.parent / f"mitre_attack.{generation}.metadata.json"
    missing = [
        str(path)
        for path in (index_path, metadata_path)
        if not path.exists()
    ]
    if missing:
        return {
            "available": False,
            "reason": "Active FAISS generation is incomplete; missing: "
            + ", ".join(missing),
            "manifest": manifest,
            "index_path": index_path,
            "metadata_path": metadata_path,
        }

    return {
        "available": True,
        "reason": "Active FAISS index and metadata paths exist.",
        "manifest": manifest,
        "index_path": index_path,
        "metadata_path": metadata_path,
    }


def _blocked(reason):
    return {"status": "blocked", "reason": reason, "results": []}


def run_retrieval(query, documents, artifacts):
    """Run the existing retrieval components when all runtime prerequisites exist."""
    dependency_modules = {}
    dependency_errors = []
    for module_name in ("faiss", "numpy", "sentence_transformers"):
        try:
            dependency_modules[module_name] = importlib.import_module(module_name)
        except Exception as error:
            dependency_errors.append(
                f"{module_name}: {type(error).__name__}: {error}"
            )

    if not artifacts["available"] or dependency_errors:
        reasons = []
        if not artifacts["available"]:
            reasons.append(artifacts["reason"])
        if dependency_errors:
            reasons.append(
                "Embedding/retrieval runtime dependencies are unavailable: "
                + "; ".join(dependency_errors)
            )
        return _blocked("; ".join(reasons))

    faiss = dependency_modules["faiss"]
    numpy = dependency_modules["numpy"]
    sentence_transformers = dependency_modules["sentence_transformers"]

    try:
        retrieval_artifacts = importlib.import_module("retrieval_artifacts")
        model = sentence_transformers.SentenceTransformer(MODEL_NAME)
        index = retrieval_artifacts.load_validated_index(
            faiss, documents, MODEL_NAME
        )
        vector = model.encode(
            [query], convert_to_numpy=True, normalize_embeddings=False
        )
        vector = numpy.asarray(vector, dtype="float32")
        distances, indices = index.search(vector, min(TOP_K, len(documents)))
    except Exception as error:
        return _blocked(
            f"Runtime retrieval could not be completed: "
            f"{type(error).__name__}: {error}"
        )

    results = []
    for rank, (distance, index_number) in enumerate(
        zip(distances[0], indices[0]), start=1
    ):
        if index_number < 0:
            continue
        document = documents[int(index_number)]
        results.append({
            "rank": rank,
            "technique_id": document.get("technique_id"),
            "name": document.get("name", "Unknown technique"),
            "distance": float(distance),
            "text": document.get("text", ""),
        })
    return {"status": "completed", "reason": "", "results": results}


def classify_finding(source, runtime, expected_id):
    """State what the available evidence can and cannot explain."""
    if not source["exists"]:
        return (
            "Data/source issue: the expected technique ID is absent from the "
            "indexed knowledge-base source; the benchmark expectation should "
            "be reviewed before interpreting retrieval."
        )
    if runtime["status"] == "blocked":
        return (
            "Runtime retrieval is blocked, so this run cannot distinguish a "
            "query, embedding, indexing, or benchmark-judgment issue. The "
            "expected ID is present in the source; no retrieval conclusion "
            "should be inferred."
        )
    match = next(
        (item for item in runtime["results"] if item["technique_id"] == expected_id),
        None,
    )
    if match is None:
        return (
            "Retrieval issue unresolved: the expected source document was not "
            "in the reported top five. Compare query wording, embeddings, "
            "index provenance, and benchmark judgment."
        )
    return (
        f"Expected technique retrieved at rank {match['rank']}; the miss is "
        "not reproduced by this runtime and may reflect a changed artifact, "
        "query, or benchmark execution context."
    )


def build_diagnostics(documents, cases, artifacts):
    reports = []
    for case_id, expected_id in KNOWN_MISSES:
        case = cases[case_id]
        source = inspect_source(documents, expected_id)
        runtime = run_retrieval(case["query"], documents, artifacts)
        reports.append({
            "case_id": case_id,
            "expected_id": expected_id,
            "query": case["query"],
            "source": source,
            "runtime": runtime,
            "finding": classify_finding(source, runtime, expected_id),
        })
    return reports


def _shorten(text, limit=900):
    return " ".join(str(text).split())[:limit]


def print_report(reports, artifacts, document_count):
    print("TRUSTSOC RETRIEVAL MISS DIAGNOSTICS")
    print(f"Indexed source documents: {document_count}")
    print(
        "Embedding/index artifacts:",
        "available" if artifacts["available"] else "blocked",
    )
    print("Artifact status:", artifacts["reason"])
    print("\nSTATIC SOURCE INSPECTION")
    for report in reports:
        source = report["source"]
        print(f"\n{report['case_id']} -> {report['expected_id']}")
        print(f"Expected technique in indexed source: {'yes' if source['exists'] else 'no'}")
        if source["exists"]:
            print(f"Source position: {source['position']}")
            print(f"Source name: {source['name']}")
            print("Expected technique text:", _shorten(source["text"]))
        print("Benchmark query:", report["query"])

    print("\nRUNTIME RETRIEVAL FINDINGS")
    for report in reports:
        runtime = report["runtime"]
        print(f"\n{report['case_id']} -> {report['expected_id']}")
        print("Status:", runtime["status"])
        if runtime["status"] == "blocked":
            print("Blocked reason:", runtime["reason"])
            print("Actual rank: unavailable")
            print("Vector distance: unavailable")
            print("Top five: unavailable")
        else:
            expected = report["expected_id"]
            match = next(
                (item for item in runtime["results"]
                 if item["technique_id"] == expected),
                None,
            )
            print("Actual rank:", match["rank"] if match else "outside top five")
            print(
                "Vector distance:",
                f"{match['distance']:.6f}" if match else "unavailable",
            )
            print("Top five retrieved:")
            for item in runtime["results"]:
                print(
                    f"  {item['rank']}. {item['technique_id']} — "
                    f"{item['name']} | distance={item['distance']:.6f}"
                )
                print("     Text:", _shorten(item["text"]))
        print("Interpretation:", report["finding"])


def main():
    parser = argparse.ArgumentParser(
        description="Diagnose the three recorded ATT&CK retrieval misses."
    )
    parser.add_argument(
        "--benchmark",
        type=Path,
        default=ROOT / "evaluation" / "retrieval_benchmark.json",
    )
    parser.add_argument("--documents", type=Path, default=DOCS_PATH)
    args = parser.parse_args()

    documents = load_json(args.documents)
    cases = load_cases(args.benchmark)
    artifacts = inspect_artifacts()
    reports = build_diagnostics(documents, cases, artifacts)
    print_report(reports, artifacts, len(documents))


if __name__ == "__main__":
    main()
