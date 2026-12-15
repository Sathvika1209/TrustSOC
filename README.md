# TrustSOC

TrustSOC is a prototype security-operations workflow for investigating
network-flow alerts with MITRE ATT&CK reference material. Retrieval produces
investigation candidates, not attack findings. The four-agent workflow records
ordinal risk, evidence sufficiency, confidence assessments, priority, and
recommended next steps; it does not produce a malicious/benign verdict or
execute response actions.

## Architecture

The current path is:

```text
CICIDS2017 / generic supported source
  -> validated canonical alert
  -> Threat Intelligence, Context Analysis, and Risk Assessment
  -> Decision Intelligence
  -> decision record (persisted by the API or dataset investigation command)
```

`scripts/demo_threat_intel.py` contains the retrieval and evidence-validation
implementation. `agents/threat_intel.py` wraps it for reuse and loads the
corpus, embedding model, and index once. `decision/decision_layer.py` aggregates agent reports and renders a structured
or plain-text result. `scripts/run_trustsoc.py` is the four-agent CLI;
`api/main.py` normalizes supported alert input and persists API investigations.

Agent handoffs use the validated, standard-library models in
`decision/contracts.py`: `EvidenceItem`, `AgentFinding`, `AgentReport`, and
`InvestigationContext`. Evidence kinds distinguish observations, retrieved
references, inferences, and analyst-supplied information. The current CLI
adapts the legacy Threat Intelligence report at the decision boundary, then
passes its typed report with Context Analysis and Risk Assessment reports into
Decision Intelligence. `ThreatIntelAgent.analyze_alert()` retains its existing
dictionary format. Retrieved ATT&CK candidates remain references.

`agents/risk_assessment.py` provides a standalone, deterministic Risk
Assessment Agent. It accepts explicit 1-5 severity, likelihood, and impact
ratings from supported findings linked to observed or analyst-supplied
evidence. Its ordinal product and priority bands are documented in the module;
they are not calibrated probabilities. Missing or conflicting dimensions
remain unassessed. The four-agent CLI and API invoke it as a specialist.

`agents/context_analysis.py` provides a standalone Context Analysis Agent. It
groups source-backed network, endpoint, identity, asset, software,
vulnerability, and security-event evidence, while keeping inferred context
separate and treating retrieved references as references rather than
environment facts. Missing and unavailable context remains explicit.

`agents/decision_intelligence.py` provides a Decision Intelligence Agent over
validated specialist reports. It records qualitative evidence sufficiency,
unresolved disagreement, reliability inputs, investigation priority,
recommended next action, and human-review reasons. Eligible threat-activity
claims receive a reliability weight of
`clamp(reliability_index / 50, 0.4, 1.6)`; unrated agents receive neutral
weight `1.0`. The normalized weighted balance is an explainable directional
preference, not a probability or verdict. Conflicting claims remain unresolved
and require analyst review. Each specialist contributes at most once to a
comparable claim, preventing duplicate findings from multiplying its weight.

`feedback/` provides a standalone analyst-feedback and reliability subsystem.
Before accepting feedback, applications persist a `DecisionAuditRecord`
containing the exact investigation context and specialist/decision reports.
Feedback records approve, reject, modify, or request-more-evidence actions,
analyst rationale, timestamp, evidence-linked finding assessments, and
idempotency keys. Corrections are append-only events that supersede an earlier
event; only the latest event in each correction chain contributes to the
current projection, while all original events and reliability updates remain
in the audit history.

The standard-library SQLite store uses atomic transactions. Reliability is
kept unrated until five effective, evidence-supported events for an agent.
Per-event outcomes average eligible finding dispositions (`upheld` = +1,
`overturned` = -1, `partially_upheld` = 0), then use the bounded cumulative
index `clamp(50 + 5 * sum(event outcomes), 20, 80)`. This is an operational
index, not accuracy, probability, or calibrated performance. An event counts
only when it contains an evidence-supported upheld or overturned assessment;
partial-only and not-assessed feedback do not meet that threshold. Reliability
is separate from evidence confidence and risk priority. It weights only
provenance-eligible threat-activity claims, cannot make unsupported evidence
valid, and does not resolve conflicts. Unrated profiles are neutral, and
limited reliability may add a distinct human-review reason. The Decision
Intelligence Agent's profile is retained for evaluation but is never passed
into its own decision calculation. This subsystem does not execute containment
or other automatic response actions.

## Human review lifecycle

Each persisted investigation has a separate SQLite review record. Its status is
not the Decision Intelligence recommendation or a response-execution status.
A recommendation never approves itself. If review is required, the record starts
`PENDING`; assignment, notification delivery, and model output do not constitute
approval. The append-only review event log records each state change, actor,
timestamp, request key, and transition payload.

Valid transitions are:

```text
NOT_REQUIRED -> (terminal)
PENDING -> ASSIGNED | EXPIRED
ASSIGNED -> PENDING | ASSIGNED (reassignment) | IN_REVIEW | EXPIRED
IN_REVIEW -> ASSIGNED | APPROVED | REJECTED | MODIFIED
             | MORE_EVIDENCE_REQUESTED | EXPIRED
APPROVED | REJECTED | MODIFIED -> RESOLVED
MORE_EVIDENCE_REQUESTED -> ASSIGNED | EXPIRED
RESOLVED -> ASSIGNED (explicit reopen)
EXPIRED -> ASSIGNED
```

Decision Intelligence's existing human-review reasons are preserved. Review
determination also fails closed when policy metadata is absent, and considers
reported low/insufficient confidence, unresolved conflicts, missing evidence or
context, high/critical priority, policy restrictions when supplied, and
configured high-impact recommendations. No new risk or confidence numeric
threshold is introduced. Defaults are 24 hours to due, 72 hours to expiry, a
24-hour expiring notice window, and a configurable high-impact action list.
Override them with `TRUSTSOC_REVIEW_DUE_HOURS`,
`TRUSTSOC_REVIEW_EXPIRY_HOURS`, `TRUSTSOC_REVIEW_EXPIRING_NOTICE_HOURS`, and
`TRUSTSOC_HIGH_IMPACT_ACTIONS` (a JSON string array).

Analyst identities and roles are persisted in the same SQLite database;
passwords are stored as salted scrypt hashes. Provision users through the
`TRUSTSOC_ANALYSTS` environment variable, a JSON object keyed by analyst ID
whose values contain `password` and `role` (`reviewer`, `review_manager`, or
`admin`). Review actions use HTTP Basic credentials and should be served over
the HTTPS Codespaces proxy. Reviewers may claim unassigned work and act only on
their assignment. Review managers and admins may assign or reassign work.
The dashboard keeps credentials in memory for the current page session and
clears them on sign-out.

The authenticated API exposes `GET /reviews`, `GET /reviews/{decision_id}`,
`POST /reviews/{decision_id}/assign`, `/claim`, `/start`, and `/decision`, plus
`GET /reviews/{decision_id}/history`, `GET /notifications`, and
`POST /notifications/{notification_id}/read`. `GET /analysts` is restricted to
review managers/admins. Feedback decisions are validated and recorded through
the existing `FeedbackService`; the feedback write, reliability projection,
review state changes, history, and local notifications share an atomic SQLite
transaction. Corrections continue to use the feedback subsystem's existing
append-only revision and evidence validation rules.

Notifications are persistent, recipient-scoped in-application records with
event, investigation, creation time, delivery status, and read time. Assignment,
reassignment, due/expiry, and resolution events are deduplicated. In-app
persistence is the only delivery mechanism implemented; email, SMS, Slack, and
Teams are not integrated. If notification persistence fails, the triggering
review transition rolls back and the API request fails instead of reporting a
successful assignment or resolution.

The API and `scripts/cicids2017.py investigate` persist decisions using the
existing audit store; the basic `scripts/run_trustsoc.py` CLI prints results
without persistence. Applications can also construct `FeedbackStore`,
`FeedbackService`, and the typed records in `feedback.models` directly. SQLite
hashes detect accidental or unauthorized
content changes but do not prevent tampering; restrict database access and
maintain tested, access-controlled backups for deployments.
The store versions its schema with SQLite `user_version`, migrates the
unversioned schema while preserving existing records, and rejects databases
from a newer unsupported schema. On POSIX systems it enforces owner-only
`0600` permissions for the database and WAL/SHM files. Other platforms use
their native access-control semantics; POSIX mode guarantees do not apply.

The NVD/CVE pilot corpus at
`data/knowledge_base/nvd_cve/nvd_cve_documents_pilot.json` is reference data
only. It is **not connected to the runtime retrieval pipeline, agent, or
decision layer** in this phase.

## Current capabilities and limitations

- Retrieves top-k MITRE ATT&CK documents using `all-MiniLM-L6-v2` and
  FAISS `IndexFlatL2`.
- Adds ATT&CK detection strategies, analytics, and example log sources as
  investigation guidance.
- Reports available network-flow telemetry and missing endpoint, identity,
  asset/vulnerability, and security-event context.
- Does not inspect endpoint logs, identity logs, assets, vulnerabilities, or
  raw packets.
- Does not establish that a technique occurred.
- Retrieval distance is not a probability, confidence, risk, or priority.
- The benchmark labels are provisional manual judgments and evaluate
  retrieval only, not detection or technique applicability.

## Setup

Use CPython **3.12** and run commands from the repository root. The existing
ML runtime was tested on CPython 3.12.3. The API/unit tests also ran on CPython
3.14.2, but the model/FAISS runtime was not validated there. Other Python
versions are not claimed as verified compatibility targets.

Install the direct dependencies and the tested ML constraints:

```bash
python -m pip install -r requirements.txt -c constraints-py312.txt
```

`requirements.txt` contains the direct runtime/notebook/API dependencies:
NumPy, pandas, `faiss-cpu`, Sentence Transformers, requests, FastAPI, and
Uvicorn. HTTPX is included for FastAPI's test client. The test scripts use
Python's standard-library `unittest` with that test client.
`constraints-py312.txt` records the ML transitive versions tested with those
direct dependencies: PyTorch, Transformers, Tokenizers, and Safetensors.

For a CPU-only installation, install the CPU PyTorch wheel before applying the
project requirements. The command below uses the official PyTorch CPU index;
the remaining packages come from the normal package index:

```bash
python -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install \
  --index-url https://download.pytorch.org/whl/cpu \
  torch==2.14.1
.venv/bin/python -m pip install \
  -r requirements.txt -c constraints-py312.txt
```

The CPU-only bootstrap was not executable in the restricted review environment
because external package access is not guaranteed. The exact non-model package
resolution was tested previously in an isolated Python 3.12 environment, but
the CPU-wheel variant and Python versions other than 3.12 remain unverified.

The embedding model may be downloaded from the Hugging Face model hub on its
first use; network access and a writable model cache are required unless the
model is already cached.

## Ingestion and CICIDS2017

The operational ingestion boundary is `ingestion/`: each supported source
adapter converts an input to `CanonicalSOCAlert`, validates typed fields, and
retains the source event and field mapping/provenance. Supported input formats
are generic SIEM JSON, RFC5424/RFC3164 or unstructured syslog, one-record
network-flow CSV, generic EDR JSON, and CICIDS2017 flow rows. These are generic
format adapters, not integrations with commercial products. The existing
`InvestigationContext` and four-agent `run_full_workflow()` remain the single
agent handoff and orchestration path.

The API keeps the legacy `{"alert": {...}, "top_k": 5}` request and also accepts
`{"source_type": "generic_siem_json", "payload": {...}, "top_k": 5}`. Use
`source_type` or `format` to select `generic_siem_json`, `syslog`,
`network_flow_csv`, `generic_edr_json`, or `cicids2017`. Unsupported formats and
malformed typed values return structured HTTP 422 errors. Persisted decisions
include a label-free normalized event summary and source provenance.

Preprocessing is an application script; notebooks are not part of the runtime
or required for dataset processing. Place the eight CICIDS2017
`MachineLearningCVE` CSV files in `data/raw/cicids2017/MachineLearningCVE/`
(or configure `TRUSTSOC_RAW_DATA_DIR`) and run:

```bash
python scripts/cicids2017.py preprocess \
  --raw-dir data/raw/cicids2017/MachineLearningCVE \
  --output-dir data/processed/cicids2017_phase1 \
  --chunk-size 4096 \
  --duplicate-policy retain_and_group
python scripts/cicids2017.py inspect \
  --output-dir data/processed/cicids2017_phase1
python scripts/cicids2017.py investigate \
  --file data/processed/cicids2017_phase1/Friday-WorkingHours-Morning.pcap_ISCX.normalized.csv \
  --sample 1 \
  --database data/trustsoc_feedback.sqlite3
```

Offline evaluation joins completed, label-free decision JSONL to the separate
labels artifact only after inference. Each decision record must include its
stable `record_id` (or `event_id`); prediction records containing ground-truth
fields are rejected. The joined output is an offline artifact and is never
loaded by the API or agents:

```bash
python scripts/cicids2017.py join-evaluation \
  --predictions path/to/completed-decisions.jsonl \
  --labels data/processed/cicids2017_phase1/evaluation_labels.jsonl \
  --output path/to/offline-evaluation-join.jsonl
```

The processor uses explicit per-file header configuration (four headered and
four headerless source files). Headered files are Friday Morning, Thursday
Morning WebAttacks, Tuesday, and Wednesday; the other configured files are
headerless. It uses the 79-column CICIDS2017 schema, disambiguates
the repeated `Fwd Header Length` column, streams bounded chunks, validates row
width and numeric telemetry, and never modifies raw CSVs. It refuses to
overwrite an existing output directory. Generated output includes one
label-free normalized CSV per raw file, `manifest.json` with source checksums
and per-file quality summaries, `quarantine.csv`, `duplicates.jsonl`, and the
offline-only `evaluation_labels.jsonl`.

The default duplicate policy is `retain_and_group`: telemetry-only hashes
assign repeated records a stable `duplicate_group_id`, which should be kept
together when creating evaluation splits. `drop_duplicates` is an explicit
alternative and records excluded rows in `duplicates.jsonl`. Labels are not
used to normalize, group, deduplicate, or investigate records; they are stored
only in `evaluation_labels.jsonl`, joined to predictions only by offline
evaluation code. Quarantine records exclude the schema label slot. Non-finite
values become missing; negative telemetry is preserved. Repeated headers,
encoding replacement characters, malformed rows, suspicious source sizes, and
exact power-of-two file sizes are reported and mark a file as questionable.

To run ingestion and all existing Python regressions:

```bash
python scripts/test_ingestion.py
python -m unittest discover -s scripts -p 'test_*.py'
```

The existing retrieval/agent runtime still requires the committed MITRE
artifacts below and, on first use, the configured embedding model. Processed
CSV output and local raw data are generated/local artifacts and are not
committed.

## Data requirements

The committed MITRE artifacts are:

- `data/knowledge_base/mitre_attack/mitre_attack_documents.json`
- `data/knowledge_base/mitre_attack/detection_evidence.json`

The legacy sample loader supports a processed CICIDS-style CSV at:

```text
data/processed/Friday-WorkingHours-Morning.pcap_ISCX_recovered.csv
```

The CSV must contain the flow columns read by `create_soc_alert()` in
`scripts/demo_threat_intel.py`. Its `Label` column is deliberately excluded
from alerts. The preprocessing commands above generate the new label-free normalized CSVs.
The existing sample loader can also read one with `--file` in
`scripts/run_trustsoc.py`; the dedicated `cicids2017 investigate` command uses
the canonical CICIDS adapter and persists the four-agent result.

Set `TRUSTSOC_RAW_DATA_DIR`, `TRUSTSOC_PROCESSED_DATA_DIR`, or
`TRUSTSOC_KNOWLEDGE_BASE_DIR` to use external local data directories.
Downloaded source data and generated outputs are not committed.

## FAISS index and metadata workflow

The active artifact is selected by this manifest:

```text
data/knowledge_base/mitre_attack/mitre_attack.current.json
```

The manifest points to immutable generation-specific files such as:

```text
data/knowledge_base/mitre_attack/mitre_attack.<generation>.faiss
data/knowledge_base/mitre_attack/mitre_attack.<generation>.metadata.json
```

All of these files are generated and ignored by Git. A new generation is
written and validated before the manifest is atomically replaced, so a failed
build or interruption during publication leaves the previously active
generation usable. The manifest records both the active generation and its
explicitly designated previous generation. If the active generation is
missing, corrupt, stale, or incompatible, loaders validate only that
designated previous generation; they never select an arbitrary stale file.
Malformed or unreadable manifests are reported as errors rather than silently
recovered. A missing manifest is reported distinctly and permits a fresh
build. Unreferenced stale generations are retained deliberately; cleanup is
not automatic and must never remove the active or designated fallback
generation.

Generation metadata records schema version 1, the ordered corpus SHA-256
fingerprint, model name, vector dimension, document count, index type, and L2
metric. Evaluation scripts use the same manifest/generation workflow and
validate these fields before searching. The fingerprint retains the original
builder's byte separator for compatibility. Metadata without schema version 1
is rebuilt into the current format. The tests mock publication failures and
validate filesystem replacement behavior; they do not simulate actual power
loss. Run the demo once to create the artifact:

```bash
python scripts/demo_threat_intel.py --sample 1 --top-k 5
```

Do not commit the generated index, metadata, model weights, or datasets.

## Runtime commands

Start the local analyst API from the repository root:

```bash
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

By default, the API stores decisions and feedback in
`data/trustsoc_feedback.sqlite3`. Set `TRUSTSOC_FEEDBACK_DB` to use another
local SQLite file. The API accepts alert JSON, recursively removes
label-like fields before inference, and runs the existing four-agent workflow.
Decision responses include the persisted reports, evidence/provenance,
confidence, trust-weighted consensus, conflicts, limitations, and review
status.

Available endpoints:

Unauthenticated endpoints (local demonstration reads and alert submission):

- `GET /health` checks API/database availability.
- `POST /alerts` submits `{"alert": {...}, "top_k": 5}` or
  `{"source_type": "generic_siem_json", "payload": {...}, "top_k": 5}` and
  persists the completed four-agent workflow.
- `GET /decisions?limit=100&offset=0` returns paginated summaries of persisted
  investigations for the dashboard overview.
- `GET /decisions/{decision_id}` retrieves a persisted decision. An
  investigation ID also works when it identifies exactly one decision; if it
  identifies multiple decisions, the API returns `409` with their IDs.
- `GET /reliability` returns the current reliability profiles.

Authenticated endpoints (HTTP Basic credentials provisioned via `TRUSTSOC_ANALYSTS`):

- `GET /auth/me` returns the authenticated analyst ID and role.
- `POST /decisions/{decision_id}/feedback` submits validated analyst
  feedback (`reviewer`, `review_manager`, or `admin`, matching `analyst_id`).
  Include an `idempotency_key`; corrections use `supersedes_feedback_id` and
  `revision`. When review is required, feedback must go through an assigned
  `IN_REVIEW` state; when review is `NOT_REQUIRED`, validated voluntary
  feedback is recorded without changing the terminal `NOT_REQUIRED` review state.
- `GET /analysts` lists enabled analysts (`review_manager` or `admin` only).
- `GET /reviews` lists required open reviews (reviewers see unassigned or
  self-assigned reviews; managers/admins see all).
- `GET /reviews/{decision_id}` and `GET /reviews/{decision_id}/history`
  retrieve review details and append-only lifecycle history (assigned analyst
  or `review_manager`/`admin`).
- `POST /reviews/{decision_id}/assign` assigns or reassigns a review
  (`review_manager` or `admin` only).
- `POST /reviews/{decision_id}/claim` claims an unassigned `PENDING` or
  `EXPIRED` review (`reviewer`, `review_manager`, or `admin`).
- `POST /reviews/{decision_id}/start` transitions an `ASSIGNED` review to
  `IN_REVIEW` (assigned analyst only).
- `POST /reviews/{decision_id}/decision` submits the review decision and
  feedback for an active `IN_REVIEW` assignment (assigned analyst only;
  `NOT_REQUIRED` reviews are rejected with `409`).
- `GET /notifications` and `POST /notifications/{notification_id}/read` manage
  recipient-scoped in-application notifications (no external email, SMS, Slack,
  or Teams integrations are implemented).

The API is intended for a local academic demonstration: while analyst, review,
feedback, and notification routes enforce HTTP Basic authentication and
role-based checks, investigation submission and decision-read routes remain
unauthenticated, and production deployment controls (such as built-in TLS
termination, rate limiting, or external identity providers) are not provided.
Feedback must reference a persisted decision and is validated against that
decision's report/evidence snapshot.

## Analyst dashboard

The React/Vite dashboard uses the API above; it does not contain sample
investigations or locally generated decision results. Start the API and
dashboard in separate terminals from the repository root:

```bash
uvicorn api.main:app --host 127.0.0.1 --port 8000
npm --prefix frontend install
npm --prefix frontend run dev
```

Open the Vite URL (port `5173` in a Codespace). The development server proxies
`/api` requests to `http://127.0.0.1:8000`; set `TRUSTSOC_API_URL` before
starting Vite to use a different local API address. Submitting an alert runs
the actual workflow and therefore requires the local model, retrieval index,
and data described above.

Human-readable decision output:

```bash
python scripts/run_trustsoc.py --sample 1 --top-k 5
```

Structured decision JSON:

```bash
python scripts/run_trustsoc.py --sample 1 --top-k 5 --json
```

Use another local processed CSV:

```bash
python scripts/run_trustsoc.py --file path/to/processed.csv --sample 1
```

The standalone demo prints the detailed threat-intelligence report:

```bash
python scripts/demo_threat_intel.py --sample 1 --top-k 5
```

## Evaluation

After building the canonical FAISS manifest and generation:

```bash
python scripts/evaluate_retrieval.py --top-k 10
python scripts/evaluate_labeled_retrieval.py --top-k 5
python scripts/evaluate_query_expansion.py
python scripts/experiment_query_expansion.py
```

The query-expansion scripts are experiments only and do not change production
retrieval behavior. `evaluation/retrieval_benchmark.json` contains 15
provisional manual retrieval-relevance cases. The labeled evaluator validates
the benchmark against the corpus and writes a deterministic JSON report to
`evaluation/retrieval_report.json` by default; use `--report` to choose another
path. It records the exact benchmark SHA-256, corpus fingerprint, model/index
metadata, per-case results, and macro aggregates. The evaluation timestamp is
deliberately omitted so identical inputs and artifacts produce the same report.

Precision@k counts only retrieved results explicitly judged relevant or not
relevant; uncertain and unreviewed results do not enter its denominator.
Recall@k uses the unique benchmark-listed relevant IDs as its denominator and
counts explicitly relevant retrieved IDs in its numerator. Hit@k requires an
explicit relevant judgment. Judged coverage@k counts relevant, not-relevant,
and uncertain results with explicit judgments, divided by the number of
results actually returned up to k. Metrics with zero denominators are reported
as undefined (`null` in JSON), and aggregate means include the number of cases
contributing to each value. Unreviewed results are not negative judgments.

The judgments remain provisional and the benchmark is small. These metrics
evaluate ATT&CK document retrieval only, not attack detection, classification,
technique applicability, risk, or calibrated confidence. FAISS squared-L2
distances are retrieval diagnostics, not confidence or risk. The evaluator
requires the model and validated local index to be available; it does not
build an index.

## Tests and checks

The repository currently uses executable test scripts rather than a configured
test runner:

```bash
python scripts/test_detection_evidence.py
python scripts/test_threat_intel.py
python scripts/test_decision.py
python scripts/test_api.py
python scripts/test_ingestion.py
python -m unittest discover -s scripts -p 'test_*.py'
python -m py_compile agents/*.py decision/*.py scripts/*.py api/*.py
```

The integration portions of the threat-intelligence and decision tests need
the dependencies, embedding model, and processed CSV. They may take time on
the first run because the model and FAISS index are initialized.

## Reproducibility gaps

The API is a local demonstration service, not a production-hardened deployment.
Dependency versions are pinned for the tested direct set and key ML
transitive packages, but a complete platform-independent lockfile is not
provided because PyTorch CPU/CUDA wheels are platform-specific. The notebook
still requires external downloads for raw datasets and ATT&CK source data. The
source ATT&CK STIX file needed by `scripts/build_detection_evidence.py` is not
committed; obtain it locally before regenerating detection evidence.
Reproducible environment locking and runtime integration of NVD/CVE data
remain future work.
