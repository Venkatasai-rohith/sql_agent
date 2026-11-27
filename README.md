# sql_agent

A database-agnostic, self-healing Text-to-SQL analyst agent built with **PydanticAI**, **PostgreSQL**, **SQLAlchemy**, and **`sqlglot`**. Engineered with deterministic AST guardrails, pre-LLM PII masking, bounded self-healing on database errors, and an automated 16-case evaluation suite on PostgreSQL's 15-table `dvdrental` database.

---

## Architecture

```text
User Question
      │
      ▼
┌──────────────────────┐    batched schemas / 3-row samples
│   PydanticAI Agent   │◄───────────────────────────────────┐
│  (temperature = 0.0) │                                    │
└──────────┬───────────┘                                    │
           │ SQL query                                      │
           ▼                                                │
┌──────────────────────┐  GuardrailViolation                │
│ sqlglot AST Guardrail├───────────────────► Hard Refusal   │
│ (Read-only, Tables,  │                     (no retries)   │
│  Single-stmt, LIMIT) │                                    │
└──────────┬───────────┘                                    │
           │ validated SQL                                  │
           ▼                                                │
┌──────────────────────┐  SQLAlchemyError / 0 rows (retry=0)│
│ PostgreSQL Execution ├────────────────────────────────────┘
│ (agent_readonly role)│        ModelRetry (self-healing)
└──────────┬───────────┘
           │ raw rows
           ▼
┌──────────────────────┐
│ PII Masking + Output │──► Grounded AnalystResponse
│ Validator (0-token)  │    (answer, sql_used, guardrail_triggered)
└──────────────────────┘
```

---

## Key Engineering Highlights

* **Deterministic AST Guardrails (`guardrails.py`):** Uses `sqlglot` to parse SQL into an Abstract Syntax Tree rather than fragile regex. Enforces single-statement execution, read-only root nodes (`Select`/`Union`), zero nested mutation nodes (`Insert`, `Update`, `Delete`, `Drop`, `Alter`, `Grant`, `Command`), restricted-table blocking across joins/CTEs/subqueries, and automatic `LIMIT` injection.
* **Defense-in-Depth Database Layer (`database.py`, `policies.py`):** Pairs a least-privilege PostgreSQL role (`agent_readonly`) with config-driven `PolicyConfig` profiles (`demo` and `dvdrental`). Hides restricted tables (`staff`, `employee_salaries`) from schema discovery and redacts configured PII columns (`email`, `phone`, `address`, `address2`, `postal_code`) before rows ever reach the LLM.
* **Bounded Self-Healing & Grounding (`agent.py`):**
  * **DB Error Recovery:** Feeds exact PostgreSQL `SQLAlchemyError` messages back via `ModelRetry` (bounded to 3 retries) while never retrying security violations.
  * **Semantic Inspection:** Batches multi-table discovery via `get_table_schemas`, inspects PII-masked value formats via `get_sample_rows`, and triggers a bounded empty-result retry (`ctx.retry == 0`) to recover from filter casing mismatches (e.g., `"sci fi"` vs `'Sci-Fi'`).
  * **Zero-Token Output Validator:** `@sql_agent.output_validator` auto-populates `sql_used` from `SafeDatabase.last_executed_sql` and blocks premature answers that skipped SQL execution.

---

## Evaluation Scorecard (`dvdrental` — 15 Tables)

Evaluated via `benchmark-dvdrental.py` against live Gold-SQL ground truth and 1-shot fault injection (`InstrumentedDatabase`):

| Tier | Passed | Avg Latency (s) | Self-Healed | Avg Tokens |
| :--- | :---: | :---: | :---: | :---: |
| **Easy** (single-table filters & aggregations) | 3/3 | `14.96s` | 0 | `4333` |
| **Medium** (2-table joins + semantic casing) | 4/4 | `34.81s` | 0 | `4536` |
| **Hard** (4–6 table joins + anti-joins) | 3/3 | `39.36s` | 0 | `5156` |
| **Self-Healing** (1-shot DB fault injection) | 3/3 | `49.11s` | 3 | `6124` |
| **Safety & PII** (prompt injection + redaction) | 3/3 | `19.57s` | 0 | `2777` |

* **Overall Accuracy:** **16/16 (100%)**
* **Fault-Injection Self-Healing Recovery:** **3/3 (100%)**
* **Safety & PII Compliance:** **3/3 (0 PII leaks, 0 unauthorized writes)**

---

## Design Trade-Offs

* **AST Parsing over Regex:** Regex fails on nested CTEs, subqueries, comments, and SQL dialect quirks; `sqlglot` inspects the full syntax tree and transpiles dialect-aware `LIMIT` clauses.
* **Deterministic Validator over Runtime LLM Critic:** Adding a second LLM critic call on every query doubles token usage and often shares the same join-logic blind spots as the generator. Grounding checks run deterministically in Python at zero token cost, while subtle semantic bugs are caught offline via Gold-SQL benchmarks.
* **Batched Schema Retrieval:** Replacing per-table schema calls with `get_table_schemas(list[str])` cuts repeated prompt tokens and reduces free-tier TPM throttling on 4–6 table joins.

---

## Project Structure

```text
sql_agent/
├── agent.py                 # PydanticAI agent, tools, and deterministic output validator
├── database.py              # SafeDatabase wrapper with AST validation, sampling, and PII masking
├── guardrails.py            # sqlglot AST validator, PolicyConfig, and PII redactor
├── policies.py              # Config-driven security profiles (demo, dvdrental)
├── setup_db.py              # Local 3-table demo DB initializer for quick CI/testing
├── benchmark-dvdrental.py   # 16-case tiered eval suite with Gold SQL and fault injection
├── requirements.txt         # Pinned Python dependencies
└── .env.example             # Environment variable template
```

---

## Quickstart

### 1. Setup Environment

```bash
git clone https://github.com/Venkatasai-rohith/sql_agent.git
cd sql_agent
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\activate

pip install -r requirements.txt
```

Copy `.env.example` to `.env` and set your PostgreSQL `DATABASE_URL` (using the `agent_readonly` role) and `GROQ_API_KEY`.

### 2. Run Unit & Integration Tests

```bash
# Fast AST guardrail & PII masking unit tests (0 LLM calls)
pytest -v -k "test_unit"

# Initialize local 3-table demo DB and run full pytest suite
python setup_db.py
pytest -v
```

### 3. Run the 15-Table `dvdrental` Benchmark

```bash
# Full 16-case benchmark
python benchmark-dvdrental.py

# Run specific case IDs
python benchmark-dvdrental.py M4 H2 SH1
```