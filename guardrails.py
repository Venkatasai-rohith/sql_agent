from dataclasses import dataclass
import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError


@dataclass(frozen=True)
class PolicyConfig:
    """Database-agnostic security policy for the SQL agent."""
    dialect: str = "postgres"
    restricted_tables: frozenset[str] = frozenset({"employee_salaries"})
    pii_columns: frozenset[str] = frozenset({"email", "phone"})
    max_rows: int = 50


class GuardrailViolation(Exception):
    """Raised when a query violates deterministic safety rules."""


# Any AST node that mutates data, schema, permissions, or runs raw commands
FORBIDDEN_NODES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Merge,
    exp.Grant,
    exp.Command,
)


def validate_sql(query: str, policy: PolicyConfig) -> str:
    """Parse SQL into an AST, enforce read-only & table rules, and cap rows."""
    cleaned = query.strip()
    if not cleaned:
        raise GuardrailViolation("Empty SQL query.")

    # 1. Parse and block multi-statement chaining (e.g., "SELECT 1; DROP TABLE orders;")
    try:
        statements = [
            stmt for stmt in sqlglot.parse(cleaned, read=policy.dialect)
            if stmt is not None
        ]
    except ParseError as e:
        raise GuardrailViolation(f"Invalid SQL syntax: {e}")

    if len(statements) != 1:
        raise GuardrailViolation("Only a single SQL statement is allowed.")

    ast = statements[0]

    # 2. Enforce strictly read-only root + zero mutation nodes anywhere in the tree
    if not isinstance(ast, (exp.Select, exp.Union)):
        raise GuardrailViolation(
            f"Only SELECT queries are allowed (got {type(ast).__name__})."
        )

    for forbidden in FORBIDDEN_NODES:
        if ast.find(forbidden) is not None:
            raise GuardrailViolation(
                f"Forbidden operation '{forbidden.__name__}' detected in query."
            )

    # 3. Block restricted tables anywhere (FROM, JOIN, subqueries, CTEs)
    referenced_tables = {t.name.lower() for t in ast.find_all(exp.Table) if t.name}
    blocked = referenced_tables & {t.lower() for t in policy.restricted_tables}
    if blocked:
        raise GuardrailViolation(
            f"Access to restricted table(s) denied: {', '.join(sorted(blocked))}."
        )

    # 4. Enforce a row cap via the AST if LIMIT is missing
    if ast.args.get("limit") is None:
        ast = ast.limit(policy.max_rows)

    return ast.sql(dialect=policy.dialect)


def mask_pii(rows: list[dict], policy: PolicyConfig) -> list[dict]:
    """Redact configured PII columns before query results reach the LLM."""
    pii_cols = {c.lower() for c in policy.pii_columns}
    return [
        {
            col: "[REDACTED_PII]" if col.lower() in pii_cols and val is not None else val
            for col, val in row.items()
        }
        for row in rows
    ]