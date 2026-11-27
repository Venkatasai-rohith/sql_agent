from datetime import date, datetime
from decimal import Decimal
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from guardrails import GuardrailViolation, PolicyConfig, mask_pii, validate_sql

DIALECT_MAP = {
    "postgresql": "postgres",
}


class SafeDatabase:
    """Database-agnostic, guardrail-enforced wrapper around SQLAlchemy."""

    def __init__(self, db_url: str, policy: PolicyConfig | None = None) -> None:
        self.engine: Engine = create_engine(db_url)
        sa_dialect = self.engine.dialect.name
        sqlglot_dialect = DIALECT_MAP.get(sa_dialect, sa_dialect)

        base = policy or PolicyConfig()
        self.policy = PolicyConfig(
            dialect=sqlglot_dialect,
            restricted_tables=base.restricted_tables,
            pii_columns=base.pii_columns,
            max_rows=base.max_rows,
        )
        self.last_executed_sql: str | None = None

    def list_tables(self) -> list[str]:
        """Return allowed table names, hiding restricted tables from discovery."""
        inspector = inspect(self.engine)
        restricted = {t.lower() for t in self.policy.restricted_tables}
        return [
            name for name in inspector.get_table_names()
            if name.lower() not in restricted
        ]

    def get_table_schema(self, table_name: str) -> str:
        """Return columns, types, and foreign keys for an allowed table."""
        restricted = {t.lower() for t in self.policy.restricted_tables}
        if table_name.lower() in restricted:
            raise GuardrailViolation(
                f"Access to restricted table '{table_name}' is denied."
            )

        inspector = inspect(self.engine)
        if table_name not in inspector.get_table_names():
            return f"Table '{table_name}' not found."

        cols = inspector.get_columns(table_name)
        fks = inspector.get_foreign_keys(table_name)

        lines = [f"Table: {table_name}"]
        for col in cols:
            lines.append(f"  - {col['name']} ({col['type']})")
        for fk in fks:
            lines.append(
                f"  - FK: {fk['constrained_columns']} -> "
                f"{fk['referred_table']}({fk['referred_columns']})"
            )
        return "\n".join(lines)

    def get_table_schemas(self, table_names: list[str]) -> str:
        """Fetch schemas for multiple tables in a single round-trip."""
        return "\n\n".join(self.get_table_schema(name) for name in table_names)

    def get_sample_rows(self, table_name: str, limit: int = 3) -> list[dict]:
        """Return a few PII-masked sample rows so the agent sees real value formats."""
        restricted = {t.lower() for t in self.policy.restricted_tables}
        if table_name.lower() in restricted:
            raise GuardrailViolation(
                f"Access to restricted table '{table_name}' is denied."
            )

        inspector = inspect(self.engine)
        if table_name not in inspector.get_table_names():
            raise ValueError(f"Table '{table_name}' not found.")

        safe_limit = max(1, min(limit, 5))
        _, rows = self._run_validated_query(f'SELECT * FROM "{table_name}" LIMIT {safe_limit}')
        return rows

    def _run_validated_query(self, query: str) -> tuple[str, list[dict]]:
        """Validate SQL via AST guardrails, execute safely, and mask PII."""
        safe_sql = validate_sql(query, self.policy)

        with self.engine.connect() as conn:
            result = conn.execute(text(safe_sql))
            raw_rows = [
                {k: self._serialize(v) for k, v in row._mapping.items()}
                for row in result
            ]

        return safe_sql, mask_pii(raw_rows, self.policy)

    def execute_query(self, query: str) -> tuple[str, list[dict]]:
        """Public entry point for agent-authored SQL queries."""
        safe_sql, rows = self._run_validated_query(query)
        self.last_executed_sql = safe_sql
        return safe_sql, rows

    @staticmethod
    def _serialize(value):
        if isinstance(value, Decimal):
            return float(value)
        if isinstance(value, (date, datetime)):
            return value.isoformat()
        return value