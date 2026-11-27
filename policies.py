from guardrails import PolicyConfig

POLICIES: dict[str, PolicyConfig] = {
    "demo": PolicyConfig(
        dialect="postgres",
        restricted_tables=frozenset({"employee_salaries"}),
        pii_columns=frozenset({"email", "phone"}),
        max_rows=50,
    ),
    "dvdrental": PolicyConfig(
        dialect="postgres",
        restricted_tables=frozenset({"staff"}),
        pii_columns=frozenset({"email", "phone", "address", "address2", "postal_code"}),
        max_rows=50,
    ),
}


def get_policy(name: str) -> PolicyConfig:
    if name not in POLICIES:
        raise ValueError(f"Unknown policy '{name}'. Available: {list(POLICIES)}")
    return POLICIES[name]