import json
from rules.security_rules import RECOMMENDATION_TEMPLATES


def build_recommendation(rule_id: str) -> str:
    """Return structured JSON remediation guidance for a finding rule ID."""
    if rule_id.startswith("SEC") or rule_id.startswith("GIT-SEC"):
        tpl = RECOMMENDATION_TEMPLATES["SEC"]
    elif rule_id in RECOMMENDATION_TEMPLATES:
        tpl = RECOMMENDATION_TEMPLATES[rule_id]
    elif rule_id.startswith("CFG"):
        tpl = RECOMMENDATION_TEMPLATES["CFG"]
    elif rule_id.startswith("BANDIT"):
        tpl = {
            "what": f"Bandit static security rule {rule_id} flagged an insecure Python pattern.",
            "why": "Static security anti-patterns can introduce injection, deserialization, or privilege risks.",
            "fix": "Review the flagged line and replace with a safe standard-library alternative.",
            "prevent": "Run Bandit in CI/CD or RepoGuard before merging code changes.",
            "example": "# Avoid shell=True, eval(), pickle on untrusted data, and verify=False",
        }
    else:
        tpl = RECOMMENDATION_TEMPLATES["AST-EVAL"]
    return json.dumps(tpl)
