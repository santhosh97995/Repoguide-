import ast
from pathlib import Path
from utils.masking import make_fingerprint, mask_line_evidence


class _SecurityASTVisitor(ast.NodeVisitor):
    """Walk Python AST safely without executing any repository source code."""

    def __init__(self, rel_path: str, lines: list[str]):
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[dict] = []

    def _add(self, rule_id: str, line_no: int, severity: str, confidence: str, desc: str):
        raw_line = self.lines[line_no - 1] if 1 <= line_no <= len(self.lines) else ""
        self.findings.append({
            "rule_id": rule_id,
            "file_path": self.rel_path,
            "line_number": line_no,
            "category": "code_analysis",
            "severity": severity,
            "confidence": confidence,
            "description": desc,
            "masked_evidence": mask_line_evidence(raw_line),
            "fingerprint": make_fingerprint(rule_id, self.rel_path, line_no, desc),
        })

    def visit_Call(self, node: ast.Call):
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            func_name = f"{node.func.value.id}.{node.func.attr}"
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        # 1. Unsafe dynamic code evaluation
        if func_name in ("eval", "exec"):
            self._add("AST-EVAL", node.lineno, "High", "High", f"Unsafe dynamic code execution via {func_name}()")

        # 2. Unsafe command execution
        elif func_name == "os.system":
            self._add("AST-CMD", node.lineno, "High", "High", "Unsafe shell command execution via os.system()")
        elif func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add("AST-CMD", node.lineno, "High", "High", f"Subprocess called with shell=True ({func_name})")

        # 3. Unsafe deserialization
        elif func_name in ("pickle.loads", "pickle.load", "marshal.loads"):
            self._add("AST-DESERIALIZE", node.lineno, "High", "High", f"Unsafe deserialization via {func_name}()")
        elif func_name == "yaml.load":
            has_safe = any(kw.arg == "Loader" and "Safe" in ast.dump(kw.value) for kw in node.keywords)
            if not has_safe:
                self._add("AST-DESERIALIZE", node.lineno, "Medium", "High", "yaml.load() called without SafeLoader")

        # 4. Weak cryptography & insecure random
        elif func_name in ("hashlib.md5", "hashlib.sha1"):
            self._add("AST-CRYPTO", node.lineno, "Medium", "High", f"Weak hash algorithm used ({func_name})")
        elif func_name in ("random.random", "random.randint", "random.choice"):
            self._add("AST-CRYPTO", node.lineno, "Low", "Medium", f"Standard PRNG ({func_name}) is not suitable for security tokens")

        # 5. Missing SSL verification
        elif func_name.startswith("requests.") or func_name.endswith(".get") or func_name.endswith(".post"):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add("AST-SSL", node.lineno, "High", "High", "SSL certificate verification disabled (verify=False)")

        # 6. Potential SQL injection via f-strings in execute()
        elif func_name.endswith("execute") and node.args:
            if isinstance(node.args[0], ast.JoinedStr):
                self._add("AST-SQL", node.lineno, "Critical", "High", "SQL execute() called with interpolated f-string")

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id.upper() == "DEBUG":
                if isinstance(node.value, ast.Constant) and node.value.value is True:
                    self._add("AST-DEBUG", node.lineno, "Medium", "High", "DEBUG = True enabled in Python source")
        self.generic_visit(node)


def analyze_python_ast(file_path: Path, rel_path: str, text: str) -> list[dict]:
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return []
    visitor = _SecurityASTVisitor(rel_path, text.splitlines())
    visitor.visit(tree)
    return visitor.findings
