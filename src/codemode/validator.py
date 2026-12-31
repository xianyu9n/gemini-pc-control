"""Static AST pre-checker for Code Mode workspace scripts.

Enforces an import allowlist, forbids dangerous builtins, and blocks dunder
attribute escapes before any user script reaches the isolated runner.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

MAX_SCRIPT_CHARS = 256 * 1024
MAX_AST_NODES = 10_000

#: Top-level stdlib modules allowed in Code Mode scripts.
ALLOWED_MODULES: frozenset[str] = frozenset({
    "re",
    "json",
    "math",
    "collections",
    "itertools",
    "functools",
    "datetime",
    "difflib",
    "ast",
    "statistics",
    "fnmatch",
    "pathlib",
})

#: Only pure (non-I/O) pathlib classes may be imported.
ALLOWED_PATHLIB_NAMES: frozenset[str] = frozenset({
    "PurePath",
    "PureWindowsPath",
})

#: Builtin names statically blocked from being referenced or called.
FORBIDDEN_BUILTINS: frozenset[str] = frozenset({
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "breakpoint",
    "input",
    "globals",
    "locals",
    "vars",
    "getattr",
    "setattr",
    "delattr",
})

#: Dunder identifier names blocked when loaded as bare names.
FORBIDDEN_DUNDER_NAMES: frozenset[str] = frozenset({
    "__builtins__",
    "__loader__",
    "__spec__",
    "__build_class__",
    "__import__",
    "__file__",
    "__cached__",
    "__package__",
})

#: Frame, generator, coroutine, and traceback introspection attributes blocked statically.
FORBIDDEN_FRAME_ATTRS: frozenset[str] = frozenset({
    "gi_frame",
    "gi_code",
    "cr_frame",
    "cr_code",
    "ag_frame",
    "ag_code",
    "tb_frame",
    "tb_next",
    "f_back",
    "f_globals",
    "f_locals",
    "f_builtins",
    "f_code",
    "f_trace",
})


@dataclass(frozen=True)
class ValidationIssue:
    """Single static validation violation."""

    code: str
    message: str
    line: int | None = None
    col: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "message": self.message,
            "line": self.line,
            "col": self.col,
        }


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of AST static pre-check."""

    ok: bool
    issues: tuple[ValidationIssue, ...] = field(default_factory=tuple)
    imported_modules: tuple[str, ...] = field(default_factory=tuple)

    @property
    def summary(self) -> str:
        if self.ok:
            return "ok"
        return "; ".join(
            f"L{item.line}: {item.message}" if item.line is not None else item.message
            for item in self.issues
        )


class ScriptValidationError(ValueError):
    """Raised when a Code Mode script fails static AST pre-check."""

    def __init__(self, result: ValidationResult) -> None:
        self.result = result
        super().__init__(result.summary)


class _AstPolicyVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.issues: list[ValidationIssue] = []
        self.imported_modules: set[str] = set()
        self.node_count = 0

    def _add(self, node: ast.AST, code: str, message: str) -> None:
        self.issues.append(
            ValidationIssue(
                code=code,
                message=message,
                line=getattr(node, "lineno", None),
                col=getattr(node, "col_offset", None),
            )
        )

    def generic_visit(self, node: ast.AST) -> None:
        self.node_count += 1
        if self.node_count > MAX_AST_NODES:
            if not any(i.code == "ast_too_large" for i in self.issues):
                self._add(node, "ast_too_large", f"脚本 AST 节点数超过上限 ({MAX_AST_NODES})")
            return
        super().generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        self.node_count += 1
        for alias in node.names:
            mod_name = alias.name
            if mod_name == "pathlib" or mod_name.startswith("pathlib."):
                self._add(
                    node,
                    "forbidden_import",
                    "pathlib 仅允许通过 `from pathlib import PurePath, PureWindowsPath` 导入",
                )
            elif mod_name not in ALLOWED_MODULES:
                self._add(
                    node,
                    "forbidden_import",
                    f"禁止导入模块: {mod_name}",
                )
            else:
                self.imported_modules.add(mod_name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.node_count += 1
        if node.level and node.level > 0:
            self._add(node, "forbidden_import", "禁止使用相对导入")
            return
        mod_name = node.module or ""
        if mod_name not in ALLOWED_MODULES:
            self._add(node, "forbidden_import", f"禁止导入模块: {mod_name or '<empty>'}")
            return
        valid_import = False
        for alias in node.names:
            if alias.name == "*":
                self._add(node, "forbidden_import", f"禁止使用通配符导入: from {mod_name} import *")
                continue
            if mod_name == "pathlib" and alias.name not in ALLOWED_PATHLIB_NAMES:
                self._add(
                    node,
                    "forbidden_import",
                    f"pathlib 仅允许导入 PurePath / PureWindowsPath，禁止导入: {alias.name}",
                )
                continue
            valid_import = True
        if valid_import:
            self.imported_modules.add(mod_name)

    def _check_attr_name(self, node: ast.AST, attr: str) -> None:
        if attr.startswith("__"):
            self._add(
                node,
                "forbidden_dunder_attr",
                f"禁止访问双下划线属性: .{attr}",
            )
        elif attr in FORBIDDEN_FRAME_ATTRS:
            self._add(
                node,
                "forbidden_frame_attr",
                f"禁止访问栈帧或代码对象内省属性: .{attr}",
            )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self._check_attr_name(node, node.attr)
        self.generic_visit(node)

    def visit_MatchClass(self, node: ast.MatchClass) -> None:
        for attr in node.kwd_attrs:
            self._check_attr_name(node, attr)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            if node.id in FORBIDDEN_BUILTINS:
                self._add(
                    node,
                    "forbidden_builtin",
                    f"禁止使用受限内置符号: {node.id}",
                )
            elif node.id in FORBIDDEN_DUNDER_NAMES:
                self._add(
                    node,
                    "forbidden_dunder_name",
                    f"禁止访问受限双下划线名称: {node.id}",
                )
        self.generic_visit(node)


def validate_script(script: str) -> ValidationResult:
    """Validate *script* against the Code Mode static AST security policy."""
    if not isinstance(script, str) or not script.strip():
        return ValidationResult(
            ok=False,
            issues=(ValidationIssue(code="empty_script", message="脚本内容不能为空"),),
        )
    if len(script) > MAX_SCRIPT_CHARS:
        return ValidationResult(
            ok=False,
            issues=(
                ValidationIssue(
                    code="script_too_large",
                    message=f"脚本长度超过上限 ({MAX_SCRIPT_CHARS} 字符)",
                ),
            ),
        )
    try:
        tree = ast.parse(script, filename="<codemode>", mode="exec")
    except SyntaxError as exc:
        return ValidationResult(
            ok=False,
            issues=(
                ValidationIssue(
                    code="syntax_error",
                    message=f"Python 语法错误: {exc.msg}",
                    line=exc.lineno,
                    col=exc.offset,
                ),
            ),
        )

    visitor = _AstPolicyVisitor()
    visitor.visit(tree)
    if visitor.issues:
        return ValidationResult(ok=False, issues=tuple(visitor.issues))
    return ValidationResult(ok=True, imported_modules=tuple(sorted(visitor.imported_modules)))
