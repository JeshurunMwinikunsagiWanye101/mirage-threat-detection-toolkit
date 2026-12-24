"""Sigma-style condition parser and single-event evaluation engine.

Supported condition grammar: and, or, not, parentheses, 1/all/N of them,
and 1/all/N of <identifier-prefix>*. Supported selector matching: equality,
case-insensitive strings, '*' and '?' wildcards, list IN, null/absence, and
field modifiers |contains, |startswith, |endswith, |gt, |gte, |lt, |lte.
No eval/exec is used anywhere in this module.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .errors import RuleValidationError

RESERVED_WORDS = frozenset({"and", "or", "not", "of", "them", "all"})
FIELD_MODIFIERS = frozenset(
    {"contains", "startswith", "endswith", "gt", "gte", "lt", "lte"}
)
COMPARISON_MODIFIERS = frozenset({"gt", "gte", "lt", "lte"})
TOKEN_RE = re.compile(r"\s+|(\(|\)|\*|[A-Za-z0-9_.\-|]+)")


class ConditionSyntaxError(RuleValidationError):
    code = "INVALID_CONDITION"


@dataclass(frozen=True)
class Token:
    kind: str  # IDENT | INT | LPAREN | RPAREN | STAR | EOF
    value: str
    position: int


def tokenize(condition: str) -> list[Token]:
    tokens: list[Token] = []
    pos = 0
    length = len(condition)
    while pos < length:
        match = TOKEN_RE.match(condition, pos)
        if match is None:
            raise ConditionSyntaxError(
                f"Unexpected character {condition[pos]!r} at position {pos} in condition: {condition}"
            )
        if match.group(0).isspace():
            pos = match.end()
            continue
        raw = match.group(1)
        if raw == "(":
            kind = "LPAREN"
        elif raw == ")":
            kind = "RPAREN"
        elif raw == "*":
            kind = "STAR"
        elif raw.isdigit():
            kind = "INT"
        else:
            kind = "IDENT"
        tokens.append(Token(kind, raw, pos))
        pos = match.end()
    tokens.append(Token("EOF", "", pos))
    return tokens


@dataclass(frozen=True)
class IdentNode:
    name: str


@dataclass(frozen=True)
class AndNode:
    left: Any
    right: Any


@dataclass(frozen=True)
class OrNode:
    left: Any
    right: Any


@dataclass(frozen=True)
class NotNode:
    child: Any


@dataclass(frozen=True)
class OfNode:
    count: int | None  # None means "all"
    prefix: str | None  # None means "them" (all identifiers)


class _Parser:
    def __init__(self, tokens: list[Token], condition: str) -> None:
        self.tokens = tokens
        self.condition = condition
        self.index = 0

    @property
    def current(self) -> Token:
        return self.tokens[self.index]

    def advance(self) -> Token:
        token = self.current
        self.index += 1
        return token

    def expect(self, kind: str, value: str | None = None) -> Token:
        token = self.current
        if token.kind != kind or (value is not None and token.value != value):
            expected = value or kind
            raise ConditionSyntaxError(
                f"Expected {expected!r} at position {token.position}, got {token.value or token.kind!r} "
                f"in condition: {self.condition}"
            )
        return self.advance()

    def parse(self) -> Any:
        if self.current.kind == "EOF":
            raise ConditionSyntaxError("Condition is empty")
        node = self.parse_or()
        if self.current.kind != "EOF":
            raise ConditionSyntaxError(
                f"Unexpected token {self.current.value!r} at position {self.current.position} "
                f"in condition: {self.condition}"
            )
        return node

    def parse_or(self) -> Any:
        node = self.parse_and()
        while self.current.kind == "IDENT" and self.current.value == "or":
            self.advance()
            node = OrNode(node, self.parse_and())
        return node

    def parse_and(self) -> Any:
        node = self.parse_not()
        while self.current.kind == "IDENT" and self.current.value == "and":
            self.advance()
            node = AndNode(node, self.parse_not())
        return node

    def parse_not(self) -> Any:
        if self.current.kind == "IDENT" and self.current.value == "not":
            self.advance()
            return NotNode(self.parse_not())
        return self.parse_primary()

    def parse_primary(self) -> Any:
        token = self.current
        if token.kind == "LPAREN":
            self.advance()
            node = self.parse_or()
            self.expect("RPAREN")
            return node
        if token.kind == "INT" or (token.kind == "IDENT" and token.value == "all"):
            return self.parse_of()
        if token.kind == "IDENT":
            if token.value in {"of", "them"}:
                raise ConditionSyntaxError(
                    f"Unexpected keyword {token.value!r} at position {token.position} "
                    f"in condition: {self.condition}"
                )
            self.advance()
            return IdentNode(token.value)
        raise ConditionSyntaxError(
            f"Unexpected token {token.value or token.kind!r} at position {token.position} "
            f"in condition: {self.condition}"
        )

    def parse_of(self) -> OfNode:
        head = self.advance()
        count = None if head.value == "all" else int(head.value)
        self.expect("IDENT", "of")
        target = self.current
        if target.kind == "IDENT" and target.value == "them":
            self.advance()
            return OfNode(count=count, prefix=None)
        if target.kind == "IDENT":
            self.advance()
            if self.current.kind == "STAR":
                self.advance()
                return OfNode(count=count, prefix=target.value)
            raise ConditionSyntaxError(
                f"'{target.value}' is not a known detection identifier in condition: {self.condition}",
                code="BROKEN_FIELD_REFERENCE",
            )
        raise ConditionSyntaxError(
            f"Expected 'them' or identifier prefix after 'of' at position {target.position} "
            f"in condition: {self.condition}"
        )


def parse_condition(condition: str) -> Any:
    """Parse a Sigma condition string into an AST; raises ConditionSyntaxError."""
    if not isinstance(condition, str) or not condition.strip():
        raise ConditionSyntaxError("Condition must be a non-empty string")
    return _Parser(tokenize(condition), condition).parse()


def collect_identifiers(node: Any) -> set[str]:
    if isinstance(node, IdentNode):
        return {node.name}
    if isinstance(node, NotNode):
        return collect_identifiers(node.child)
    if isinstance(node, (AndNode, OrNode)):
        return collect_identifiers(node.left) | collect_identifiers(node.right)
    return set()


def expand_of(node: OfNode, selector_names: list[str]) -> list[str]:
    if node.prefix is None:
        return list(selector_names)
    return [name for name in selector_names if name.startswith(node.prefix)]


def validate_condition_ast(node: Any, selector_names: list[str], condition: str) -> list[str]:
    """Return human-readable errors for broken identifier references."""
    errors: list[str] = []
    known = set(selector_names)
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, IdentNode):
            if current.name not in known:
                errors.append(
                    f"Condition references unknown detection identifier '{current.name}' "
                    f"(known: {', '.join(sorted(known)) or 'none'})"
                )
        elif isinstance(current, NotNode):
            stack.append(current.child)
        elif isinstance(current, (AndNode, OrNode)):
            stack.extend([current.left, current.right])
        elif isinstance(current, OfNode):
            targets = expand_of(current, selector_names)
            if not targets:
                errors.append(
                    f"Condition 'of {current.prefix or 'them'}' selects no detection identifiers"
                )
            elif current.count is not None and current.count > len(targets):
                errors.append(
                    f"Condition requires {current.count} of {len(targets)} matching identifiers"
                )
    return errors


def _wildcard_regex(pattern: str, *, anchored: bool = True) -> re.Pattern[str]:
    """Convert Sigma '*' / '?' wildcards into a regex; escape all other regex metachars."""
    parts = []
    for char in pattern:
        if char == "*":
            parts.append(".*")
        elif char == "?":
            parts.append(".")
        else:
            parts.append(re.escape(char))
    body = "".join(parts)
    return re.compile(body if anchored else f".*{body}.*", re.DOTALL)


def _norm(value: Any, *, case_sensitive: bool) -> Any:
    if isinstance(value, str) and not case_sensitive:
        return value.casefold()
    return value


def _compare(actual: Any, expected: Any, modifier: str, *, case_sensitive: bool) -> bool:
    if isinstance(expected, list):
        return any(_compare(actual, item, modifier, case_sensitive=case_sensitive) for item in expected)
    if expected is None:
        return actual is None
    if actual is None:
        return False
    left, right = _norm(actual, case_sensitive=case_sensitive), _norm(expected, case_sensitive=case_sensitive)

    if modifier in COMPARISON_MODIFIERS:
        try:
            a, b = float(actual), float(expected)
        except (TypeError, ValueError):
            a, b = str(left), str(right)
        return {
            "gt": a > b,
            "gte": a >= b,
            "lt": a < b,
            "lte": a <= b,
        }[modifier]

    if not isinstance(left, str) or not isinstance(right, str):
        return left == right

    has_wildcard = "*" in right or "?" in right
    if modifier == "contains":
        if has_wildcard:
            return _wildcard_regex(right, anchored=False).fullmatch(left) is not None
        return right in left
    if modifier == "startswith":
        return _wildcard_regex(right + "*").fullmatch(left) is not None
    if modifier == "endswith":
        return _wildcard_regex("*" + right).fullmatch(left) is not None
    if has_wildcard:
        return _wildcard_regex(right).fullmatch(left) is not None
    return left == right


def extract_selector_fields(selector: Any) -> list[str]:
    """Return base field names referenced by a selector (empty for keyword selectors)."""
    if not isinstance(selector, dict):
        return []
    fields: list[str] = []
    for raw_field in selector:
        if not isinstance(raw_field, str):
            continue
        fields.append(raw_field.split("|", 1)[0])
    return fields


def selector_modifier_errors(selector: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(selector, dict):
        return errors
    for raw_field in selector:
        if not isinstance(raw_field, str):
            errors.append(f"Selector field name must be a string, got {type(raw_field).__name__}")
            continue
        parts = raw_field.split("|")
        if len(parts) > 2:
            errors.append(f"Unsupported field modifier syntax in '{raw_field}'")
        elif len(parts) == 2 and parts[1] not in FIELD_MODIFIERS:
            errors.append(
                f"Unsupported field modifier '{parts[1]}' in '{raw_field}' "
                f"(supported: {', '.join(sorted(FIELD_MODIFIERS))})"
            )
    return errors


def evaluate_selector(
    selector: Any, event_data: dict[str, Any], *, case_sensitive: bool = False
) -> bool:
    """Evaluate one named detection selector against a single event's data mapping."""
    if isinstance(selector, dict):
        if not selector:
            return False
        for raw_field, expected in selector.items():
            if not isinstance(raw_field, str):
                return False
            field, _, modifier = raw_field.partition("|")
            if modifier and modifier not in FIELD_MODIFIERS:
                return False
            if field not in event_data:
                if expected is not None and not (
                    isinstance(expected, list) and None in expected
                ):
                    return False
                if not _compare(None, expected, modifier, case_sensitive=case_sensitive):
                    return False
                continue
            if not _compare(
                event_data[field], expected, modifier, case_sensitive=case_sensitive
            ):
                return False
        return True
    if isinstance(selector, list):
        # Sigma-style keyword list: any keyword appears in any string value of the event.
        values = [v.casefold() for v in event_data.values() if isinstance(v, str)] if not case_sensitive else [
            v for v in event_data.values() if isinstance(v, str)
        ]
        for keyword in selector:
            if not isinstance(keyword, str):
                continue
            needle = _norm(keyword, case_sensitive=case_sensitive)
            if "*" in needle or "?" in needle:
                pattern = _wildcard_regex(needle, anchored=True)
                if any(pattern.fullmatch(v) for v in values):
                    return True
            elif any(needle in v for v in values):
                return True
        return False
    return False


def evaluate_ast(
    node: Any,
    selectors: dict[str, Any],
    event_data: dict[str, Any],
    *,
    case_sensitive: bool = False,
) -> bool:
    if isinstance(node, IdentNode):
        return evaluate_selector(
            selectors.get(node.name), event_data, case_sensitive=case_sensitive
        )
    if isinstance(node, NotNode):
        return not evaluate_ast(node.child, selectors, event_data, case_sensitive=case_sensitive)
    if isinstance(node, AndNode):
        return evaluate_ast(node.left, selectors, event_data, case_sensitive=case_sensitive) and evaluate_ast(
            node.right, selectors, event_data, case_sensitive=case_sensitive
        )
    if isinstance(node, OrNode):
        return evaluate_ast(node.left, selectors, event_data, case_sensitive=case_sensitive) or evaluate_ast(
            node.right, selectors, event_data, case_sensitive=case_sensitive
        )
    if isinstance(node, OfNode):
        names = expand_of(node, list(selectors))
        required = len(names) if node.count is None else node.count
        hits = sum(
            1
            for name in names
            if evaluate_selector(selectors[name], event_data, case_sensitive=case_sensitive)
        )
        return hits >= required
    return False


def evaluate_condition(
    condition: str,
    selectors: dict[str, Any],
    event_data: dict[str, Any],
    *,
    case_sensitive: bool = False,
) -> bool:
    """Parse and evaluate a Sigma condition against one event."""
    ast = parse_condition(condition)
    return evaluate_ast(ast, selectors, event_data, case_sensitive=case_sensitive)
