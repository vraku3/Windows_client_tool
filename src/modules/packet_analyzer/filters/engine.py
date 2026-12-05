"""Dual-mode Display Filter Lexer, Recursive-Descent Parser, Evaluator, and Autocomplete Validator."""
from __future__ import annotations

from array import array
from dataclasses import dataclass
import ipaddress
import re
from typing import Any, Optional

from modules.packet_analyzer.filters.catalog import (
    FIELD_MAP,
    FILTER_FIELDS,
    SHORTCUT_MACROS,
    SHORTCUT_MAP,
)
from modules.packet_analyzer.store.models import (
    EXPERT_MASK_CHAT,
    EXPERT_MASK_DUP_ACK,
    EXPERT_MASK_ERROR,
    EXPERT_MASK_FAST_RETRANS,
    EXPERT_MASK_NOTE,
    EXPERT_MASK_OUT_OF_ORDER,
    EXPERT_MASK_PKTMON_DROP,
    EXPERT_MASK_RETRANS,
    EXPERT_MASK_WARNING,
    EXPERT_MASK_ZERO_WINDOW,
    TCP_ACK,
    TCP_FIN,
    TCP_RST,
    TCP_SYN,
)
from modules.packet_analyzer.store.packet_store import PacketStore
from modules.packet_analyzer.store.resolvers import NameResolver
import logging

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Token:
    kind: str  # IDENT, STRING, NUMBER, OP, AND, OR, NOT, LPAREN, RPAREN, LBRACE, RBRACE, EOF
    value: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class CompletionItem:
    insert_text: str
    label: str
    kind: str  # "Field" | "Shortcut" | "Operator" | "Value"
    description: str
    example: str = ""
    canonical_hint: str = ""


@dataclass(frozen=True, slots=True)
class ValidationResult:
    valid: bool
    error_message: str = ""
    error_start: int = 0
    error_end: int = 0
    suggestions: tuple[CompletionItem, ...] = ()
    canonical_hint: str = ""


_TOKEN_SPEC = [
    ("WS", r"\s+"),
    ("AND", r"&&|\band(?![A-Za-z0-9_.\-])"),
    ("OR", r"\|\||\bor(?![A-Za-z0-9_.\-])"),
    ("OP", r"==|!=|>=|<=|>|<|(?:eq|ne|gt|lt|ge|le|contains|matches|in)(?![A-Za-z0-9_.\-])"),
    ("NOT", r"!|\bnot(?![A-Za-z0-9_.\-])"),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("LBRACE", r"\{"),
    ("RBRACE", r"\}"),
    ("STRING", r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''),
    # CIDR / IPv4 / IPv6 / MAC / Number / Field identifiers
    ("VALUE", r"[A-Za-z0-9_.:/\-]+"),
]
_TOKEN_RE = re.compile("|".join(f"(?P<{k}>{v})" for k, v in _TOKEN_SPEC), re.IGNORECASE)

_OP_NORM = {
    "eq": "==",
    "ne": "!=",
    "gt": ">",
    "lt": "<",
    "ge": ">=",
    "le": "<=",
}


def tokenize(expr: str) -> list[Token]:
    tokens: list[Token] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise ValueError(f"Unexpected character '{expr[pos]}' at position {pos + 1}")
        kind = m.lastgroup or "VALUE"
        val = m.group()
        start, end = m.start(), m.end()
        pos = end
        if kind == "WS":
            continue
        if kind == "STRING":
            unq = re.sub(r"\\(.)", r"\1", val[1:-1])
            tokens.append(Token("STRING", unq, start, end))
        elif kind == "OP":
            low = val.lower()
            tokens.append(Token("OP", _OP_NORM.get(low, low), start, end))
        elif kind in ("AND", "OR", "NOT", "LPAREN", "RPAREN", "LBRACE", "RBRACE"):
            tokens.append(Token(kind, val.lower(), start, end))
        else:
            tokens.append(Token("VALUE", val, start, end))
    tokens.append(Token("EOF", "", n, n))
    return tokens


# ---------------------------------------------------------------------------
# AST Nodes
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class _OrNode:
    left: Any
    right: Any


@dataclass(slots=True)
class _AndNode:
    left: Any
    right: Any


@dataclass(slots=True)
class _NotNode:
    child: Any


@dataclass(slots=True)
class _CmpNode:
    field: str
    op: str
    value: Any


@dataclass(slots=True)
class _PresenceNode:
    field: str


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self._toks = tokens
        self._pos = 0

    def _peek(self) -> Token:
        return self._toks[self._pos]

    def _advance(self) -> Token:
        t = self._toks[self._pos]
        self._pos += 1
        return t

    def parse(self) -> Any:
        node = self._parse_or()
        if self._peek().kind != "EOF":
            t = self._peek()
            raise ValueError(f"Unexpected token '{t.value}' at position {t.start + 1}")
        return node

    def _parse_or(self) -> Any:
        node = self._parse_and()
        while self._peek().kind == "OR":
            self._advance()
            node = _OrNode(node, self._parse_and())
        return node

    def _parse_and(self) -> Any:
        node = self._parse_not()
        while self._peek().kind == "AND":
            self._advance()
            node = _AndNode(node, self._parse_not())
        return node

    def _parse_not(self) -> Any:
        if self._peek().kind == "NOT":
            self._advance()
            return _NotNode(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> Any:
        t = self._peek()
        if t.kind == "LPAREN":
            self._advance()
            node = self._parse_or()
            if self._peek().kind != "RPAREN":
                raise ValueError("Missing closing parenthesis ')'")
            self._advance()
            return node

        if t.kind != "VALUE":
            raise ValueError(f"Expected a field name or shortcut, got '{t.value or 'end of filter'}'")

        field_tok = self._advance()
        fname = field_tok.value.lower()

        # Shortcut macro expansion (non-comparison bare shortcut)
        if fname in SHORTCUT_MAP and self._peek().kind != "OP":
            macro = SHORTCUT_MAP[fname]
            return _Parser(tokenize(macro.canonical)).parse()

        # Comparison?
        if self._peek().kind == "OP":
            op_tok = self._advance()
            op = op_tok.value
            if op == "in":
                if self._peek().kind != "LBRACE":
                    raise ValueError("Operator 'in' requires a set like {80 443}")
                self._advance()
                items: list[Any] = []
                while self._peek().kind not in ("RBRACE", "EOF"):
                    vt = self._advance()
                    items.append(_coerce_literal(vt))
                if self._peek().kind != "RBRACE":
                    raise ValueError("Missing closing '}' in 'in { ... }' expression")
                self._advance()
                return _CmpNode(fname, "in", tuple(items))
            val_tok = self._peek()
            if val_tok.kind not in ("VALUE", "STRING"):
                raise ValueError(f"Expected a value after '{op}'")
            self._advance()
            return _CmpNode(fname, op, _coerce_literal(val_tok))

        return _PresenceNode(fname)


def _coerce_literal(tok: Token) -> Any:
    if tok.kind == "STRING":
        return tok.value
    raw = tok.value
    low = raw.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    try:
        if low.startswith("0x"):
            return int(low, 16)
        return int(raw)
    except ValueError:
        logger.debug("_coerce_literal: ValueError ignored", exc_info=True)
    try:
        return float(raw)
    except ValueError:
        logger.debug("_coerce_literal: ValueError ignored", exc_info=True)
    return raw


# ---------------------------------------------------------------------------
# Fast Columnar Evaluator
# ---------------------------------------------------------------------------
def _get_field_values(store: PacketStore, idx: int, fname: str) -> list[Any]:
    """Extract value(s) for `fname` at packet `idx` directly from PacketStore columns."""
    # Protocol presence
    if fname in (
        "tcp", "udp", "dns", "http", "tls", "icmp", "icmpv6", "arp", "dhcp",
        "smb2", "quic", "mdns", "llmnr", "ssdp", "rdp", "eth", "ip", "ipv6",
    ):
        proto_l = store.protocols[idx].lower()
        stack = store.protocols_stacks[idx]
        if fname == "smb2":
            return [True] if ("smb" in proto_l or "smb" in stack) else []
        if fname == "dns":
            return [True] if proto_l in ("dns", "mdns", "llmnr", "nbns") or ":dns" in stack else []
        return [True] if (proto_l == fname or f":{fname}" in stack or stack.endswith(f":{fname}")) else []

    if fname == "frame.number":
        return [idx + 1]
    if fname == "frame.len":
        return [store.lengths[idx]]
    if fname == "frame.time_relative":
        return [store.timestamps[idx] - store.first_timestamp]
    if fname in ("frame.time_delta", "frame.time_delta_displayed"):
        return [store.delta_times[idx]]
    if fname == "frame.marked":
        return [1 if idx in store.marked else 0]
    if fname == "frame.comment":
        c = store.comments.get(idx, "")
        return [c] if c else []
    if fname == "frame.protocols":
        return [store.protocols_stacks[idx]]
    if fname == "frame.info":
        return [store.infos[idx]]

    # IP / Friendly aliases
    if fname in ("host", "subnet"):
        return [store.srcs[idx], store.dsts[idx]]
    if fname == "ip.addr":
        if ":ip" in store.protocols_stacks[idx]:
            return [store.srcs[idx], store.dsts[idx]]
        return []
    if fname == "ip.src":
        return [store.srcs[idx]] if ":ip" in store.protocols_stacks[idx] else []
    if fname == "ip.dst":
        return [store.dsts[idx]] if ":ip" in store.protocols_stacks[idx] else []
    if fname in ("src", "ipv6.src"):
        return [store.srcs[idx]]
    if fname in ("dst", "ipv6.dst"):
        return [store.dsts[idx]]
    if fname == "ipv6.addr":
        vals = []
        if ":" in store.srcs[idx] and len(store.srcs[idx]) != 17:
            vals.append(store.srcs[idx])
        if ":" in store.dsts[idx] and len(store.dsts[idx]) != 17:
            vals.append(store.dsts[idx])
        return vals
    if fname == "ip.ttl":
        return [store.ip_ttls[idx]] if store.ip_ttls[idx] else []
    if fname == "ip.proto":
        return [store.ip_protos[idx]] if store.ip_protos[idx] else []
    if fname == "ip.is_private":
        s_priv = NameResolver.is_private_ip(store.srcs[idx])
        d_priv = NameResolver.is_private_ip(store.dsts[idx])
        return [1 if (s_priv and d_priv) else 0]
    if fname == "ip.is_multicast":
        return [1 if NameResolver.is_multicast_ip(store.dsts[idx]) else 0]

    # Ports
    if fname == "port":
        return [p for p in (store.src_ports[idx], store.dst_ports[idx]) if p >= 0]
    if fname == "service":
        svcs: list[str] = []
        for p in (store.src_ports[idx], store.dst_ports[idx]):
            if p >= 0:
                name = store.resolver.resolve_port(p)
                if name:
                    svcs.append(name.lower())
        return svcs
    if fname == "tcp.port":
        if store.ip_protos[idx] == 6:
            return [p for p in (store.src_ports[idx], store.dst_ports[idx]) if p >= 0]
        return []
    if fname == "tcp.srcport":
        return [store.src_ports[idx]] if (store.ip_protos[idx] == 6 and store.src_ports[idx] >= 0) else []
    if fname == "tcp.dstport":
        return [store.dst_ports[idx]] if (store.ip_protos[idx] == 6 and store.dst_ports[idx] >= 0) else []
    if fname == "tcp.stream":
        return [store.stream_ids[idx]] if (store.ip_protos[idx] == 6 and store.stream_ids[idx] >= 0) else []
    if fname == "udp.port":
        if store.ip_protos[idx] == 17:
            return [p for p in (store.src_ports[idx], store.dst_ports[idx]) if p >= 0]
        return []
    if fname == "udp.srcport":
        return [store.src_ports[idx]] if (store.ip_protos[idx] == 17 and store.src_ports[idx] >= 0) else []
    if fname == "udp.dstport":
        return [store.dst_ports[idx]] if (store.ip_protos[idx] == 17 and store.dst_ports[idx] >= 0) else []
    if fname == "udp.stream":
        return [store.stream_ids[idx]] if (store.ip_protos[idx] == 17 and store.stream_ids[idx] >= 0) else []

    # TCP flags & metrics
    if fname == "tcp.flags.syn":
        return [1 if (store.tcp_flags[idx] & TCP_SYN) else 0] if store.ip_protos[idx] == 6 else []
    if fname == "tcp.flags.ack":
        return [1 if (store.tcp_flags[idx] & TCP_ACK) else 0] if store.ip_protos[idx] == 6 else []
    if fname == "tcp.flags.reset":
        return [1 if (store.tcp_flags[idx] & TCP_RST) else 0] if store.ip_protos[idx] == 6 else []
    if fname == "tcp.flags.fin":
        return [1 if (store.tcp_flags[idx] & TCP_FIN) else 0] if store.ip_protos[idx] == 6 else []
    if fname == "tcp.window_size":
        return [store.tcp_wins[idx]] if store.ip_protos[idx] == 6 else []
    if fname == "tcp.len":
        return [store.tcp_payload_lens[idx]] if store.ip_protos[idx] == 6 else []

    # Expert & TCP Analysis
    mask = store.expert_masks[idx]
    if fname == "tcp.analysis.retransmission":
        return [1] if (mask & EXPERT_MASK_RETRANS) else []
    if fname == "tcp.analysis.fast_retransmission":
        return [1] if (mask & EXPERT_MASK_FAST_RETRANS) else []
    if fname == "tcp.analysis.duplicate_ack":
        return [1] if (mask & EXPERT_MASK_DUP_ACK) else []
    if fname == "tcp.analysis.out_of_order":
        return [1] if (mask & EXPERT_MASK_OUT_OF_ORDER) else []
    if fname == "tcp.analysis.zero_window":
        return [1] if (mask & EXPERT_MASK_ZERO_WINDOW) else []
    if fname == "pktmon.drop":
        return [1] if (mask & EXPERT_MASK_PKTMON_DROP) else []
    if fname == "expert.severity":
        if mask & EXPERT_MASK_ERROR:
            return ["error"]
        if mask & EXPERT_MASK_WARNING:
            return ["warning"]
        if mask & EXPERT_MASK_NOTE:
            return ["note"]
        if mask & EXPERT_MASK_CHAT:
            return ["chat"]
        return []

    # Windows Process Attribution
    if fname in ("process.name", "proc"):
        pn = store.process_names[idx]
        return [pn] if pn else []
    if fname == "process.pid":
        pid = store.process_pids[idx]
        return [pid] if pid >= 0 else []

    # App metadata dictionary (DNS, HTTP, TLS, DHCP, ARP, ICMP, SMB, Ethernet)
    meta = store.app_meta[idx]
    if meta:
        if fname == "eth.addr":
            return [v for v in (meta.get("eth.src"), meta.get("eth.dst")) if v]
        if fname in meta:
            v = meta[fname]
            return v if isinstance(v, list) else [v]

    return []


def _compare_single(lhs: Any, op: str, rhs: Any) -> bool:
    if op == "contains":
        return str(rhs).lower() in str(lhs).lower()
    if op == "matches":
        try:
            return re.search(str(rhs), str(lhs), re.IGNORECASE) is not None
        except re.error:
            return False
    if op == "in":
        return any(_compare_single(lhs, "==", item) for item in rhs)

    # CIDR subnet matching
    if isinstance(rhs, str) and "/" in rhs and op in ("==", "!="):
        try:
            net = ipaddress.ip_network(rhs, strict=False)
            addr = ipaddress.ip_address(str(lhs))
            matched = addr in net
            return matched if op == "==" else (not matched)
        except ValueError:
            logger.debug("_compare_single: ValueError ignored", exc_info=True)

    # Numeric coercion when comparing numbers/bools
    if isinstance(lhs, bool):
        lhs = 1 if lhs else 0
    if isinstance(rhs, bool):
        rhs = 1 if rhs else 0

    if isinstance(lhs, (int, float)) and isinstance(rhs, (int, float)):
        if op == "==":
            return lhs == rhs
        if op == "!=":
            return lhs != rhs
        if op == ">":
            return lhs > rhs
        if op == "<":
            return lhs < rhs
        if op == ">=":
            return lhs >= rhs
        if op == "<=":
            return lhs <= rhs
        return False

    ls = str(lhs).lower()
    rs = str(rhs).lower()
    if op == "==":
        return ls == rs
    if op == "!=":
        return ls != rs
    if op == ">":
        return ls > rs
    if op == "<":
        return ls < rs
    if op == ">=":
        return ls >= rs
    if op == "<=":
        return ls <= rs
    return False


def _eval_ast(node: Any, store: PacketStore, idx: int) -> bool:
    if isinstance(node, _OrNode):
        return _eval_ast(node.left, store, idx) or _eval_ast(node.right, store, idx)
    if isinstance(node, _AndNode):
        return _eval_ast(node.left, store, idx) and _eval_ast(node.right, store, idx)
    if isinstance(node, _NotNode):
        return not _eval_ast(node.child, store, idx)
    if isinstance(node, _PresenceNode):
        vals = _get_field_values(store, idx, node.field)
        if not vals:
            return False
        fmeta = FIELD_MAP.get(node.field)
        if fmeta is not None and fmeta.value_type == "bool":
            return any(bool(v) for v in vals)
        return any(v is not None and v != "" and v is not False for v in vals)
    if isinstance(node, _CmpNode):
        vals = _get_field_values(store, idx, node.field)
        if not vals:
            return False
        if node.field == "proc" and node.op == "==":
            return any(str(node.value).lower() in str(v).lower() for v in vals)
        if node.op == "!=":
            return all(_compare_single(v, "!=", node.value) for v in vals)
        return any(_compare_single(v, node.op, node.value) for v in vals)
    return True


class CompiledFilter:
    """A validated, executable display filter."""

    def __init__(self, expr: str, ast_root: Any) -> None:
        self.expr = expr
        self._ast = ast_root

    def matches(self, store: PacketStore, idx: int) -> bool:
        if self._ast is None:
            return True
        return _eval_ast(self._ast, store, idx)

    def match_indices(self, store: PacketStore) -> array:
        n = len(store)
        if self._ast is None:
            return array("I", range(n))
        out = array("I")
        for i in range(n):
            if _eval_ast(self._ast, store, i):
                out.append(i)
        return out


def compile_filter(expr: str) -> CompiledFilter:
    cleaned = expr.strip()
    if not cleaned:
        return CompiledFilter("", None)
    tokens = tokenize(cleaned)
    ast_root = _Parser(tokens).parse()
    return CompiledFilter(cleaned, ast_root)


def validate_filter(
    expr: str, cursor_pos: Optional[int] = None, store: Optional[PacketStore] = None
) -> ValidationResult:
    """Validate syntax and produce cursor-aware autocomplete suggestions with descriptions."""
    if cursor_pos is None:
        cursor_pos = len(expr)
    prefix_text = expr[:cursor_pos]
    suggestions = _build_suggestions(prefix_text, store=store)

    cleaned = expr.strip()
    if not cleaned:
        return ValidationResult(valid=True, suggestions=suggestions)

    # Check if the expression is a single known shortcut macro to show its canonical Wireshark hint
    canonical_hint = ""
    low = cleaned.lower()
    if low in SHORTCUT_MAP:
        canonical_hint = f"Translates to Wireshark filter: {SHORTCUT_MAP[low].canonical}"

    try:
        compile_filter(cleaned)
        return ValidationResult(valid=True, suggestions=suggestions, canonical_hint=canonical_hint)
    except ValueError as exc:
        return ValidationResult(
            valid=False,
            error_message=str(exc),
            error_start=0,
            error_end=len(expr),
            suggestions=suggestions,
            canonical_hint=canonical_hint,
        )


def _build_suggestions(
    prefix_text: str, store: Optional[PacketStore] = None
) -> tuple[CompletionItem, ...]:
    """Generate rich autocomplete items (fields, shortcuts, operators, or live values)."""
    stripped = prefix_text.rstrip()
    ends_with_space = len(prefix_text) > 0 and prefix_text[-1].isspace()

    # Extract trailing partial token
    m_partial = re.search(r"([A-Za-z0-9_.\-]*)$", prefix_text)
    partial = (m_partial.group(1) if m_partial else "").lower()

    # Detect if user just typed a field name + space -> suggest valid operators for that field
    if ends_with_space and stripped:
        last_word = stripped.split()[-1].lower()
        if last_word in FIELD_MAP:
            fmeta = FIELD_MAP[last_word]
            if fmeta.operators:
                op_descs = {
                    "==": "Equals",
                    "!=": "Not equal to",
                    ">": "Greater than",
                    "<": "Less than",
                    ">=": "Greater than or equal to",
                    "<=": "Less than or equal to",
                    "contains": "Case-insensitive substring match",
                    "matches": "Regular expression match",
                    "in": "Matches any value in set {a b c}",
                }
                return tuple(
                    CompletionItem(
                        insert_text=op + " ",
                        label=op,
                        kind="Operator",
                        description=op_descs.get(op, op),
                        example=fmeta.examples[0] if fmeta.examples else "",
                    )
                    for op in fmeta.operators
                )
        # If user just typed an operator, suggest values seen in the active capture
        if last_word in ("==", "!=", "contains") and store is not None and len(store) > 0:
            parts = stripped.split()
            if len(parts) >= 2:
                field_before = parts[-2].lower()
                live_vals = _collect_live_values(store, field_before)
                if live_vals:
                    return tuple(
                        CompletionItem(
                            insert_text=v,
                            label=f"{v} ({cnt} pkts)",
                            kind="Value",
                            description=f"Seen {cnt}x in current capture for {field_before}",
                        )
                        for v, cnt in live_vals[:12]
                    )

    scored: list[tuple[int, int, CompletionItem]] = []
    # Shortcuts first (beginner-friendly)
    for sc in SHORTCUT_MACROS:
        rank = _fuzzy_rank(partial, sc.name, sc.description)
        if rank is not None:
            scored.append((
                rank,
                0,
                CompletionItem(
                    insert_text=sc.name,
                    label=sc.name,
                    kind="Shortcut",
                    description=sc.description,
                    example=sc.example,
                    canonical_hint=f"-> {sc.canonical}",
                ),
            ))
    # Full Wireshark fields
    for fm in FILTER_FIELDS:
        rank = _fuzzy_rank(partial, fm.name, fm.description)
        if rank is not None:
            scored.append((
                rank,
                1,
                CompletionItem(
                    insert_text=fm.name,
                    label=fm.name,
                    kind=f"Field ({fm.value_type})",
                    description=fm.description,
                    example=fm.examples[0] if fm.examples else fm.name,
                ),
            ))
    scored.sort(key=lambda t: (t[0], t[1], t[2].label))
    return tuple(t[2] for t in scored[:24])


def _fuzzy_rank(partial: str, name: str, description: str) -> Optional[int]:
    if not partial:
        return 0
    nl = name.lower()
    if nl.startswith(partial):
        return 0
    if partial in nl:
        return 1
    if partial in description.lower():
        return 2
    # Subsequence fuzzy match (e.g. "retr" -> "tcp.analysis.retransmission")
    it = iter(nl)
    if all(ch in it for ch in partial):
        return 3
    return None


def _collect_live_values(store: PacketStore, fname: str) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    limit = min(len(store), 1000)
    for i in range(limit):
        for v in _get_field_values(store, i, fname):
            s = str(v)
            if not s:
                continue
            formatted = f'"{s}"' if (isinstance(v, str) and not re.match(r"^[0-9.:/]+$", s)) else s
            counts[formatted] = counts.get(formatted, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    return seen
