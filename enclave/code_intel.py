"""Tree-sitter In-RAM AST, Symbol Table & Cross-File Call-Graph Engine (Aegis v3.0).

Indexes masked repository files inside enclave RAM in <2 seconds using `tree_sitter`
+ `tree_sitter_language_pack` (MIT license), with a deterministic regex fallback when
tree-sitter grammars are unavailable in lightweight local dev environments.

Exposes surgical code-intelligence operations for Tier 0/1/2 agents:
- `ast_outline(path)`       -> functions, classes, methods, decorators, and key sinks with line ranges
- `find_definition(symbol)` -> exact cross-repo symbol definition locations
- `call_graph(symbol, depth=2, direction="both")` -> callers and callees with file:line snippets
- `expand_changed_files(changed_files, hops=2)`   -> blast-radius expansion for PR-diff mode
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_TS_PARSERS: dict[str, Any] = {}
HAS_TREE_SITTER = False


def _load_modular_ts_parser(lang: str) -> Any:
    """Load official modular tree-sitter-<lang> prebuilt grammar wheel (MIT, zero compilation)."""
    from tree_sitter import Language, Parser  # type: ignore

    if lang == "python":
        import tree_sitter_python as m  # type: ignore
        return Parser(Language(m.language()))
    if lang == "javascript":
        import tree_sitter_javascript as m  # type: ignore
        return Parser(Language(m.language()))
    if lang == "typescript":
        import tree_sitter_typescript as m  # type: ignore
        return Parser(Language(m.language_typescript()))
    if lang == "tsx":
        import tree_sitter_typescript as m  # type: ignore
        return Parser(Language(m.language_tsx()))
    if lang == "go":
        import tree_sitter_go as m  # type: ignore
        return Parser(Language(m.language()))
    if lang == "rust":
        import tree_sitter_rust as m  # type: ignore
        return Parser(Language(m.language()))
    if lang == "java":
        import tree_sitter_java as m  # type: ignore
        return Parser(Language(m.language()))
    if lang == "php":
        import tree_sitter_php as m  # type: ignore
        return Parser(Language(m.language_php()))
    if lang == "ruby":
        import tree_sitter_ruby as m  # type: ignore
        return Parser(Language(m.language()))
    return None


def _ts_get_parser(lang: str) -> Any:
    if lang in _TS_PARSERS:
        return _TS_PARSERS[lang]
    try:
        p = _load_modular_ts_parser(lang)
        if p is not None:
            _TS_PARSERS[lang] = p
            return p
    except Exception:
        pass
    try:
        from tree_sitter_language_pack import get_parser  # type: ignore
        p = get_parser(lang)
        _TS_PARSERS[lang] = p
        return p
    except Exception:
        _TS_PARSERS[lang] = None
        return None


try:
    if _ts_get_parser("python") is not None:
        HAS_TREE_SITTER = True
except Exception:
    HAS_TREE_SITTER = False

EXT_TO_TS_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "c_sharp",
    ".c": "c",
    ".cpp": "cpp",
    ".kt": "kotlin",
}

_DEF_NODE_TYPES = {
    "function_definition",
    "async_function_definition",
    "class_definition",
    "function_declaration",
    "method_definition",
    "class_declaration",
    "arrow_function",
    "method_declaration",
    "function_item",
    "impl_item",
    "struct_item",
    "interface_declaration",
    "type_spec",
    "function_signature",
}

_CALL_NODE_TYPES = {
    "call",
    "call_expression",
    "method_invocation",
    "invocation_expression",
    "new_expression",
}

_SECURITY_SINK_RE = re.compile(
    r"\b(subprocess\.\w+|os\.system|os\.popen|execSync|execFile|spawn|eval|exec|vm\.runIn\w+|"
    r"pickle\.loads?|yaml\.load|httpx\.\w+|requests\.\w+|fetch|axios\.\w+|urllib\.request|"
    r"\$queryRaw\w*|knex\.raw|cursor\.execute|render_template_string|from_string|"
    r"mark_safe|dangerouslySetInnerHTML|tarfile\.open|zipfile\.ZipFile|docker\.sock|"
    r"server\.tool|mcp\.tool|registerTool|StdioClientTransport|StreamableHTTP)\b"
)

_FALLBACK_DEF_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?:def|class|function|func|fn|pub\s+fn|public\s+[\w<>\[\]]+\s+|private\s+[\w<>\[\]]+\s+)"
    r"\s*(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|:|{|\<)",
    re.MULTILINE,
)

_FALLBACK_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,48})\s*\(")

_IGNORED_IDENTIFIERS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "sizeof",
        "typeof",
        "len",
        "str",
        "int",
        "float",
        "dict",
        "list",
        "set",
        "tuple",
        "bool",
        "print",
        "range",
        "enumerate",
        "isinstance",
        "super",
        "map",
        "filter",
        "join",
        "split",
        "strip",
        "replace",
        "append",
        "extend",
        "push",
        "pop",
        "slice",
        "toString",
        "valueOf",
        "hasOwnProperty",
        "console",
        "require",
        "import",
        "describe",
        "it",
        "test",
        "expect",
        "assert",
    }
)


@dataclass
class SymbolEntry:
    name: str
    kind: str
    file: str
    start_line: int
    end_line: int
    signature: str
    callees: list[str]
    sinks: list[str]


class CodeIntelIndex:
    """In-RAM AST & cross-file call graph over secret-masked `model_copy_root`."""

    def __init__(self, model_copy_root: Path, max_files: int = 2500) -> None:
        self.root = model_copy_root
        self.engine = "tree-sitter" if HAS_TREE_SITTER else "regex-fallback"
        self.by_file: dict[str, list[SymbolEntry]] = {}
        self.by_symbol: dict[str, list[SymbolEntry]] = defaultdict(list)
        # caller_name -> set of (file, line, enclosing_symbol, snippet)
        self.callers_of: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.files_indexed = 0
        self.symbols_indexed = 0
        self._build_index(max_files=max_files)

    def _build_index(self, *, max_files: int) -> None:
        parsers: dict[str, Any] = {}
        count = 0
        for dirpath, dirs, files in os.walk(self.root):
            dirs[:] = [
                d
                for d in dirs
                if d not in (".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "vendor")
            ]
            for fname in files:
                if count >= max_files:
                    return
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()
                lang = EXT_TO_TS_LANG.get(ext)
                if not lang:
                    continue
                try:
                    if fpath.stat().st_size > 400_000:
                        continue
                    raw = fpath.read_bytes()
                except OSError:
                    continue
                rel = fpath.relative_to(self.root).as_posix()
                text = raw.decode("utf-8", errors="ignore")
                lines = text.splitlines()
                entries: list[SymbolEntry] = []

                if HAS_TREE_SITTER and _ts_get_parser is not None:
                    parser = parsers.get(lang)
                    if parser is None:
                        try:
                            parser = _ts_get_parser(lang)
                            parsers[lang] = parser
                        except Exception:
                            parser = False
                            parsers[lang] = False
                    if parser:
                        try:
                            entries = self._extract_ts(parser, raw, lines, rel)
                        except Exception:
                            entries = self._extract_fallback(text, lines, rel)
                    else:
                        entries = self._extract_fallback(text, lines, rel)
                else:
                    entries = self._extract_fallback(text, lines, rel)

                if entries:
                    self.by_file[rel] = entries
                    for e in entries:
                        self.by_symbol[e.name].append(e)
                        self.symbols_indexed += 1
                self._index_call_sites(text, lines, rel, entries)
                count += 1
                self.files_indexed += 1

    def _node_name(self, node: Any, raw: bytes) -> str:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            return raw[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="ignore").strip()
        for ch in node.children:
            if ch.type in ("identifier", "property_identifier", "type_identifier", "field_identifier"):
                return raw[ch.start_byte : ch.end_byte].decode("utf-8", errors="ignore").strip()
        return ""

    def _extract_ts(self, parser: Any, raw: bytes, lines: list[str], rel: str) -> list[SymbolEntry]:
        tree = parser.parse(raw)
        entries: list[SymbolEntry] = []

        def walk(node: Any, depth: int = 0) -> None:
            if depth > 40:
                return
            ntype = node.type
            if ntype in _DEF_NODE_TYPES:
                name = self._node_name(node, raw)
                if not name and ntype == "arrow_function" and node.parent is not None:
                    name = self._node_name(node.parent, raw)
                if name and len(name) <= 80:
                    start_ln = int(node.start_point[0]) + 1
                    end_ln = int(node.end_point[0]) + 1
                    sig = lines[start_ln - 1].strip()[:160] if 0 < start_ln <= len(lines) else name
                    body_txt = raw[node.start_byte : min(node.end_byte, node.start_byte + 16_000)].decode(
                        "utf-8", errors="ignore"
                    )
                    callees = self._extract_callees_from_ts(node, raw, exclude=name)
                    sinks = sorted(set(_SECURITY_SINK_RE.findall(body_txt)))[:12]
                    entries.append(
                        SymbolEntry(
                            name=name,
                            kind=ntype,
                            file=rel,
                            start_line=start_ln,
                            end_line=end_ln,
                            signature=sig,
                            callees=callees[:25],
                            sinks=sinks,
                        )
                    )
            for ch in node.children:
                walk(ch, depth + 1)

        walk(tree.root_node)
        return entries

    def _extract_callees_from_ts(self, root_node: Any, raw: bytes, *, exclude: str) -> list[str]:
        found: list[str] = []
        seen: set[str] = set()
        stack = [root_node]
        steps = 0
        while stack and steps < 600:
            steps += 1
            cur = stack.pop()
            if cur.type in _CALL_NODE_TYPES:
                fn_node = cur.child_by_field_name("function") or (cur.children[0] if cur.children else None)
                if fn_node is not None:
                    call_txt = raw[fn_node.start_byte : min(fn_node.end_byte, fn_node.start_byte + 80)].decode(
                        "utf-8", errors="ignore"
                    )
                    leaf = call_txt.split(".")[-1].split("::")[-1].strip()
                    if (
                        leaf
                        and len(leaf) >= 3
                        and leaf != exclude
                        and leaf not in _IGNORED_IDENTIFIERS
                        and leaf not in seen
                        and leaf.replace("_", "").isalnum()
                    ):
                        seen.add(leaf)
                        found.append(leaf)
            stack.extend(cur.children)
        return found

    def _extract_fallback(self, text: str, lines: list[str], rel: str) -> list[SymbolEntry]:
        entries: list[SymbolEntry] = []
        matches = list(_FALLBACK_DEF_RE.finditer(text))
        for idx, m in enumerate(matches[:120]):
            name = m.group(1)
            if name in _IGNORED_IDENTIFIERS:
                continue
            start_ln = text[: m.start()].count("\n") + 1
            end_ln = (
                text[: matches[idx + 1].start()].count("\n")
                if idx + 1 < len(matches)
                else min(len(lines), start_ln + 80)
            )
            end_ln = max(start_ln, min(end_ln, start_ln + 150))
            chunk = "\n".join(lines[start_ln - 1 : end_ln])
            callees = sorted(
                {
                    c
                    for c in _FALLBACK_CALL_RE.findall(chunk)
                    if c != name and c not in _IGNORED_IDENTIFIERS
                }
            )[:20]
            sinks = sorted(set(_SECURITY_SINK_RE.findall(chunk)))[:10]
            sig = lines[start_ln - 1].strip()[:160] if 0 < start_ln <= len(lines) else name
            entries.append(
                SymbolEntry(
                    name=name,
                    kind="function_or_class",
                    file=rel,
                    start_line=start_ln,
                    end_line=end_ln,
                    signature=sig,
                    callees=callees,
                    sinks=sinks,
                )
            )
        return entries

    def _index_call_sites(self, text: str, lines: list[str], rel: str, entries: list[SymbolEntry]) -> None:
        # Map each symbol's callees as fast cross-file caller edges
        for e in entries:
            for callee in e.callees:
                bucket = self.callers_of[callee]
                if len(bucket) < 30:
                    bucket.append(
                        {
                            "caller_symbol": e.name,
                            "file": rel,
                            "line": e.start_line,
                            "signature": e.signature[:120],
                        }
                    )

    # --- Public Agent Tool Methods ---

    def ast_outline(self, rel_path: str) -> dict[str, Any]:
        clean = str(rel_path or "").strip().lstrip("/")
        entries = self.by_file.get(clean)
        if entries is None:
            # Fuzzy suffix match
            for k, v in self.by_file.items():
                if k.endswith("/" + clean) or k == clean:
                    clean = k
                    entries = v
                    break
        if not entries:
            return {"file": clean, "engine": self.engine, "symbols": [], "note": "file_not_indexed_or_no_symbols"}
        return {
            "file": clean,
            "engine": self.engine,
            "symbol_count": len(entries),
            "symbols": [
                {
                    "name": e.name,
                    "kind": e.kind,
                    "lines": f"{e.start_line}-{e.end_line}",
                    "signature": e.signature,
                    "sinks": e.sinks,
                    "callees": e.callees[:12],
                }
                for e in entries[:80]
            ],
        }

    def enclosing_symbol(self, path: str, line: int) -> str | None:
        """Return the innermost function/method/class name enclosing `line` in `path`, if indexed."""
        clean = str(path or "").strip().lstrip("/")
        if not clean or line <= 0:
            return None
        entries = self.by_file.get(clean)
        if not entries:
            for k, v in self.by_file.items():
                if k.endswith("/" + clean) or k == clean:
                    entries = v
                    break
        if not entries:
            return None
        best_name: str | None = None
        best_span = 10**9
        for e in entries:
            if e.start_line <= line <= e.end_line:
                span = max(0, e.end_line - e.start_line)
                if span < best_span:
                    best_span = span
                    best_name = f"{e.kind}:{e.name}"
        return best_name

    def find_definition(self, symbol: str, path_prefix: str = "") -> dict[str, Any]:
        sym = str(symbol or "").strip()
        pfx = str(path_prefix or "").strip().lstrip("/")
        hits = self.by_symbol.get(sym) or []
        if not hits and "." in sym:
            hits = self.by_symbol.get(sym.split(".")[-1]) or []
        if pfx:
            hits = [h for h in hits if h.file.startswith(pfx)]
        return {
            "symbol": sym,
            "engine": self.engine,
            "definitions": [
                {
                    "file": h.file,
                    "start_line": h.start_line,
                    "end_line": h.end_line,
                    "kind": h.kind,
                    "signature": h.signature,
                    "sinks": h.sinks,
                }
                for h in hits[:25]
            ],
        }

    def call_graph(self, symbol: str, depth: int = 2, direction: str = "both") -> dict[str, Any]:
        sym = str(symbol or "").strip().split(".")[-1]
        max_depth = max(1, min(int(depth or 2), 3))
        dir_norm = str(direction or "both").lower()

        defs = self.by_symbol.get(sym) or []
        callees_out: list[dict[str, Any]] = []
        callers_out: list[dict[str, Any]] = []

        if dir_norm in ("both", "callees"):
            visited: set[str] = {sym}
            frontier = [sym]
            for hop in range(1, max_depth + 1):
                nxt: list[str] = []
                for cur in frontier:
                    for d in self.by_symbol.get(cur) or []:
                        for callee in d.callees[:12]:
                            callee_defs = self.by_symbol.get(callee) or []
                            callees_out.append(
                                {
                                    "hop": hop,
                                    "from": cur,
                                    "to": callee,
                                    "to_files": [cd.file for cd in callee_defs[:3]],
                                    "to_sinks": sorted({s for cd in callee_defs[:3] for s in cd.sinks})[:6],
                                }
                            )
                            if callee not in visited and callee_defs and len(callees_out) < 40:
                                visited.add(callee)
                                nxt.append(callee)
                frontier = nxt[:15]

        if dir_norm in ("both", "callers"):
            visited_c: set[str] = {sym}
            frontier_c = [sym]
            for hop in range(1, max_depth + 1):
                nxt_c: list[str] = []
                for cur in frontier_c:
                    for edge in (self.callers_of.get(cur) or [])[:15]:
                        callers_out.append({"hop": hop, "target": cur, **edge})
                        csym = str(edge.get("caller_symbol") or "")
                        if csym and csym not in visited_c and len(callers_out) < 40:
                            visited_c.add(csym)
                            nxt_c.append(csym)
                frontier_c = nxt_c[:15]

        return {
            "symbol": sym,
            "engine": self.engine,
            "definitions": [
                {"file": d.file, "lines": f"{d.start_line}-{d.end_line}", "sinks": d.sinks}
                for d in defs[:10]
            ],
            "callers": callers_out[:35],
            "callees": callees_out[:35],
        }

    def expand_changed_files(self, changed_files: list[str], hops: int = 2) -> list[str]:
        """Expand a PR diff file list to include 1-2 hop cross-file callers of modified symbols."""
        expanded: set[str] = set(changed_files)
        seed_syms: list[str] = []
        for cf in changed_files:
            for e in self.by_file.get(cf) or []:
                seed_syms.append(e.name)
        frontier = seed_syms[:80]
        seen = set(frontier)
        for _ in range(max(1, min(hops, 2))):
            nxt: list[str] = []
            for sym in frontier:
                for edge in (self.callers_of.get(sym) or [])[:12]:
                    f = str(edge.get("file") or "")
                    if f:
                        expanded.add(f)
                    csym = str(edge.get("caller_symbol") or "")
                    if csym and csym not in seen:
                        seen.add(csym)
                        nxt.append(csym)
            frontier = nxt[:80]
        return sorted(expanded)

    def summary(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "files_indexed": self.files_indexed,
            "symbols_indexed": self.symbols_indexed,
        }
