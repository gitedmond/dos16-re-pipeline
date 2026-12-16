"""Pure-stdlib JSON-RPC 2.0 MCP server for dos16re static analysis and decompilation."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import importlib
import importlib.util
import inspect
import io
import json
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qs, unquote, urlparse

import dos16re.runtime_cfg as _runtime_cfg
from dos16re.abi import RuntimeSignatureMatcher, discover_and_analyze_functions
from dos16re.decompile import decompile_function
from dos16re.emu.trace_enrich import enrich_with_traces
from dos16re.flatten import build_xref_database, flatten_program
from dos16re.ingest import load_target
from dos16re.models import FunctionInfo
from dos16re.query.coverage import compute_re_coverage
from dos16re.query.questions import (
    query_gate,
    query_reachable,
    query_strings_with_sites,
    query_who_writes,
)
from dos16re.runtime_cfg import is_no_emu, set_no_emu

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "dos16re", "version": "0.1.0"}


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return obj.to_dict()
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, set):
        return sorted(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _json_dumps(data: Any) -> str:
    return json.dumps(data, indent=2, default=_json_default)


def _load_pipeline(target: str) -> tuple[Any, Any, Any, dict[int, FunctionInfo], Any, RuntimeSignatureMatcher]:
    image, traces = load_target(target)
    program = flatten_program(image)
    xref_db = build_xref_database(program)
    functions = discover_and_analyze_functions(program, xref_db)
    enrichment = enrich_with_traces(program, xref_db, functions, traces) if traces else None
    matcher = RuntimeSignatureMatcher()
    return image, program, xref_db, functions, enrichment, matcher


class PipelineCache:
    """OrderedDict LRU cache keyed by (resolved_path, mtime_ns, is_no_emu())."""

    def __init__(self, max_entries: int = 8) -> None:
        self.max_entries = max(1, int(max_entries))
        self._entries: OrderedDict[tuple[str, int, bool], tuple[Any, ...]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def _make_key(self, target: str | Path) -> tuple[str, int, bool]:
        resolved = Path(target).resolve()
        mtime_ns = resolved.stat().st_mtime_ns
        return (str(resolved), mtime_ns, is_no_emu())

    def get(self, target: str | Path) -> tuple[Any, Any, Any, dict[int, FunctionInfo], Any, RuntimeSignatureMatcher]:
        key = self._make_key(target)
        if key in self._entries:
            self._entries.move_to_end(key)
            self.hits += 1
            return self._entries[key]  # type: ignore[return-value]
        self.misses += 1
        bundle = _load_pipeline(key[0])
        self._entries[key] = bundle
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)
        return bundle

    def clear(self) -> None:
        self._entries.clear()
        self.hits = 0
        self.misses = 0

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, target: str | Path) -> bool:
        try:
            key = self._make_key(target)
        except OSError:
            return False
        return key in self._entries

    def stats(self) -> dict[str, int]:
        return {
            "entries": len(self._entries),
            "max_entries": self.max_entries,
            "hits": self.hits,
            "misses": self.misses,
        }


def _parse_seg_off_selector(s: str) -> tuple[int, int] | None:
    st = s.strip()
    if ":" not in st:
        return None
    lhs, rhs = st.split(":", 1)
    lhs = lhs.strip()
    rhs = rhs.strip()
    if not lhs or not rhs or lhs.upper() == "DS":
        return None
    try:
        seg = int(lhs, 16)
        off = int(rhs, 16)
        return seg & 0xFFFF, off & 0xFFFF
    except ValueError:
        return None


def _resolve_func_selector(
    selector: str,
    functions: dict[int, FunctionInfo],
    program: Any = None,
) -> FunctionInfo | None:
    s = selector.strip()
    if not s:
        return None

    segoff = _parse_seg_off_selector(s)
    if segoff is not None and program is not None:
        seg, off = segoff
        faddr, _kind = program.resolve_seg_off_to_flat(seg, off)
        if faddr is not None:
            if faddr in functions:
                return functions[faddr]
            for f in functions.values():
                if f.flat_addr <= faddr < f.flat_addr + f.size:
                    return f
            reg = program.region_for_flat_addr(faddr)
            if reg is not None and reg.kind in ("resident", "overlay"):
                rel_off = faddr - reg.flat_base
                synth = FunctionInfo(
                    name=f"{reg.region_id}_sub_{rel_off:04X}",
                    flat_addr=faddr,
                    size=max(1, reg.size - rel_off),
                    region_id=reg.region_id,
                    overlay_id=reg.overlay_id,
                    orig_seg=seg,
                    orig_off=rel_off,
                )
                functions[faddr] = synth
                return synth

    try:
        addr = int(s, 16) if s.lower().startswith("0x") else int(s)
        if addr in functions:
            return functions[addr]
        for f in functions.values():
            if f.flat_addr <= addr < f.flat_addr + f.size:
                return f
    except ValueError:
        pass

    for f in functions.values():
        if f.name.lower() == s.lower():
            return f
    return None


def _module_available(mod_name: str) -> bool:
    if mod_name in sys.modules:
        return sys.modules[mod_name] is not None
    try:
        return importlib.util.find_spec(mod_name) is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


def _invoke_with_context(fn: Any, ctx: dict[str, Any]) -> Any:
    sig = inspect.signature(fn)
    kwargs: dict[str, Any] = {}
    pos_args: list[Any] = []
    for pname, param in sig.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if pname in ctx:
            val = ctx[pname]
            if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                pos_args.append(val)
            else:
                kwargs[pname] = val
        elif param.default is inspect.Parameter.empty:
            raise ValueError(f"Cannot satisfy required peer parameter {pname!r} for {fn.__name__}")
    return fn(*pos_args, **kwargs)


def _call_peer_module(mod_name: str, func_candidates: tuple[str, ...], ctx: dict[str, Any]) -> Any:
    mod = importlib.import_module(mod_name)
    for fname in func_candidates:
        fn = getattr(mod, fname, None)
        if callable(fn):
            return _invoke_with_context(fn, ctx)
    raise AttributeError(f"Module {mod_name!r} has none of expected callables: {func_candidates}")


class Dos16McpServer:
    """MCP JSON-RPC 2.0 server exposing dos16re static analysis and decompilation tools."""

    def __init__(self, default_target: str | None = None, no_emu: bool = False) -> None:
        self.default_target = default_target
        self.no_emu = bool(no_emu)
        self.cache = PipelineCache()

    @contextlib.contextmanager
    def _effective_no_emu(self) -> Iterator[None]:
        if not self.no_emu:
            yield
            return
        prev = _runtime_cfg._NO_EMU_OVERRIDE
        set_no_emu(True)
        try:
            yield
        finally:
            _runtime_cfg._NO_EMU_OVERRIDE = prev

    def _resolve_target(self, arguments: dict[str, Any] | None) -> str:
        raw = (arguments or {}).get("target")
        if raw is not None and str(raw).strip():
            return str(raw).strip()
        if self.default_target is not None and str(self.default_target).strip():
            return str(self.default_target).strip()
        raise ValueError("Missing required 'target' argument (and no default_target is configured)")

    def _tool_result(self, payload: Any, *, is_error: bool = False) -> dict[str, Any]:
        text = payload if isinstance(payload, str) else _json_dumps(payload)
        return {
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }

    def _target_prop_schema(self, description: str = "Path to DOS .EXE or live dump manifest .json") -> dict[str, Any]:
        return {"type": "string", "description": description}

    def _req_with_target(self, base_required: list[str]) -> list[str]:
        if self.default_target is None:
            return ["target", *base_required]
        return list(base_required)

    def _list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = [
            {
                "name": "dos16re_inspect",
                "description": "Inspect DOS MZ/dump structure, overlays, thunks, strings, and discovered functions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"target": self._target_prop_schema()},
                    "required": self._req_with_target([]),
                },
            },
            {
                "name": "dos16re_list_functions",
                "description": "List discovered functions, optionally filtered by overlay_id.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": self._target_prop_schema(),
                        "overlay_id": {
                            "type": ["integer", "string", "null"],
                            "description": "Optional overlay ID (integer or 'resident') to filter functions.",
                        },
                    },
                    "required": self._req_with_target([]),
                },
            },
            {
                "name": "dos16re_decompile",
                "description": "Decompile a single 16-bit function into C-like or Pascal-like source code.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": self._target_prop_schema(),
                        "func": {"type": "string", "description": "Function name, flat hex address, or SEG:OFF."},
                        "style": {
                            "type": "string",
                            "enum": ["c", "pascal"],
                            "default": "c",
                            "description": "Decompiled output style ('c' or 'pascal').",
                        },
                    },
                    "required": self._req_with_target(["func"]),
                },
            },
            {
                "name": "dos16re_who_writes",
                "description": "Find static and trace-confirmed instructions that write to DS:off or seg:off.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": self._target_prop_schema(),
                        "location": {"type": "string", "description": "Target location such as DS:3B58 or 2000:3B58."},
                        "width": {"type": "integer", "default": 1, "description": "Field width in bytes (default: 1)."},
                    },
                    "required": self._req_with_target(["location"]),
                },
            },
            {
                "name": "dos16re_reachable",
                "description": "Check if a function is reachable from an entry function across calls, thunks, and fn ptrs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": self._target_prop_schema(),
                        "function": {"type": "string", "description": "Target function name, flat address, or SEG:OFF."},
                        "from_entry": {
                            "type": "string",
                            "description": "Optional starting entry function (defaults to program entry point).",
                        },
                    },
                    "required": self._req_with_target(["function"]),
                },
            },
            {
                "name": "dos16re_gate",
                "description": "Show branch guard conditions protecting every call site of a function in data terms.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": self._target_prop_schema(),
                        "function": {"type": "string", "description": "Target function name, flat address, or SEG:OFF."},
                    },
                    "required": self._req_with_target(["function"]),
                },
            },
            {
                "name": "dos16re_strings",
                "description": "List discovered LSTRING and ASCII strings, optionally with display sites and guards.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": self._target_prop_schema(),
                        "filter": {"type": "string", "description": "Optional case-insensitive substring filter."},
                        "show_sites": {
                            "type": "boolean",
                            "default": True,
                            "description": "Include call/display sites and branch conditions.",
                        },
                    },
                    "required": self._req_with_target([]),
                },
            },
            {
                "name": "dos16re_coverage",
                "description": "Compute overlay residency and dynamic function execution coverage.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"target": self._target_prop_schema()},
                    "required": self._req_with_target([]),
                },
            },
        ]

        if _module_available("dos16re.query.symbolic"):
            tools.append(
                {
                    "name": "dos16re_solve_path",
                    "description": "Symbolically solve input conditions reaching a goal function or location.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target": self._target_prop_schema(),
                            "goal": {"type": "string", "description": "Goal function name, address, or predicate."},
                            "from_entry": {"type": "string", "description": "Optional starting entry function."},
                            "max_paths": {"type": "integer", "default": 64},
                        },
                        "required": self._req_with_target(["goal"]),
                    },
                }
            )
            tools.append(
                {
                    "name": "dos16re_extract_rules",
                    "description": "Extract symbolic business rules and path constraints for a function.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target": self._target_prop_schema(),
                            "func": {"type": "string", "description": "Target function name, flat addr, or SEG:OFF."},
                            "max_paths": {"type": "integer", "default": 64},
                        },
                        "required": self._req_with_target(["func"]),
                    },
                }
            )

        if _module_available("dos16re.decompile.type_recovery"):
            tools.append(
                {
                    "name": "dos16re_recover_types",
                    "description": "Infer recovered C struct/field/scalar types across functions and DGROUP.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"target": self._target_prop_schema()},
                        "required": self._req_with_target([]),
                    },
                }
            )

        if _module_available("dos16re.query.binary_diff"):
            tools.append(
                {
                    "name": "dos16re_diff_binaries",
                    "description": "Diff two DOS 16-bit executables or manifests across functions, overlays, and data.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target_a": self._target_prop_schema("First DOS .EXE or manifest .json"),
                            "target_b": self._target_prop_schema("Second DOS .EXE or manifest .json"),
                        },
                        "required": ["target_a", "target_b"],
                    },
                }
            )

        return tools

    def _build_inspect_payload(self, target: str) -> dict[str, Any]:
        image, program, xref_db, functions, enrichment, _ = self.cache.get(target)
        return {
            "source": image.source_path,
            "source_kind": image.source_kind,
            "target_kind": image.target_kind,
            "target_detection": image.metadata.get("target_detection"),
            "pcode_segments": image.metadata.get("pcode_segments", []),
            "packer_detected": image.packer_detected,
            "packer_status": image.packer_status,
            "packer_advice": image.metadata.get("packer_advice"),
            "unpacked": image.unpacked,
            "mz_header": image.mz_header.to_dict() if image.mz_header else None,
            "entry_point": image.entry_point.to_dict(),
            "flatten": program.summary(),
            "xrefs_summary": xref_db.summary(),
            "enrichment": enrichment.to_dict() if enrichment else None,
            "functions": [functions[a].to_dict() for a in sorted(functions.keys())],
            "strings": [s.to_dict() for s in xref_db.strings.values()],
        }

    def _call_tool(self, name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        args = dict(arguments or {})
        try:
            if name == "dos16re_inspect":
                target = self._resolve_target(args)
                return self._tool_result(self._build_inspect_payload(target))

            if name == "dos16re_list_functions":
                target = self._resolve_target(args)
                image, _program, _xref_db, functions, _enrichment, _matcher = self.cache.get(target)
                raw_ovl = args.get("overlay_id")
                if raw_ovl is None:
                    selected = [functions[a] for a in sorted(functions.keys())]
                elif isinstance(raw_ovl, str) and raw_ovl.strip().lower() == "resident":
                    selected = [functions[a] for a in sorted(functions.keys()) if functions[a].overlay_id is None]
                else:
                    try:
                        ovl_id = int(raw_ovl)
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"Invalid overlay_id: {raw_ovl!r}") from exc
                    selected = [functions[a] for a in sorted(functions.keys()) if functions[a].overlay_id == ovl_id]
                return self._tool_result(
                    {
                        "source": image.source_path,
                        "count": len(selected),
                        "functions": [f.to_dict() for f in selected],
                    }
                )

            if name == "dos16re_decompile":
                target = self._resolve_target(args)
                func_sel = args.get("func")
                if not func_sel or not str(func_sel).strip():
                    raise ValueError("Missing required parameter 'func'")
                style = str(args.get("style") or "c").strip().lower()
                if style not in ("c", "pascal"):
                    raise ValueError(f"Unsupported decompile style {style!r}; expected 'c' or 'pascal'")
                image, program, xref_db, functions, _enrichment, matcher = self.cache.get(target)
                if image.metadata.get("stop_decompilation"):
                    return self._tool_result(
                        {
                            "stopped": True,
                            "target_kind": image.target_kind,
                            "reason": image.metadata.get("stop_reason", "Unsupported non-x86 VM/p-code target"),
                            "code": None,
                        }
                    )
                fn = _resolve_func_selector(str(func_sel), functions, program)
                if fn is None:
                    raise ValueError(f"Function {func_sel!r} not found")
                df = decompile_function(program, xref_db, functions, fn, style=style, sig_matcher=matcher)
                code = df.pascal_code if style == "pascal" and df.pascal_code else df.c_code
                return self._tool_result(
                    {
                        "function": fn.to_dict(),
                        "style": style,
                        "code": code,
                        "rounding_idioms": df.ir.extra_metadata.get("rounding_idioms", []),
                    }
                )

            if name == "dos16re_who_writes":
                target = self._resolve_target(args)
                location = args.get("location")
                if not location or not str(location).strip():
                    raise ValueError("Missing required parameter 'location'")
                raw_w = args.get("width")
                width = 1 if raw_w is None else int(raw_w)
                if width < 1:
                    raise ValueError(f"Invalid width {width}; must be >= 1")
                _image, program, xref_db, functions, _enrichment, _matcher = self.cache.get(target)
                res = query_who_writes(program, xref_db, functions, str(location), width=width)
                return self._tool_result(res)

            if name == "dos16re_reachable":
                target = self._resolve_target(args)
                func_sel = args.get("function")
                if not func_sel or not str(func_sel).strip():
                    raise ValueError("Missing required parameter 'function'")
                _image, program, xref_db, functions, _enrichment, _matcher = self.cache.get(target)
                tgt_fn = _resolve_func_selector(str(func_sel), functions, program)
                if tgt_fn is None:
                    raise ValueError(f"Target function {func_sel!r} not found")
                from_entry = args.get("from_entry")
                if from_entry is not None and str(from_entry).strip():
                    from_fn = _resolve_func_selector(str(from_entry), functions, program)
                    if from_fn is None:
                        raise ValueError(f"Entry function {from_entry!r} not found")
                else:
                    ep_flat = program.overlay_flat_addr(None, program.image.entry_point.offset)
                    from_fn = functions.get(ep_flat) if ep_flat is not None else None
                    if from_fn is None and functions:
                        from_fn = functions[min(functions.keys())]
                    if from_fn is None:
                        raise ValueError("Could not determine entry function; pass 'from_entry'")
                res = query_reachable(program, xref_db, functions, tgt_fn.flat_addr, from_fn.flat_addr)
                return self._tool_result(res)

            if name == "dos16re_gate":
                target = self._resolve_target(args)
                func_sel = args.get("function")
                if not func_sel or not str(func_sel).strip():
                    raise ValueError("Missing required parameter 'function'")
                _image, program, xref_db, functions, _enrichment, matcher = self.cache.get(target)
                tgt_fn = _resolve_func_selector(str(func_sel), functions, program)
                if tgt_fn is None:
                    raise ValueError(f"Function {func_sel!r} not found")
                res = query_gate(program, xref_db, functions, tgt_fn.flat_addr, sig_matcher=matcher)
                return self._tool_result(res)

            if name == "dos16re_strings":
                target = self._resolve_target(args)
                substr = args.get("filter")
                substr_s = str(substr) if substr is not None and str(substr) != "" else None
                raw_ss = args.get("show_sites")
                show_sites = True if raw_ss is None else bool(raw_ss)
                _image, program, xref_db, functions, _enrichment, matcher = self.cache.get(target)
                if show_sites:
                    res = query_strings_with_sites(
                        program,
                        xref_db,
                        functions,
                        substring=substr_s,
                        sig_matcher=matcher,
                    )
                else:
                    items = []
                    for _s_addr, s in sorted(xref_db.strings.items()):
                        if substr_s and substr_s.lower() not in s.value.lower():
                            continue
                        items.append({"string": s.to_dict(), "site_count": 0, "sites": []})
                    res = {"string_count": len(items), "strings": items}
                return self._tool_result(res)

            if name == "dos16re_coverage":
                target = self._resolve_target(args)
                _image, program, _xref_db, functions, _enrichment, _matcher = self.cache.get(target)
                cov = compute_re_coverage(program, functions)
                return self._tool_result(cov)

            if name == "dos16re_solve_path":
                if not _module_available("dos16re.query.symbolic"):
                    raise RuntimeError("Peer module dos16re.query.symbolic is not available")
                target = self._resolve_target(args)
                goal = args.get("goal")
                if not goal or not str(goal).strip():
                    raise ValueError("Missing required parameter 'goal'")
                raw_mp = args.get("max_paths")
                max_paths = 64 if raw_mp is None else int(raw_mp)
                image, program, xref_db, functions, enrichment, matcher = self.cache.get(target)
                goal_fn = _resolve_func_selector(str(goal), functions, program)
                from_entry = args.get("from_entry")
                from_fn = _resolve_func_selector(str(from_entry), functions, program) if from_entry else None
                res = _call_peer_module(
                    "dos16re.query.symbolic",
                    ("solve_path_to_target", "solve_path", "query_solve_path", "solve_path_to_goal", "find_paths_to_goal"),
                    {
                        "image": image,
                        "program": program,
                        "xref_db": xref_db,
                        "xrefs": xref_db,
                        "functions": functions,
                        "enrichment": enrichment,
                        "sig_matcher": matcher,
                        "matcher": matcher,
                        "goal": str(goal),
                        "target_selector": str(goal),
                        "goal_func": goal_fn,
                        "goal_addr": goal_fn.flat_addr if goal_fn else None,
                        "from_entry": from_fn.name if from_fn else from_entry,
                        "entry_selector": str(from_entry) if from_entry else None,
                        "from_func": from_fn,
                        "from_addr": from_fn.flat_addr if from_fn else None,
                        "max_paths": max_paths,
                        "target": target,
                    },
                )
                return self._tool_result(res)

            if name == "dos16re_extract_rules":
                if not _module_available("dos16re.query.symbolic"):
                    raise RuntimeError("Peer module dos16re.query.symbolic is not available")
                target = self._resolve_target(args)
                func_sel = args.get("func")
                if not func_sel or not str(func_sel).strip():
                    raise ValueError("Missing required parameter 'func'")
                raw_mp = args.get("max_paths")
                max_paths = 64 if raw_mp is None else int(raw_mp)
                image, program, xref_db, functions, enrichment, matcher = self.cache.get(target)
                fn = _resolve_func_selector(str(func_sel), functions, program)
                if fn is None:
                    raise ValueError(f"Function {func_sel!r} not found")
                df = decompile_function(program, xref_db, functions, fn, sig_matcher=matcher)
                res = _call_peer_module(
                    "dos16re.query.symbolic",
                    ("extract_decision_table", "extract_rules", "extract_business_rules", "query_extract_rules", "extract_function_rules"),
                    {
                        "image": image,
                        "program": program,
                        "xref_db": xref_db,
                        "xrefs": xref_db,
                        "functions": functions,
                        "enrichment": enrichment,
                        "sig_matcher": matcher,
                        "matcher": matcher,
                        "func": fn,
                        "function": fn,
                        "func_info": fn,
                        "func_selector": str(func_sel),
                        "func_addr": fn.flat_addr,
                        "ir_func": df.ir,
                        "ir": df.ir,
                        "max_paths": max_paths,
                        "target": target,
                    },
                )
                return self._tool_result(res)

            if name == "dos16re_recover_types":
                if not _module_available("dos16re.decompile.type_recovery"):
                    raise RuntimeError("Peer module dos16re.decompile.type_recovery is not available")
                target = self._resolve_target(args)
                image, program, xref_db, functions, enrichment, matcher = self.cache.get(target)
                res = _call_peer_module(
                    "dos16re.decompile.type_recovery",
                    ("recover_types", "recover_program_types", "infer_types", "infer_program_types", "analyze_types", "analyze_program_types"),
                    {
                        "image": image,
                        "program": program,
                        "xref_db": xref_db,
                        "xrefs": xref_db,
                        "functions": functions,
                        "enrichment": enrichment,
                        "sig_matcher": matcher,
                        "matcher": matcher,
                        "target": target,
                    },
                )
                return self._tool_result(res)

            if name == "dos16re_diff_binaries":
                if not _module_available("dos16re.query.binary_diff"):
                    raise RuntimeError("Peer module dos16re.query.binary_diff is not available")
                target_a = args.get("target_a")
                target_b = args.get("target_b")
                if not target_a or not str(target_a).strip():
                    raise ValueError("Missing required parameter 'target_a'")
                if not target_b or not str(target_b).strip():
                    raise ValueError("Missing required parameter 'target_b'")
                img_a, prog_a, xr_a, fns_a, enr_a, mat_a = self.cache.get(str(target_a))
                img_b, prog_b, xr_b, fns_b, enr_b, mat_b = self.cache.get(str(target_b))
                res = _call_peer_module(
                    "dos16re.query.binary_diff",
                    ("diff_binaries", "diff_programs", "compare_binaries", "query_diff_binaries"),
                    {
                        "target_a": str(target_a),
                        "target_b": str(target_b),
                        "image_a": img_a,
                        "image_b": img_b,
                        "program_a": prog_a,
                        "program_b": prog_b,
                        "prog_a": prog_a,
                        "prog_b": prog_b,
                        "xref_db_a": xr_a,
                        "xref_db_b": xr_b,
                        "xrefs_a": xr_a,
                        "xrefs_b": xr_b,
                        "functions_a": fns_a,
                        "functions_b": fns_b,
                        "funcs_a": fns_a,
                        "funcs_b": fns_b,
                        "enrichment_a": enr_a,
                        "enrichment_b": enr_b,
                        "matcher_a": mat_a,
                        "matcher_b": mat_b,
                    },
                )
                return self._tool_result(res)

            return self._tool_result(f"Unknown tool: {name}", is_error=True)
        except Exception as exc:
            return self._tool_result(f"{type(exc).__name__}: {exc}", is_error=True)

    def _list_resources(self) -> list[dict[str, Any]]:
        if not self.default_target:
            return []
        return [
            {
                "uri": "dos16re://target/summary",
                "name": "Target Inspection Summary",
                "description": "Binary metadata, flattened memory regions, thunks, and XREF summary.",
                "mimeType": "application/json",
            },
            {
                "uri": "dos16re://target/functions",
                "name": "Discovered Functions",
                "description": "All discovered 16-bit functions with ABI and provenance metadata.",
                "mimeType": "application/json",
            },
            {
                "uri": "dos16re://target/strings",
                "name": "Discovered Strings",
                "description": "Pascal LSTRING and C strings with display sites.",
                "mimeType": "application/json",
            },
            {
                "uri": "dos16re://target/coverage",
                "name": "RE Coverage Report",
                "description": "Overlay residency and dynamic execution coverage.",
                "mimeType": "application/json",
            },
        ]

    def _read_resource(self, uri: str) -> dict[str, Any]:
        parsed = urlparse(uri)
        qs = parse_qs(parsed.query)
        target_arg = qs.get("target", [None])[0]
        target = self._resolve_target({"target": target_arg} if target_arg else {})

        if parsed.scheme != "dos16re":
            raise KeyError(f"Unsupported resource URI: {uri}")

        route = f"{parsed.netloc}{parsed.path}"
        if route == "target/summary":
            payload = self._build_inspect_payload(target)
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": _json_dumps(payload)}]}

        image, program, xref_db, functions, _enrichment, matcher = self.cache.get(target)
        if route == "target/functions":
            payload = {
                "source": image.source_path,
                "functions": [functions[a].to_dict() for a in sorted(functions.keys())],
            }
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": _json_dumps(payload)}]}

        if route == "target/strings":
            payload = query_strings_with_sites(program, xref_db, functions, sig_matcher=matcher)
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": _json_dumps(payload)}]}

        if route == "target/coverage":
            payload = compute_re_coverage(program, functions)
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": _json_dumps(payload)}]}

        if parsed.netloc == "function" and parsed.path.strip("/"):
            selector = unquote(parsed.path.strip("/"))
            fn = _resolve_func_selector(selector, functions, program)
            if fn is None:
                raise KeyError(f"Function resource not found: {selector}")
            df = decompile_function(program, xref_db, functions, fn, style="c", sig_matcher=matcher)
            return {"contents": [{"uri": uri, "mimeType": "text/x-c", "text": df.c_code}]}

        raise KeyError(f"Unknown resource URI: {uri}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")

        if method == "notifications/initialized":
            return None
        if isinstance(method, str) and method.startswith("notifications/") and "id" not in msg:
            return None

        if not isinstance(method, str) or not method:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: missing method"},
            }

        if params is not None and not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        params_dict: dict[str, Any] = params or {}

        with self._effective_no_emu():
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                        },
                        "serverInfo": dict(SERVER_INFO),
                    },
                }

            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}

            if method == "resources/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"resources": self._list_resources()},
                }

            if method == "resources/read":
                uri = params_dict.get("uri")
                if not isinstance(uri, str) or not uri:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid params: 'uri' is required"},
                    }
                try:
                    res = self._read_resource(uri)
                    return {"jsonrpc": "2.0", "id": req_id, "result": res}
                except (KeyError, ValueError, FileNotFoundError) as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32002, "message": str(exc)},
                    }

            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": self._list_tools()},
                }

            if method == "tools/call":
                tool_name = params_dict.get("name")
                if not isinstance(tool_name, str) or not tool_name:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": self._tool_result("Missing required parameter 'name'", is_error=True),
                    }
                tool_args = params_dict.get("arguments")
                if tool_args is not None and not isinstance(tool_args, dict):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": self._tool_result("Tool 'arguments' must be a JSON object", is_error=True),
                    }
                res = self._call_tool(tool_name, tool_args)
                return {"jsonrpc": "2.0", "id": req_id, "result": res}

            if "id" not in msg:
                return None

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }


def _read_line(stream: Any) -> tuple[str | None, bool]:
    """Read one line from binary or text stream, returning (decoded_text_or_None_on_eof, is_binary)."""
    raw = stream.readline()
    if raw == b"" or raw == "":
        return None, isinstance(raw, (bytes, bytearray))
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("utf-8", errors="replace"), True
    return str(raw), False


def _read_exact(stream: Any, n_bytes: int, is_binary: bool) -> str:
    if n_bytes <= 0:
        return ""
    if is_binary:
        chunks: list[bytes] = []
        remaining = n_bytes
        while remaining > 0:
            chunk = stream.read(remaining)
            if not chunk:
                break
            if isinstance(chunk, str):
                b = chunk.encode("utf-8")
                chunks.append(b)
                remaining -= len(b)
            else:
                chunks.append(bytes(chunk))
                remaining -= len(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    data = stream.read(n_bytes)
    return str(data) if data else ""


def _write_framed(stream: Any, payload_obj: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "lsp":
        frame = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded
    else:
        frame = encoded + b"\n"

    if isinstance(stream, io.TextIOBase):
        stream.write(frame.decode("utf-8"))
    else:
        try:
            stream.write(frame)
        except TypeError:
            stream.write(frame.decode("utf-8"))
    stream.flush()


def run_mcp_stdio_server(
    default_target: str | None = None,
    no_emu: bool = False,
    stdin: Any = None,
    stdout: Any = None,
) -> int:
    """Run the MCP JSON-RPC 2.0 server over stdio with newline-delimited and Content-Length framing."""
    in_stream = stdin if stdin is not None else getattr(sys.stdin, "buffer", sys.stdin)
    out_stream = stdout if stdout is not None else getattr(sys.stdout, "buffer", sys.stdout)
    server = Dos16McpServer(default_target=default_target, no_emu=no_emu)

    while True:
        line, is_binary = _read_line(in_stream)
        if line is None:
            break
        stripped = line.strip()
        if not stripped:
            continue

        framing = "jsonl"
        body_text = stripped

        if not stripped.startswith(("{", "[")) and ":" in stripped:
            # LSP-style header framing (Content-Length: N\r\n\r\n)
            framing = "lsp"
            headers: dict[str, str] = {}
            cur_line: str | None = line
            while cur_line is not None and cur_line.strip():
                if ":" in cur_line:
                    k, v = cur_line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
                cur_line, _ = _read_line(in_stream)
            cl_raw = headers.get("content-length")
            if cl_raw is None:
                _write_framed(
                    out_stream,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error: missing Content-Length header"},
                    },
                    framing,
                )
                continue
            try:
                content_length = int(cl_raw)
            except ValueError:
                _write_framed(
                    out_stream,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: invalid Content-Length {cl_raw!r}"},
                    },
                    framing,
                )
                continue
            body_text = _read_exact(in_stream, content_length, is_binary)

        try:
            msg = json.loads(body_text)
        except json.JSONDecodeError as exc:
            _write_framed(
                out_stream,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
                framing,
            )
            continue

        resp = server.handle_message(msg)
        if resp is not None:
            _write_framed(out_stream, resp, framing)

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dos16re-mcp", description="dos16re MCP JSON-RPC 2.0 server")
    parser.add_argument("--target", default=None, help="Optional default DOS .EXE or manifest .json path")
    parser.add_argument("--no-emu", action="store_true", help="Disable native emulation/disassembly wheels")
    args = parser.parse_args(argv)
    return run_mcp_stdio_server(default_target=args.target, no_emu=args.no_emu)


if __name__ == "__main__":
    raise SystemExit(main())
