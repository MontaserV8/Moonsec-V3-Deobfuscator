\
\
\
\
\
\
\
\
\
\
\
\
\
\
\
\
\
\
\


from __future__ import annotations

import json
import os
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


def unescape_lua_string(s: str) -> str:

    out: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt.isdigit():
                j = i + 1
                while j < n and j < i + 4 and s[j].isdigit():
                    j += 1
                out.append(chr(int(s[i + 1 : j]) % 256))
                i = j
            elif nxt == "n":
                out.append("\n"); i += 2
            elif nxt == "r":
                out.append("\r"); i += 2
            elif nxt == "t":
                out.append("\t"); i += 2
            elif nxt == "a":
                out.append("\a"); i += 2
            elif nxt == "b":
                out.append("\b"); i += 2
            elif nxt == "f":
                out.append("\f"); i += 2
            elif nxt == "v":
                out.append("\v"); i += 2
            elif nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(s[i + 2 : i + 4], 16)))
                    i += 4
                except ValueError:
                    out.append(nxt); i += 2
            else:
                out.append(nxt); i += 2
        else:
            out.append(ch); i += 1
    return "".join(out)


def moonsec_d(key: int, s: str) -> bytes:

    if len(s) < 16:
        return b""
    alpha = {s[i]: i for i in range(16)}
    out = bytearray()
    t = key % 256
    step = key % 256
    rest = s[16:]
    for i in range(0, len(rest) - 1, 2):
        hi = alpha.get(rest[i], 0)
        lo = alpha.get(rest[i + 1], 0)
        out.append(((hi * 16) + lo + t) % 256)
        t = (t + step) % 256
    return bytes(out)


def parse_o_descriptor(data: bytes) -> Dict[str, Any]:

    i = 0
    n = len(data)
    table: Dict[str, Any] = {}
    while i < n:
        tag = data[i]; i += 1
        if tag == 5:
            break
        if i >= n:
            break
        slen = data[i]; i += 1
        sval = data[i : i + slen].decode("latin1", errors="replace")
        i += slen
        if tag == 0:
            if i >= n:
                break
            klen = data[i]; i += 1
            kval = data[i : i + klen].decode("latin1", errors="replace")
            i += klen
            val: Any = {"kind": "global_index", "base": sval, "key": kval}
        elif tag == 1:
            val = {"kind": "raw_str", "value": sval}
        elif tag == 2:
            try:
                num: Any = int(sval, 0)
            except ValueError:
                try:
                    num = float(sval)
                except ValueError:
                    num = sval
            val = {"kind": "number", "value": num}
        elif tag == 3:
            val = {"kind": "bool", "value": sval != "\x00"}
        elif tag == 4:
            val = {"kind": "global", "name": sval}
        elif tag == 6:
            val = {"kind": "closure_wrapper", "name": sval}
        else:
            val = {"kind": f"tag_{tag}", "value": sval}
        if i + 8 > n:
            break
        key = data[i : i + 8].decode("latin1", errors="replace")
        i += 8
        table[key] = val
    return table


def extract_r_table(src: str) -> Dict[str, Any]:
    r_table: Dict[str, Any] = {}
    for m in re.finditer(r'="((?:\\\d{1,3}){12,}[^"]*)"', src):
        raw = unescape_lua_string(m.group(1)).encode("latin1")
        parsed = parse_o_descriptor(raw)
        if parsed:
            r_table.update(parsed)
    for m in re.finditer(r'\b\w+\(\w+\((\d+),"((?:\\.|[^"])+)"\)\)', src):
        key = int(m.group(1))
        bstr = unescape_lua_string(m.group(2))
        dec = moonsec_d(key, bstr)
        parsed = parse_o_descriptor(dec)
        if parsed:
            r_table.update(parsed)
    return r_table


def resolve_int_expr(expr: str, r_table: Dict[str, Any]) -> Optional[int]:
    expr = expr.strip()
    if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", expr):
        return int(expr, 0)
    m = re.fullmatch(r"\w+\.(\w+)", expr)
    if m:
        entry = r_table.get(m.group(1))
        if entry and entry.get("kind") == "number" and isinstance(entry["value"], int):
            return entry["value"]
    return None


@dataclass
class DeserializerSchema:
    bool_tag: int
    num_tag: int
    str_tag: int
    section_order: List[str]
    op_idx: int = 1
    a_idx: int = 2
    b_idx: int = 3
    c_idx: int = 4
    var_to_field: Dict[str, str] = field(default_factory=dict)
    field_to_var: Dict[str, str] = field(default_factory=dict)


@dataclass
class VmContext:
    op_var: str = ""
    inst_var: str = ""
    insts_var: str = ""
    pc_var: str = ""
    reg_var: str = ""
    env_var: str = ""
    top_var: str = ""
    unpack_var: str = ""
    pack_var: str = ""
    protos_var: str = ""
    nparams_var: str = ""
    a_var: str = ""
    b_var: str = ""
    c_var: str = ""
    op_field_var: str = ""
    closure_move_op: Optional[int] = None


def extract_schema(src: str, r_table: Dict[str, Any]) -> DeserializerSchema:
    idx = src.find("return{...},")
    if idx == -1:
        raise ValueError("Could not locate MoonSec V3 deserializer anchor ('return{...},')")
    chunk = src[idx : idx + 2200]

    m_tags = re.search(
        r"if\(\w+==([^)]+)\)then\s+\w+=\(\w+\(\)~=#\{\}\);\s*"
        r"elseif\(\w+==([^)]+)\)then.+?"
        r"elseif\(\w+==([^)]+)\)then\s+\w+=\w+\(\);",
        chunk,
    )
    if not m_tags:
        raise ValueError("Could not extract MoonSec V3 constant type tags")

    bool_tag = resolve_int_expr(m_tags.group(1), r_table)
    num_tag = resolve_int_expr(m_tags.group(2), r_table)
    str_tag = resolve_int_expr(m_tags.group(3), r_table)
    if None in (bool_tag, num_tag, str_tag):
        raise ValueError(f"Unresolved constant type tags: {m_tags.groups()}")

    after_consts = chunk[m_tags.end() :]
    end_marker = after_consts.find("return ")
    if end_marker != -1:
        after_consts = after_consts[:end_marker]

    events: List[Tuple[int, str]] = []
    m_protos = re.search(r"for \w+=[^,]+,\w+\(\)do \w+\[\w+-\(#\{", after_consts)
    if m_protos:
        events.append((m_protos.start(), "protos"))
    m_insts = re.search(r"for \w+=[^,]+,\w+\(\)do local \w+=\w+\(\);if\(\w+\(", after_consts)
    if m_insts:
        events.append((m_insts.start(), "insts"))

    m_pvar = re.search(r"local (\w+)=\{\w+,\w+,nil,\w+\};", chunk)
    pvar = m_pvar.group(1) if m_pvar else None
    m_nparams = None
    if pvar:
        for mm in re.finditer(rf"\b{re.escape(pvar)}\[([^\]]+)\]=\w+\(\);", after_consts):
            if resolve_int_expr(mm.group(1), r_table) == 3:
                m_nparams = mm
                break
    if not m_nparams:
        for mm in re.finditer(r"\b(\w+)\[([^\]]+)\]=\w+\(\);", after_consts):
            if resolve_int_expr(mm.group(2), r_table) == 3:
                m_nparams = mm
                break
    if m_nparams:
        events.append((m_nparams.start(), "nparams"))

    events.sort(key=lambda x: x[0])
    section_order = [name for _, name in events]

    vm_anchor = re.search(r"local \w+=\w+\(\w+,\"(?:\\.|[^\"]){500,}\"\)", src)
    var_to_field: Dict[str, str] = {}
    field_to_var: Dict[str, str] = {}
    if vm_anchor:
        pre = src[max(0, vm_anchor.start() - 400) : vm_anchor.start()]
        assigns = re.findall(r"local (\w+)=([^;]+);", pre)
        resolved: List[Tuple[str, int]] = []
        for var, expr in assigns[-8:]:
            val = resolve_int_expr(expr, r_table)
            if val in (1, 2, 3, 4):
                resolved.append((var, val))
        if len(resolved) >= 4:
            last4 = resolved[-4:]
            if {v for _, v in last4} == {1, 2, 3, 4}:
                idx_to_var = {v: k for k, v in last4}
                var_to_field = {
                    idx_to_var[1]: "op",
                    idx_to_var[2]: "A",
                    idx_to_var[3]: "B",
                    idx_to_var[4]: "C",
                }
                field_to_var = {v: k for k, v in var_to_field.items()}

    return DeserializerSchema(
        bool_tag=bool_tag,
        num_tag=num_tag,
        str_tag=str_tag,
        section_order=section_order,
        var_to_field=var_to_field,
        field_to_var=field_to_var,
    )


def extract_vm_context(src: str, schema: DeserializerSchema, r_table: Dict[str, Any]) -> VmContext:

    ctx = VmContext(
        op_field_var=schema.field_to_var.get("op", ""),
        a_var=schema.field_to_var.get("A", ""),
        b_var=schema.field_to_var.get("B", ""),
        c_var=schema.field_to_var.get("C", ""),
    )

    m_fn = re.search(
        r"local function \w+\((\w+),(\w+),(\w+)\)\s*local function \w+\(\.\.\.\)",
        src,
    )
    if m_fn:
        ctx.env_var = m_fn.group(3)

    m_unp = re.search(r"local (\w+)=\w+\.\w+ or \w+\.\w+;", src)
    if m_unp:
        ctx.unpack_var = m_unp.group(1)

    m_loop = re.search(
        r"while (?:true|\w+) do (?:if (\w+)<-(?:0x[0-9a-fA-F]+|\d+|\w+\.\w+) "
        r"then \1=\1\+(?:0x[0-9a-fA-F]+|\d+|\w+\.\w+) end )?(\w+)=(\w+)\[(\w+)\];(\w+)=\2\[(\w+)\];",
        src,
    )
    if m_loop:
        ctx.pc_var = m_loop.group(4)
        ctx.inst_var = m_loop.group(2)
        ctx.insts_var = m_loop.group(3)
        ctx.op_var = m_loop.group(5)
        if not ctx.op_field_var:
            ctx.op_field_var = m_loop.group(6)

        pre = src[max(0, m_loop.start() - 1600) : m_loop.start()]

        m_reg = re.search(r"else (\w+)=\w+\[\w+\+(?:1|\w+\.\w+)\];end;end;", pre)
        if m_reg:
            ctx.reg_var = m_reg.group(1)
        else:
            m_reg2 = re.search(r"(\w+)\[\w+\]=\w+\[\w+\+(?:1|\w+\.\w+)\];", pre)
            if m_reg2:
                ctx.reg_var = m_reg2.group(1)

        m_top = re.search(rf"{re.escape(ctx.pc_var)}=-?(?:\w+|\w+\.\w+);(\w+)=-(?:1|\w+\.\w+);", pre)
        if m_top:
            ctx.top_var = m_top.group(1)

        m_pack = re.search(r"(\w+)=\w+ \w+=(?:0|\w+\.\w+);", pre)
        if m_pack:
            ctx.pack_var = m_pack.group(1)

        for mm in re.finditer(r"(\w+)=\w+\(([^,]+),[^,]+,([^,]+),", pre):
            var_name, arg1_e, arg3_e = mm.group(1), mm.group(2), mm.group(3)
            if resolve_int_expr(arg1_e, r_table) == 6:
                a3v = resolve_int_expr(arg3_e, r_table)
                if a3v == 2 and not ctx.protos_var:
                    ctx.protos_var = var_name
                elif a3v == 3 and not ctx.nparams_var:
                    ctx.nparams_var = var_name
        if not ctx.nparams_var:
            m_np2 = re.search(r"for \w+=[^,]+,\w+ do if\(\w+>=(\w+)\)then", pre)
            if m_np2:
                ctx.nparams_var = m_np2.group(1)

    return ctx


def parse_bytecode(data: bytes, schema: DeserializerSchema) -> Tuple[Dict[str, Any], int]:
    pos = 0
    n = len(data)
    nil_tag = ({0, 1, 2, 3} - {schema.bool_tag, schema.num_tag, schema.str_tag}).pop()

    def u8() -> int:
        nonlocal pos
        if pos >= n:
            raise IndexError("EOF in u8")
        v = data[pos]; pos += 1; return v

    def u16() -> int:
        nonlocal pos
        if pos + 2 > n:
            raise IndexError("EOF in u16")
        v = struct.unpack_from("<H", data, pos)[0]; pos += 2; return v

    def u32() -> int:
        nonlocal pos
        if pos + 4 > n:
            raise IndexError("EOF in u32")
        v = struct.unpack_from("<I", data, pos)[0]; pos += 4; return v

    def f64() -> float:
        nonlocal pos
        if pos + 8 > n:
            raise IndexError("EOF in f64")
        v = struct.unpack_from("<d", data, pos)[0]; pos += 8; return v

    def read_str() -> str:
        nonlocal pos
        slen = u32()
        if slen > n - pos or slen > 2_000_000:
            raise ValueError(f"Invalid string length {slen}")
        s = data[pos : pos + slen]; pos += slen
        return s.decode("latin1")

    def parse_proto(depth: int = 0) -> Dict[str, Any]:
        if depth > 40:
            raise ValueError("Prototype nesting too deep")
        nconsts = u32()
        if nconsts > 100_000:
            raise ValueError(f"Invalid constant count {nconsts}")
        consts: List[Any] = []
        for _ in range(nconsts):
            t = u8()
            if t == schema.bool_tag:
                consts.append(u8() != 0)
            elif t == schema.num_tag:
                val = f64()
                consts.append(int(val) if val.is_integer() and abs(val) < 1e15 else val)
            elif t == schema.str_tag:
                consts.append(read_str())
            elif t == nil_tag:
                consts.append(None)
            else:
                raise ValueError(f"Unexpected constant tag {t}")

        protos: List[Dict[str, Any]] = []
        insts: List[Dict[str, Any]] = []
        nparams = 0

        for sec in schema.section_order:
            if sec == "protos":
                nprotos = u32()
                if nprotos > 5000:
                    raise ValueError(f"Invalid child proto count {nprotos}")
                protos = [parse_proto(depth + 1) for _ in range(nprotos)]
            elif sec == "insts":
                ninsts = u32()
                if ninsts > 500_000:
                    raise ValueError(f"Invalid instruction count {ninsts}")
                for _ in range(ninsts):
                    tag = u8()
                    if (tag & 1) == 0:
                        fmt = (tag >> 1) & 3
                        sm = (tag >> 3) & 7
                        op = u16()
                        a: Any = u16()
                        b: Any = None
                        c: Any = None
                        if fmt == 0:
                            b = u16(); c = u16()
                        elif fmt == 1:
                            b = u32()
                        elif fmt == 2:
                            b = u32() - 65536
                        elif fmt == 3:
                            b = u32() - 65536; c = u16()
                        is_const = {"A": False, "B": False, "C": False}
                        if (sm & 1) == 1 and isinstance(a, int) and 1 <= a <= len(consts):
                            a = consts[a - 1]; is_const["A"] = True
                        if (sm & 2) == 2 and isinstance(b, int) and 1 <= b <= len(consts):
                            b = consts[b - 1]; is_const["B"] = True
                        if (sm & 4) == 4 and isinstance(c, int) and 1 <= c <= len(consts):
                            c = consts[c - 1]; is_const["C"] = True
                        insts.append({
                            "op": op, "A": a, "B": b, "C": c,
                            "fmt": fmt, "sm": sm, "const": is_const,
                        })
            elif sec == "nparams":
                nparams = u8()

        return {"consts": consts, "protos": protos, "insts": insts, "nparams": nparams}

    return parse_proto(), pos


def recover_bytecode(src: str, schema: DeserializerSchema) -> Tuple[int, bytes, Dict[str, Any]]:
    m = re.search(r'local \w+=\w+\(\w+,"((?:\\.|[^"]){500,})"\)', src)
    if not m:
        raise ValueError("Could not locate MoonSec V3 bytecode string call")
    bstr = unescape_lua_string(m.group(1))
    for k in range(256):
        dec = moonsec_d(k, bstr)
        if len(dec) < 10:
            continue
        nc = struct.unpack_from("<I", dec, 0)[0]
        if nc > 100_000:
            continue
        if nc > 0 and dec[4] not in (0, 1, 2, 3):
            continue
        try:
            proto, consumed = parse_bytecode(dec, schema)
            if consumed == len(dec):
                return k, dec, proto
        except Exception:
            continue
    raise ValueError(f"Failed to recover valid bytecode key for string len={len(bstr)}")


TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
    | (?P<str>"(?:\\.|[^"])*"|'(?:\\.|[^'])*')
    | (?P<num>0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?)
    | (?P<id>[A-Za-z_]\w*)
    | (?P<op>==|~=|<=|>=|\.\.\.|\.\.|[+\-*/%^#=<>\[\]{}(),;:.])
    """,
    re.VERBOSE,
)

LUA_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
    "then", "true", "until", "while",
}

Tok = Tuple[str, str]


def tokenize(code: str) -> List[Tok]:
    tokens: List[Tok] = []
    for m in TOKEN_RE.finditer(code):
        kind = m.lastgroup
        if kind == "ws":
            continue
        val = m.group(0)
        if kind == "id" and val in LUA_KEYWORDS:
            kind = "kw"
        tokens.append((kind, val))
    return tokens


def detokenize(tokens: List[Tok]) -> str:
    out: List[str] = []
    no_space_before = {";", ",", ".", ":", ")", "]", "}", "("}
    no_space_after = {".", ":", "(", "[", "{"}
    for i, (k, v) in enumerate(tokens):
        if i > 0:
            pk, pv = tokens[i - 1]
            if v in no_space_before or pv in no_space_after:
                if v == "(" and pk == "kw":
                    out.append(" ")
            elif pk == "op" and pv == "#":
                pass
            else:
                out.append(" ")
        out.append(v)
    return "".join(out)


def find_block_end(tokens: List[Tok], start: int) -> int:
    depth = 1
    i = start
    n = len(tokens)
    while i < n:
        k, v = tokens[i]
        if k == "kw":
            if v in ("if", "do", "function", "repeat"):
                depth += 1
            elif v in ("end", "until"):
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def split_top_if(tokens: List[Tok]) -> Optional[Tuple[List[Tok], List[Tok], List[Tok], int]]:
    if not tokens or tokens[0] != ("kw", "if"):
        return None
    i = 1
    while i < len(tokens) and tokens[i] != ("kw", "then"):
        i += 1
    if i >= len(tokens):
        return None
    cond = tokens[1:i]
    body_start = i + 1
    depth = 1
    else_pos = -1
    j = body_start
    while j < len(tokens):
        k, v = tokens[j]
        if k == "kw":
            if v in ("if", "do", "function", "repeat"):
                depth += 1
            elif v in ("end", "until"):
                depth -= 1
                if depth == 0:
                    if else_pos != -1:
                        return cond, tokens[body_start:else_pos], tokens[else_pos + 1 : j], j
                    return cond, tokens[body_start:j], [], j
            elif v == "else" and depth == 1:
                else_pos = j
            elif v == "elseif" and depth == 1:
                end_j = find_block_end(tokens, body_start)
                if end_j == -1:
                    return None
                return cond, tokens[body_start:j], [("kw", "if")] + tokens[j + 1 : end_j + 1], end_j
        j += 1
    return None


def tok_to_int(toks: List[Tok], r_table: Optional[Dict[str, Any]] = None) -> Optional[int]:
    if not toks:
        return None
    if len(toks) == 2 and toks[0] == ("op", "-") and toks[1][0] == "num":
        return -int(toks[1][1], 0)
    if (
        len(toks) == 4
        and toks[0] == ("op", "-")
        and toks[1][0] == "id"
        and toks[2] == ("op", ".")
        and toks[3][0] == "id"
        and r_table
    ):
        entry = r_table.get(toks[3][1])
        if entry and entry.get("kind") == "number" and isinstance(entry["value"], int):
            return -entry["value"]
    if len(toks) == 1 and toks[0][0] == "num":
        return int(toks[0][1], 0)
    if (
        len(toks) == 3
        and toks[0][0] == "id"
        and toks[1] == ("op", ".")
        and toks[2][0] == "id"
        and r_table
    ):
        entry = r_table.get(toks[2][1])
        if entry and entry.get("kind") == "number" and isinstance(entry["value"], int):
            return entry["value"]
    return None


def parse_var_cmp(
    cond_tokens: List[Tok],
    target_var: str,
    r_table: Optional[Dict[str, Any]] = None,
) -> Optional[Tuple[str, int]]:
    cmp_ops = {"<", "<=", ">", ">=", "==", "~="}
    cmp_idx = next((i for i, (k, v) in enumerate(cond_tokens) if k == "op" and v in cmp_ops), -1)
    if cmp_idx == -1:
        return None
    lhs = cond_tokens[:cmp_idx]
    cmp_op = cond_tokens[cmp_idx][1]
    rhs = cond_tokens[cmp_idx + 1 :]
    if lhs == [("id", target_var)]:
        rv = tok_to_int(rhs, r_table)
        if rv is not None:
            return (cmp_op, rv)
    if rhs == [("id", target_var)]:
        lv = tok_to_int(lhs, r_table)
        if lv is not None:
            flip = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "~=": "~="}
            return (flip.get(cmp_op, cmp_op), lv)
    return None


def eval_cmp(val: int, cmp_op: str, bound: int) -> bool:
    if cmp_op == "<": return val < bound
    if cmp_op == "<=": return val <= bound
    if cmp_op == ">": return val > bound
    if cmp_op == ">=": return val >= bound
    if cmp_op == "==": return val == bound
    if cmp_op == "~=": return val != bound
    return False


def narrow_range(lo: int, hi: int, cmp_op: str, val: int) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    if cmp_op == "<": return (lo, min(hi, val - 1)), (max(lo, val), hi)
    if cmp_op == "<=": return (lo, min(hi, val)), (max(lo, val + 1), hi)
    if cmp_op == ">": return (max(lo, val + 1), hi), (lo, min(hi, val))
    if cmp_op == ">=": return (max(lo, val), hi), (lo, min(hi, val - 1))
    if cmp_op == "==": return ((val, val) if lo <= val <= hi else (1, 0)), (lo, hi)
    if cmp_op == "~=": return (lo, hi), ((val, val) if lo <= val <= hi else (1, 0))
    return (lo, hi), (lo, hi)


def strip_trailing_break_semi(toks: List[Tok]) -> List[Tok]:
    out = list(toks)
    while out and (out[-1] == ("op", ";") or out[-1] == ("kw", "break")):
        out.pop()
    while out and out[0] == ("op", ";"):
        out.pop(0)
    return out


def eval_state_tree(toks: List[Tok], state_var: str, state_val: int, r_table: Optional[Dict[str, Any]], depth: int = 0) -> List[Tok]:
    if depth > 40:
        return toks
    toks = strip_trailing_break_semi(toks)
    if not toks:
        return []
    if toks[0] == ("kw", "repeat"):
        u_pos = find_block_end(toks, 1)
        if u_pos != -1:
            return eval_state_tree(toks[1:u_pos], state_var, state_val, r_table, depth + 1)
    if toks[0] == ("kw", "for") and len(toks) > 6 and toks[2] == ("op", "="):
        do_pos = next((i for i, t in enumerate(toks) if t == ("kw", "do")), -1)
        if do_pos != -1:
            end_pos = find_block_end(toks, do_pos + 1)
            inner = toks[do_pos + 1 : end_pos] if end_pos != -1 else []
            if inner and any(t == ("id", state_var) for t in inner[:8]):
                return eval_state_tree(inner, state_var, state_val, r_table, depth + 1)

    sp = split_top_if(toks)
    if sp:
        cond, t_body, e_body, end_idx = sp
        parsed = parse_var_cmp(cond, state_var, r_table)
        if parsed is not None:
            cmp_op, bound = parsed
            chosen = t_body if eval_cmp(state_val, cmp_op, bound) else e_body
            ct = list(chosen)
            while ct and ct[-1] == ("op", ";"):
                ct.pop()
            if ct and ct[-1] == ("kw", "break"):
                return eval_state_tree(chosen, state_var, state_val, r_table, depth + 1)
            rest = strip_trailing_break_semi(toks[end_idx + 1 :])
            return eval_state_tree(chosen, state_var, state_val, r_table, depth + 1) + rest
    return toks


def unwrap_leaf_guard(toks: List[Tok], op_var: str, op_val: int, r_table: Optional[Dict[str, Any]], depth: int = 0) -> List[Tok]:
\

    if depth > 25:
        return toks
    toks = strip_trailing_break_semi(toks)
    if not toks:
        return []

    if toks[0] == ("kw", "repeat"):
        u_pos = find_block_end(toks, 1)
        if u_pos != -1:
            inner = toks[1:u_pos]
            sp = split_top_if(inner)
            if sp:
                cond, t_body, e_body, end_idx = sp
                parsed = parse_var_cmp(cond, op_var, r_table)
                if parsed is not None:
                    cmp_op, bound = parsed
                    if eval_cmp(op_val, cmp_op, bound):
                        return unwrap_leaf_guard(t_body, op_var, op_val, r_table, depth + 1)
                    rem = e_body if e_body else inner[end_idx + 1 :]
                    return unwrap_leaf_guard(rem, op_var, op_val, r_table, depth + 1)

    if toks[0] == ("kw", "for") and len(toks) > 6 and toks[2] == ("op", "="):
        lvar = toks[1][1]
        do_pos = next((i for i, t in enumerate(toks) if t == ("kw", "do")), -1)
        if do_pos != -1:
            hdr = toks[3:do_pos]
            comma = next((k for k, t in enumerate(hdr) if t == ("op", ",")), -1)
            lo_v = tok_to_int(hdr[:comma], r_table) if comma != -1 else None
            hi_v = tok_to_int(hdr[comma + 1 :], r_table) if comma != -1 else None
            end_pos = find_block_end(toks, do_pos + 1)
            if end_pos != -1 and end_pos == len(toks) - 1:


                if lvar == op_var and lo_v == 0 and hi_v is not None and 0 < hi_v <= 40:
                    return toks
                inner = toks[do_pos + 1 : end_pos]
                sp = split_top_if(inner)
                if sp:
                    cond, t_body, e_body, if_end = sp
                    parsed = parse_var_cmp(cond, op_var, r_table)
                    if parsed is not None:
                        cmp_op, bound = parsed
                        if eval_cmp(op_val, cmp_op, bound):
                            return unwrap_leaf_guard(t_body, op_var, op_val, r_table, depth + 1)
                        rem = e_body if e_body else inner[if_end + 1 :]
                        return unwrap_leaf_guard(rem, op_var, op_val, r_table, depth + 1)

    sp = split_top_if(toks)
    if sp:
        cond, t_body, e_body, end_idx = sp
        if end_idx == len(toks) - 1:
            parsed = parse_var_cmp(cond, op_var, r_table)
            if parsed is not None:
                cmp_op, bound = parsed
                chosen = t_body if eval_cmp(op_val, cmp_op, bound) else e_body
                return unwrap_leaf_guard(chosen, op_var, op_val, r_table, depth + 1)

    return toks


def fold_r_nums(toks: List[Tok], r_table: Optional[Dict[str, Any]]) -> List[Tok]:

    if not r_table:
        return toks
    out: List[Tok] = []
    i = 0
    n = len(toks)
    while i < n:
        if (
            i + 2 < n
            and toks[i][0] == "id"
            and toks[i + 1] == ("op", ".")
            and toks[i + 2][0] == "id"
        ):
            entry = r_table.get(toks[i + 2][1])
            if entry and entry.get("kind") == "number" and isinstance(entry.get("value"), int):
                out.append(("num", str(entry["value"])))
                i += 3
                continue
        out.append(toks[i])
        i += 1
    return out


def unroll_handler_steps(
    toks: List[Tok],
    ctx: VmContext,
    r_table: Optional[Dict[str, Any]],
) -> List[List[Tok]]:
    toks = fold_r_nums(toks, r_table)
    i = 0
    while i < len(toks):
        if toks[i] == ("kw", "local"):
            j = i + 1
            is_decl = True
            while j < len(toks) and toks[j] != ("op", ";"):
                if toks[j] == ("op", "="):
                    is_decl = False
                    break
                j += 1
            if is_decl and j < len(toks) and toks[j] == ("op", ";"):
                i = j + 1
                continue
        break
    toks = toks[i:]

    if toks and toks[0] == ("kw", "for") and len(toks) > 7 and toks[2] == ("op", "="):
        st_var = toks[1][1]
        do_pos = next((k for k, t in enumerate(toks) if t == ("kw", "do")), -1)
        if do_pos != -1:
            hdr = toks[3:do_pos]
            comma = next((k for k, t in enumerate(hdr) if t == ("op", ",")), -1)
            if comma != -1:
                lo_v = tok_to_int(hdr[:comma], r_table)
                hi_v = tok_to_int(hdr[comma + 1 :], r_table)
                end_pos = find_block_end(toks, do_pos + 1)
                if lo_v == 0 and hi_v is not None and 0 < hi_v <= 40 and end_pos != -1:
                    body = toks[do_pos + 1 : end_pos]
                    steps: List[List[Tok]] = []
                    for st in range(lo_v, hi_v + 1):
                        step_toks = eval_state_tree(body, st_var, st, r_table)
                        step_toks = strip_trailing_break_semi(step_toks)
                        if step_toks:
                            steps.append(strip_pc_advance(step_toks, ctx))
                    return steps

    return split_on_pc_advance(toks, ctx)


def strip_pc_advance(toks: List[Tok], ctx: VmContext) -> List[Tok]:
    pat = [
        ("id", ctx.pc_var), ("op", "="), ("id", ctx.pc_var), ("op", "+"), ("num", "1"), ("op", ";"),
        ("id", ctx.inst_var), ("op", "="), ("id", ctx.insts_var), ("op", "["), ("id", ctx.pc_var), ("op", "]"),
    ]
    plen = len(pat)
    t = list(toks)
    while t and t[-1] == ("op", ";"):
        t.pop()
    if len(t) >= plen and t[-plen:] == pat:
        t = t[:-plen]
    while t and t[-1] == ("op", ";"):
        t.pop()
    return t


def split_on_pc_advance(toks: List[Tok], ctx: VmContext) -> List[List[Tok]]:
    if not ctx.pc_var or not ctx.inst_var or not ctx.insts_var:
        return [strip_trailing_break_semi(toks)]
    pat = [
        ("id", ctx.pc_var), ("op", "="), ("id", ctx.pc_var), ("op", "+"), ("num", "1"), ("op", ";"),
        ("id", ctx.inst_var), ("op", "="), ("id", ctx.insts_var), ("op", "["), ("id", ctx.pc_var), ("op", "]"),
    ]
    plen = len(pat)
    steps: List[List[Tok]] = []
    cur: List[Tok] = []
    i = 0
    depth = 0
    while i < len(toks):
        if depth == 0 and i + plen <= len(toks) and toks[i : i + plen] == pat:
            s = strip_trailing_break_semi(cur)
            if s:
                steps.append(s)
            cur = []
            i += plen
            continue
        k, v = toks[i]
        if k == "kw":
            if v in ("if", "do", "function", "repeat"):
                depth += 1
            elif v in ("end", "until"):
                depth = max(0, depth - 1)
        cur.append(toks[i])
        i += 1
    s = strip_trailing_break_semi(cur)
    if s:
        steps.append(s)
    return steps if steps else [[]]


def extract_opcode_handler_tokens(
    src: str,
    used_ops: Set[int],
    ctx: VmContext,
    r_table: Optional[Dict[str, Any]] = None,
) -> Dict[int, List[Tok]]:
    if not ctx.op_var or not used_ops:
        return {}
    max_op = max(used_ops)
    m = re.search(
        r"while (?:true|\w+) do (?:if \w+<-(?:0x[0-9a-fA-F]+|\d+|\w+\.\w+) "
        r"then \w+=\w+\+(?:0x[0-9a-fA-F]+|\d+|\w+\.\w+) end )?\w+=\w+\[\w+\];\w+=\w+\[\w+\];",
        src,
    )
    if not m:
        return {}
    start = m.end()
    tokens = tokenize(src[start : min(len(src), start + 260000)])
    sp0 = split_top_if(tokens)
    if not sp0:
        return {}

    leaves: Dict[int, List[Tok]] = {}

    def walk(toks: List[Tok], lo: int, hi: int) -> None:
        if lo > hi or not toks:
            return
        sp = split_top_if(toks)
        if sp:
            cond, t_body, e_body, _ = sp
            parsed = parse_var_cmp(cond, ctx.op_var, r_table)
            if parsed is not None:
                cmp_op, bound = parsed
                if cmp_op == "==":
                    if lo <= bound <= hi and bound not in leaves:
                        leaves[bound] = unwrap_leaf_guard(t_body, ctx.op_var, bound, r_table)
                    if bound == lo:
                        walk(e_body, lo + 1, hi)
                    elif bound == hi:
                        walk(e_body, lo, hi - 1)
                    else:
                        walk(e_body, lo, hi)
                    return
                if cmp_op == "~=":
                    if lo == hi:
                        if lo not in leaves:
                            leaves[lo] = unwrap_leaf_guard(t_body, ctx.op_var, lo, r_table)
                        return

                    if lo <= bound <= hi and e_body and bound not in leaves:
                        leaves[bound] = unwrap_leaf_guard(e_body, ctx.op_var, bound, r_table)
                    if t_body and t_body[0] == ("kw", "repeat"):
                        for op in range(lo, hi + 1):
                            if op in used_ops and op not in leaves:
                                leaves[op] = unwrap_leaf_guard(t_body, ctx.op_var, op, r_table)
                        return
                    if bound == lo:
                        walk(t_body, lo + 1, hi)
                    elif bound == hi:
                        walk(t_body, lo, hi - 1)
                    else:
                        walk(t_body, lo, hi)
                    return
                (tl, th), (fl, fh) = narrow_range(lo, hi, cmp_op, bound)
                walk(t_body, tl, th)
                walk(e_body, fl, fh)
                return

        for op in range(lo, hi + 1):
            if op in used_ops and op not in leaves:
                leaves[op] = unwrap_leaf_guard(toks, ctx.op_var, op, r_table)

    walk(tokens, 0, max_op)


    ofv = re.escape(ctx.op_field_var) if ctx.op_field_var else r"\w+"
    iv = re.escape(ctx.inst_var) if ctx.inst_var else r"\w+"
    for op, toks in leaves.items():
        s = detokenize(toks)
        if "__index" in s and "__newindex" in s:
            m_mv = re.search(rf"if\s+{iv}\s*\[\s*{ofv}\s*\]\s*==\s*(\d+)", s)
            if m_mv:
                ctx.closure_move_op = int(m_mv.group(1))
                break

    return leaves


IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def fmt_lua_str(s: str) -> str:
    if all(32 <= ord(c) < 127 or c in "\n\r\t" for c in s):
        return json.dumps(s)
    try:
        u = s.encode("latin1").decode("utf-8")
        if all((ord(c) >= 32 or c in "\n\r\t") and ord(c) != 127 for c in u):
            return json.dumps(u, ensure_ascii=False)
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    escaped = "".join(
        c if 32 <= ord(c) < 127 and c not in ('"', "\\") else f"\\{ord(c)}"
        for c in s
    )
    return f'"{escaped}"'


def fmt_const(v: Any) -> str:
    if v is None:
        return "nil"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return fmt_lua_str(v)
    return repr(v)


def is_lua_ident(v: Any) -> bool:
    return isinstance(v, str) and bool(IDENT_RE.match(v)) and v not in LUA_KEYWORDS


def fmt_index(base: str, key_val: Any, key_is_const: bool) -> str:
    if key_is_const and is_lua_ident(key_val):
        return f"{base}.{key_val}"
    if key_is_const:
        return f"{base}[{fmt_const(key_val)}]"
    if key_val is None:
        return f"{base}[nil]"
    return f"{base}[R{key_val}]"


def fmt_global(key_val: Any, key_is_const: bool) -> str:
    if key_is_const and is_lua_ident(key_val):
        return str(key_val)
    if key_is_const:
        return f"_ENV[{fmt_const(key_val)}]"
    return f"_ENV[R{key_val}]"


@dataclass
class LiftedStep:
    text: str
    jump_target: Optional[int] = None
    is_closure: bool = False
    closure_idx: Optional[int] = None
    closure_nups: int = 0
    closure_reg: Optional[int] = None
    skip_next: bool = False


def classify_and_lift_step(
    step_toks: List[Tok],
    ins: Dict[str, Any],
    ctx: VmContext,
    child_names: List[str],
    pc: int,
) -> LiftedStep:
    s = detokenize(step_toks).strip()
    if ctx.pc_var and ctx.inst_var and ctx.insts_var:
        _p = re.escape(ctx.pc_var)
        _i = re.escape(ctx.inst_var)
        _is = re.escape(ctx.insts_var)
        s = re.sub(rf"\s*;?\s*{_p}\s*=\s*{_p}\s*\+\s*(?:1|\w+\.\w+)\s*;\s*{_i}\s*=\s*{_is}\s*\[\s*{_p}\s*\]\s*$", "", s).strip()
    if len(s) > 2000:
        compact = re.sub(r"\s+", " ", s)
        return LiftedStep(f"-- OP_{ins['op']}({ins['A']}, {ins['B']}, {ins['C']}) :: {compact[:90]}...")

    rv = re.escape(ctx.reg_var) if ctx.reg_var else r"\w+"
    ev = re.escape(ctx.env_var) if ctx.env_var else r"\w+"
    iv = re.escape(ctx.inst_var) if ctx.inst_var else r"\w+"
    pv = re.escape(ctx.pc_var) if ctx.pc_var else r"\w+"
    av = re.escape(ctx.a_var) if ctx.a_var else r"\w+"
    bv = re.escape(ctx.b_var) if ctx.b_var else r"\w+"
    cv = re.escape(ctx.c_var) if ctx.c_var else r"\w+"
    uv = re.escape(ctx.unpack_var) if ctx.unpack_var else r"\w+"

    A, B, C = ins["A"], ins["B"], ins["C"]
    cA, cB, cC = ins["const"]["A"], ins["const"]["B"], ins["const"]["C"]
    rA = fmt_const(A) if cA else (f"R{A}" if A is not None else "nil")
    rB = fmt_const(B) if cB else (f"R{B}" if B is not None else "nil")
    rC = fmt_const(C) if cC else (f"R{C}" if C is not None else "nil")


    if re.fullmatch(r";?\s*do return(?:\s+end)?\s*;?", s):
        return LiftedStep("return")
    if re.search(rf"do\s+return\s+{rv}\s*\[\s*\w+\s*\]\s*,\s*{rv}\s*\[\s*\w+\s*\+\s*\d+\s*\]", s) and isinstance(A, int):
        return LiftedStep(f"return R{A}, R{A + 1}")
    if re.search(rf"do\s+return\s+{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]", s):
        return LiftedStep(f"return {rA}")
    if re.search(rf"do\s+return\s+{uv}\s*\(\s*{rv}\s*,", s):
        return LiftedStep(f"return {rA}")


    if re.fullmatch(rf"{pv}\s*=\s*{iv}\s*\[\s*{bv}\s*\]", s):
        return LiftedStep(f"goto L{B}", jump_target=B if isinstance(B, int) else None)


    if (
        "__index" in s and "__newindex" in s
    ) or "setmetatable" in s or (
        ctx.protos_var and re.search(rf"{re.escape(ctx.protos_var)}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]", s)
    ) or re.search(rf"\(\s*\w+\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*,\s*nil\s*,", s):
        c_idx = B if isinstance(B, int) else None
        fname = child_names[c_idx] if c_idx is not None and 0 <= c_idx < len(child_names) else f"func_{B}"
        nups = 0
        if re.search(rf"for\s+\w+\s*=\s*1\s*,\s*{iv}\s*\[\s*{cv}\s*\]\s*do", s):
            if isinstance(C, int) and 0 <= C <= 128:
                nups = C
        return LiftedStep(
            f"{rA} = {fname}",
            is_closure=True,
            closure_idx=c_idx,
            closure_nups=nups,
            closure_reg=A if isinstance(A, int) else None,
        )


    if re.search(rf"for\s+\w+\s*=\s*{iv}\s*\[\s*{av}\s*\]\s*,\s*{iv}\s*\[\s*{bv}\s*\]\s*do\s+{rv}\s*\[\s*\w+\s*\]\s*=\s*nil", s):
        if isinstance(A, int) and isinstance(B, int) and 0 <= B - A <= 64:
            lhs = ", ".join(f"R{i}" for i in range(A, B + 1))
            return LiftedStep(f"{lhs} = nil")
        return LiftedStep(f"{rA} = nil")


    if "for " in s and ("+ 1" in s or re.search(r"\+\s*\w+\.\w+", s)) and re.search(r"\w+\.\w+\s*\(\s*\w+\s*,\s*\w+\s*\[", s):
        if isinstance(A, int) and isinstance(B, int) and 0 <= B - A <= 256:
            items = ", ".join(f"R{i}" for i in range(A + 1, B + 1))
            return LiftedStep(f"__SETLIST__({rA}, {{{items}}})")
        return LiftedStep(f"table.insert({rA}, ...)")


    if (
        "for " in s
        and "while " not in s
        and "(" not in s
        and f"{ctx.unpack_var}(" not in s
        and re.search(r"\w+\s*=\s*\w+\s*\+\s*\w+\s*-\s*1", s)
        and re.search(r"for\s+\w+\s*=\s*\w+\s*,\s*\w+\s*do", s)
    ):
        return LiftedStep(f"{rA} = ...")


    if ".." in s and "for " in s:
        if isinstance(A, int) and isinstance(B, int) and isinstance(C, int) and 0 <= C - B <= 64:
            parts = " .. ".join(f"R{i}" for i in range(B, C + 1))
            return LiftedStep(f"{rA} = {parts}")
        if isinstance(A, int) and isinstance(B, int) and 0 <= B - A <= 64:
            parts = " .. ".join(f"R{i}" for i in range(A, B + 1))
            return LiftedStep(f"{rA} = {parts}")
        return LiftedStep(f"{rA} = {rB} .. {rC}")


    if "for " in s and "= 1, #" in s:
        return LiftedStep("")


    m_testset = re.search(
        rf"(?:local\s+)?(\w+)\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]\s*;\s*"
        rf"if\s+(not\s+)?\1\s*then\s*{pv}\s*=\s*{pv}\s*\+\s*1\s*;\s*"
        rf"else\s*{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*\1\s*;\s*{pv}\s*=\s*{iv}\s*\[\s*{bv}\s*\]",
        s,
    )
    if m_testset:
        is_neg = bool(m_testset.group(2))
        cond = f"if {rC} then" if is_neg else f"if not {rC} then"
        return LiftedStep(f"{cond} {rA} = {rC}; goto L{B} end", jump_target=B if isinstance(B, int) else None)


    if len(s) < 280 and "then" in s and "else" in s and s.startswith("if"):

        m_cmp = re.search(
            rf"if\s*\(\s*({rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]|{iv}\s*\[\s*{av}\s*\])\s*"
            rf"(==|~=|<=|<|>=|>)\s*"
            rf"({rv}\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]|{iv}\s*\[\s*{cv}\s*\])\s*\)\s*"
            rf"then\s*{pv}\s*=\s*{pv}\s*\+\s*(?:1|\w+\.\w+)\s*;\s*else\s*{pv}\s*=\s*{iv}\s*\[\s*{bv}\s*\]",
            s,
        )
        if m_cmp:
            lhs_raw, op_sym, rhs_raw = m_cmp.group(1), m_cmp.group(2), m_cmp.group(3)
            lhs_e = fmt_const(A) if not lhs_raw.startswith(ctx.reg_var + " [") and not lhs_raw.startswith(ctx.reg_var + "[") else rA
            rhs_e = fmt_const(C) if not rhs_raw.startswith(ctx.reg_var + " [") and not rhs_raw.startswith(ctx.reg_var + "[") else rC
            neg = {"==": "~=", "~=": "==", "<": ">=", "<=": ">", ">": "<=", ">=": "<"}[op_sym]
            return LiftedStep(f"if {lhs_e} {neg} {rhs_e} then goto L{B} end", jump_target=B if isinstance(B, int) else None)


        m_rcmp = re.search(
            rf"if\s*\(\s*({rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]|{iv}\s*\[\s*{av}\s*\])\s*"
            rf"(==|~=|<=|<|>=|>)\s*"
            rf"({rv}\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]|{iv}\s*\[\s*{cv}\s*\])\s*\)\s*"
            rf"then\s*{pv}\s*=\s*{iv}\s*\[\s*{bv}\s*\]\s*;\s*else\s*{pv}\s*=\s*{pv}\s*\+\s*(?:1|\w+\.\w+)",
            s,
        )
        if m_rcmp:
            lhs_raw, op_sym, rhs_raw = m_rcmp.group(1), m_rcmp.group(2), m_rcmp.group(3)
            lhs_e = fmt_const(A) if not lhs_raw.startswith(ctx.reg_var + " [") and not lhs_raw.startswith(ctx.reg_var + "[") else rA
            rhs_e = fmt_const(C) if not rhs_raw.startswith(ctx.reg_var + " [") and not rhs_raw.startswith(ctx.reg_var + "[") else rC
            return LiftedStep(f"if {lhs_e} {op_sym} {rhs_e} then goto L{B} end", jump_target=B if isinstance(B, int) else None)

        if re.search(rf"if\s+{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*then\s*{pv}\s*=\s*{pv}\s*\+\s*1\s*;\s*else\s*{pv}\s*=\s*{iv}\s*\[\s*{bv}\s*\]", s):
            return LiftedStep(f"if not {rA} then goto L{B} end", jump_target=B if isinstance(B, int) else None)
        if re.search(rf"if\s+not\s+{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*then\s*{pv}\s*=\s*{pv}\s*\+\s*1\s*;\s*else\s*{pv}\s*=\s*{iv}\s*\[\s*{bv}\s*\]", s):
            return LiftedStep(f"if {rA} then goto L{B} end", jump_target=B if isinstance(B, int) else None)


    if (re.search(r"=\s*\w+\s*\+\s*2\b", s) or re.search(r"\{\s*\w+\s*\[\s*\w+\s*\]\s*\(\s*\w+\s*\[", s)) and "{" in s:
        return LiftedStep(f"__TFORLOOP__({rA}, {B})")


    if re.fullmatch(rf"{rv}\s*\(\s*{iv}\s*\[\s*{av}\s*\]\s*,\s*{iv}\s*\[\s*{bv}\s*\]\s*\)", s):
        return LiftedStep(f"{rA} = {rB}")
    if "while " in s and re.search(r">\s*-\s*(?:1|\w+\.\w+)\s+do", s):
        if ctx.env_var and re.search(rf"\b{re.escape(ctx.env_var)}\s*\[", s):
            return LiftedStep(f"{rA} = {fmt_global(B, cB)}")
        return LiftedStep(f"{rA} = {rB}")
    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*{iv}\s*\[\s*{bv}\s*\]", s):
        return LiftedStep(f"{rA} = {rB}")
    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]", s):
        return LiftedStep(f"{rA} = {rB}")


    if re.search(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*\(\s*{iv}\s*\[\s*{bv}\s*\]\s*~=\s*(?:0|\w+\.\w+)\s*\)", s):
        has_skip = bool(re.search(rf"{pv}\s*=\s*{pv}\s*\+\s*(?:1|\w+\.\w+)\s*$", s))
        return LiftedStep(
            f"{rA} = {'true' if B else 'false'}",
            jump_target=(pc + 2) if has_skip else None,
            skip_next=has_skip,
        )


    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*\{{\s*\}}", s):
        return LiftedStep(f"{rA} = {{}}")


    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*{ev}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]", s):
        return LiftedStep(f"{rA} = {fmt_global(B, cB)}")
    if re.fullmatch(rf"{ev}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]", s):
        return LiftedStep(f"{fmt_global(B, cB)} = {rA}")


    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]", s):
        return LiftedStep(f"{rA} = {fmt_index(rB, C, cC)}")
    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*\[\s*{rv}\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]\s*\]", s):
        return LiftedStep(f"{rA} = {rB}[{rC}]")
    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*=\s*{iv}\s*\[\s*{cv}\s*\]", s):
        return LiftedStep(f"{fmt_index(rA, B, cB)} = {rC}")
    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]", s):
        return LiftedStep(f"{fmt_index(rA, B, cB)} = {rC}")
    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*\[\s*{rv}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*\]\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]", s):
        return LiftedStep(f"{rA}[{rB}] = {rC}")
    if re.fullmatch(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*\[\s*{rv}\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*\]\s*=\s*{iv}\s*\[\s*{cv}\s*\]", s):
        return LiftedStep(f"{rA}[{rB}] = {rC}")


    if re.search(rf"{rv}\s*\[\s*\w+\s*\+\s*1\s*\]\s*=\s*\w+\s*;\s*{rv}\s*\[\s*\w+\s*\]\s*=\s*\w+\s*\[\s*{iv}\s*\[\s*{cv}\s*\]\s*\]", s):
        if isinstance(A, int):
            return LiftedStep(f"R{A + 1} = {rB}; R{A} = {fmt_index(rB, C, cC)}")
    if re.search(rf"{rv}\s*\[\s*\w+\s*\+\s*1\s*\]\s*=\s*\w+\s*;\s*{rv}\s*\[\s*\w+\s*\]\s*=\s*\w+\s*\[\s*{rv}\s*\[", s):
        if isinstance(A, int):
            return LiftedStep(f"R{A + 1} = {rB}; R{A} = {rB}[{rC}]")


    if re.search(rf"=\s*#\s*{rv}\s*\[", s):
        return LiftedStep(f"{rA} = #{rB}")
    if re.search(rf"=\s*-\s*{rv}\s*\[", s):
        return LiftedStep(f"{rA} = -{rB}")
    if re.search(rf"=\s*\(?\s*not\s+{rv}\s*\[", s):
        return LiftedStep(f"{rA} = not {rB}")


    for sym in ("+", "-", "*", "/", "%", "^"):
        if re.search(rf"\]\s*{re.escape(sym)}\s*{rv}\s*\[", s):
            return LiftedStep(f"{rA} = {rB} {sym} {rC}")
        if re.search(rf"\]\s*{re.escape(sym)}\s*{iv}\s*\[", s):
            return LiftedStep(f"{rA} = {rB} {sym} {rC}")
        if re.search(rf"=\s*{iv}\s*\[[^\]]+\]\s*{re.escape(sym)}\s*{rv}\s*\[", s):
            return LiftedStep(f"{rA} = {rB} {sym} {rC}")


    if "for " in s and re.search(rf"\{{\s*{rv}\s*\[\s*\w+\s*\]\s*\(\s*\)\s*\}}", s) and isinstance(A, int):
        if isinstance(B, int) and 0 <= B - A <= 16:
            lhs_list = ", ".join(f"R{i}" for i in range(A, B + 1))
            return LiftedStep(f"{lhs_list} = {rA}()")
        return LiftedStep(f"{rA} = {rA}()")

    if "for " in s and re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*\(\s*\)\s*\)", s) and isinstance(A, int):
        return LiftedStep(f"__TOP_RET__(R{A}) = {rA}()")

    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*=\s*{rv}\s*\[\s*\w+\s*\]\s*\(\s*\)", s):
        return LiftedStep(f"{rA} = {rA}()")

    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*=\s*{rv}\s*\[\s*\w+\s*\]\s*\(\s*{rv}\s*\[\s*\w+\s*\+\s*(?:1|\w+\.\w+)\s*\]\s*\)", s) and isinstance(A, int):
        return LiftedStep(f"{rA} = {rA}(R{A + 1})")

    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*=\s*{rv}\s*\[\s*\w+\s*\]\s*\(\s*{uv}\s*\(\s*{rv}\s*,\s*\w+\s*\+\s*(?:1|\w+\.\w+)\s*,\s*{iv}\s*\[\s*\w+\s*\]\s*\)\s*\)", s):
        if isinstance(A, int) and isinstance(B, int) and 0 <= B - A <= 64:
            args = ", ".join(f"R{i}" for i in range(A + 1, B + 1))
            return LiftedStep(f"{rA} = {rA}({args})")
        return LiftedStep(f"{rA} = {rA}(...)")

    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*=\s*{rv}\s*\[\s*\w+\s*\]\s*\(\s*{uv}\s*\(\s*{rv}\s*,\s*\w+\s*\+\s*(?:1|\w+\.\w+)\s*,\s*\w+\s*\)\s*\)", s) and isinstance(A, int):
        return LiftedStep(f"{rA} = {rA}(__TOP__(R{A + 1}))")

    if "for " in s and f"{ctx.unpack_var}(" in s and isinstance(A, int) and isinstance(B, int) and 0 <= B - A <= 64:
        args = ", ".join(f"R{i}" for i in range(A + 1, B + 1))
        if isinstance(C, int) and A < C <= A + 16 and re.search(rf"\{{\s*{rv}\s*\[\s*\w+\s*\]\s*\(", s):
            lhs_list = ", ".join(f"R{i}" for i in range(A, C + 1))
            return LiftedStep(f"{lhs_list} = {rA}({args})")
        return LiftedStep(f"__TOP_RET__(R{A}) = {rA}({args})")

    if "for " in s and re.search(rf"\{{\s*{rv}\s*\[\s*\w+\s*\]\s*\(\s*{rv}\s*\[\s*\w+\s*\+\s*(?:1|\w+\.\w+)\s*\]\s*\)\s*\}}", s) and isinstance(A, int):
        if isinstance(C, int) and A < C <= A + 16:
            lhs_list = ", ".join(f"R{i}" for i in range(A, C + 1))
            return LiftedStep(f"{lhs_list} = {rA}(R{A + 1})")
        return LiftedStep(f"__TOP_RET__(R{A}) = {rA}(R{A + 1})")

    if re.search(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*\(\s*\)\s*$", s):
        return LiftedStep(f"{rA}()")

    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*\(\s*{rv}\s*\[\s*\w+\s*\+\s*(?:1|\w+\.\w+)\s*\]\s*\)", s) and isinstance(A, int):
        return LiftedStep(f"{rA}(R{A + 1})")

    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*\(\s*{uv}\s*\(\s*{rv}\s*,\s*\w+\s*\+\s*(?:1|\w+\.\w+)\s*,\s*{iv}\s*\[\s*\w+\s*\]\s*\)\s*\)", s):
        if isinstance(A, int) and isinstance(B, int) and 0 <= B - A <= 64:
            args = ", ".join(f"R{i}" for i in range(A + 1, B + 1))
            return LiftedStep(f"{rA}({args})")
        return LiftedStep(f"{rA}(...)")

    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*\(\s*{uv}\s*\(\s*{rv}\s*,\s*\w+\s*\+\s*(?:1|\w+\.\w+)\s*,\s*\w+\s*\)\s*\)", s) and isinstance(A, int):
        return LiftedStep(f"{rA}(__TOP__(R{A + 1}))")

    if "for " in s and re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*\(\s*\)\s*\)", s) and isinstance(A, int):
        return LiftedStep(f"__TOP_RET__(R{A}) = {rA}()")

    if "for " in s and f"{ctx.unpack_var}(" in s and isinstance(A, int) and isinstance(B, int) and 0 <= B - A <= 64:
        args = ", ".join(f"R{i}" for i in range(A + 1, B + 1))
        return LiftedStep(f"__TOP_RET__(R{A}) = {rA}({args})")


    if re.search(rf"{rv}\s*\[\s*\w+\s*\]\s*=\s*{rv}\s*\[\s*\w+\s*\]\s*-\s*{rv}\s*\[\s*\w+\s*\+\s*2\s*\]", s):
        return LiftedStep(f"__FORPREP__({rA}, {B})", jump_target=B if isinstance(B, int) else None)
    if re.search(r"if\s*\(\s*\w+\s*>\s*(?:0|\w+\.\w+)\s*\)\s*then", s):
        return LiftedStep(f"__FORLOOP__({rA}, {B})", jump_target=B if isinstance(B, int) else None)


    m_gu = re.search(rf"{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]\s*=\s*(\w+)\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]", s)
    if m_gu:
        base_v = m_gu.group(1)
        if base_v == ctx.env_var or cB:
            return LiftedStep(f"{rA} = {fmt_global(B, cB)}")
        if base_v == ctx.reg_var:
            return LiftedStep(f"{rA} = {rB}")
        return LiftedStep(f"{rA} = __UPVAL__[{B}]")
    m_su = re.search(rf"(\w+)\s*\[\s*{iv}\s*\[\s*{bv}\s*\]\s*\]\s*=\s*{rv}\s*\[\s*{iv}\s*\[\s*{av}\s*\]\s*\]", s)
    if m_su:
        base_v = m_su.group(1)
        if base_v == ctx.env_var or cB:
            return LiftedStep(f"{fmt_global(B, cB)} = {rA}")
        if base_v == ctx.reg_var:
            return LiftedStep(f"{rB} = {rA}")
        return LiftedStep(f"__UPVAL__[{B}] = {rA}")

    compact = re.sub(r"\s+", " ", s)
    if len(compact) > 95:
        compact = compact[:92] + "..."
    return LiftedStep(f"-- OP_{ins['op']}({rA}, {rB}, {rC}) :: {compact}")


def _to_camel(s: str) -> Optional[str]:
    words = [w for w in re.split(r"[^A-Za-z0-9]+", s) if w]
    if not words:
        return None
    cand = words[0][0].lower() + words[0][1:] + "".join(w[:1].upper() + w[1:] for w in words[1:])
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", cand):
        return None
    if cand in LUA_KEYWORDS or len(cand) > 24:
        return None
    return cand


def suggest_var_name(expr: str) -> Optional[str]:

    e = expr.strip()
    m = re.fullmatch(r'game:GetService\("([A-Za-z0-9_]+)"\)', e)
    if m:
        s = m.group(1)
        return s[0].lower() + s[1:]
    m = re.fullmatch(r'Instance\.new\("([A-Za-z0-9_]+)"(?:,.*)?\)', e)
    if m:
        return _to_camel(m.group(1))

    prop_map = {
        ".LocalPlayer": "localPlayer",
        ".Players": "players",
        ".Character": "character",
        ".Humanoid": "humanoid",
        ".HumanoidRootPart": "hrp",
        ".PlayerGui": "playerGui",
        ".Backpack": "backpack",
        ".CurrentCamera": "camera",
        ".CoreGui": "coreGui",
        ".Head": "head",
        ".Torso": "torso",
        ".Position": "pos",
        ".CFrame": "cf",
        ".Velocity": "vel",
    }
    for suffix, name in prop_map.items():
        if e.endswith(suffix):
            return name

    m = re.search(r':(?:FindFirstChild|WaitForChild|FindFirstChildOfClass)\("([A-Za-z0-9_ ]+)"\)$', e)
    if m:
        nm = _to_camel(m.group(1))
        if nm:
            return nm
    if e.endswith(":GetMouse()"):
        return "mouse"
    if e.endswith(":GetChildren()"):
        return "children"
    if e.endswith(":GetDescendants()"):
        return "descendants"
    if e.endswith(":GetPlayers()"):
        return "playerList"
    if ":Connect(" in e:
        return "conn"

    for meth, nm in (
        ("CreateWindow", "window"),
        ("AddWindow", "window"),
        ("CreateTab", "tab"),
        ("AddTab", "tab"),
        ("CreateSection", "section"),
        ("AddSection", "section"),
        ("CreateButton", "button"),
        ("AddButton", "button"),
        ("CreateToggle", "toggle"),
        ("AddToggle", "toggle"),
        ("CreateSlider", "slider"),
        ("AddSlider", "slider"),
        ("CreateDropdown", "dropdown"),
        ("AddDropdown", "dropdown"),
        ("CreateLabel", "label"),
        ("AddLabel", "label"),
        ("CreateTextbox", "textbox"),
        ("AddTextbox", "textbox"),
    ):
        if f":{meth}(" in e:
            return nm

    if ":HttpGet(" in e or ":HttpGetAsync(" in e:
        return "response"
    if ":JSONDecode(" in e:
        return "decoded"
    if ":JSONEncode(" in e:
        return "encoded"
    if e.startswith("loadstring("):
        return "chunk"
    if e.startswith("tonumber("):
        return "num"
    if e.startswith("tostring("):
        return "str"
    if e.startswith("type(") or e.startswith("typeof("):
        return "valType"
    if e.startswith("string.match("):
        return "matched"
    if e.startswith("string.gsub("):
        return "replaced"
    if e.startswith("string.split("):
        return "parts"
    if e.startswith("pcall("):
        return "ok"
    if e in ("tick()", "os.clock()", "os.time()"):
        return "startTime"
    if re.fullmatch(r'"https?://[^"]+"', e):
        return "url"
    if e.startswith("Color3.fromRGB(") or e.startswith("Color3.new("):
        return "color"
    if e.startswith("Vector3.new("):
        return "vec"
    if e.startswith("CFrame.new("):
        return "cf"
    if e.startswith("UDim2.new(") or e.startswith("UDim2.fromOffset(") or e.startswith("UDim2.fromScale("):
        return "sizeOrPos"
    return None

def _split_top_args(args_str: str) -> List[str]:
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    in_str = False
    esc = False
    for ch in args_str:
        if esc:
            cur.append(ch); esc = False; continue
        if ch == "\\" and in_str:
            cur.append(ch); esc = True; continue
        if ch == '"':
            in_str = not in_str; cur.append(ch); continue
        if not in_str:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def _split_strings_linear(text: str) -> List[str]:

    out: List[str] = []
    cur: List[str] = []
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
                out.append("".join(cur))
                cur = []
        else:
            if ch == '"':
                out.append("".join(cur))
                cur = [ch]
                in_str = True
            else:
                cur.append(ch)
    out.append("".join(cur))
    return out


def _count_ident_outside_strings(text: str, ident: str) -> int:
    if ident not in text:
        return 0
    parts = _split_strings_linear(text)
    pat = re.compile(rf"\b{re.escape(ident)}\b")
    return sum(len(pat.findall(parts[i])) for i in range(0, len(parts), 2))


def _replace_ident_outside_strings(text: str, ident: str, replacement: str) -> str:
    if ident not in text:
        return text
    parts = _split_strings_linear(text)
    pat = re.compile(rf"\b{re.escape(ident)}\b")
    for i in range(0, len(parts), 2):
        parts[i] = pat.sub(lambda _: replacement, parts[i])
    return "".join(parts)


def is_safe_inline_expr(expr: str) -> bool:

    e = expr.strip()
    if len(e) > 140:
        return False
    if "\n" in e or ";" in e or "{" in e or "}" in e or "function" in e:
        return False
    if ".." in e and len(e) > 60:
        return False
    return True


def is_simple_atomic(expr: str) -> bool:
    e = expr.strip()
    if e in ("nil", "true", "false", "..."):
        return True
    if re.fullmatch(r'-?(?:\d+(?:\.\d+)?|0[xX][0-9a-fA-F]+)', e):
        return True
    if re.fullmatch(r'"(?:\\.|[^"])*"', e):
        return True
    if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]*', e):
        return True
    return False


def post_process_stmts(
    raw_stmts: List[str],
    nparams: int,
    parent_upval_map: Dict[int, str],
    child_names: Set[str],
) -> List[str]:


    stmts: List[str] = []
    i = 0
    while i < len(raw_stmts):
        st = raw_stmts[i]
        m_tr = re.fullmatch(r"__TOP_RET__\((R\d+)\) = (.+)", st)
        if m_tr:
            treg, call_expr = m_tr.group(1), m_tr.group(2)

            if i + 1 < len(raw_stmts) and f"__TOP__({treg})" in raw_stmts[i + 1]:
                nxt = raw_stmts[i + 1].replace(f"__TOP__({treg})", call_expr)
                stmts.append(nxt)
                i += 2
                continue
            stmts.append(f"{treg} = {call_expr}")
            i += 1
            continue

        st = re.sub(r"__TOP__\((R\d+)\)", r"\1", st)
        stmts.append(st)
        i += 1


    folded: List[str] = []
    i = 0
    while i < len(stmts):
        st = stmts[i]
        if re.fullmatch(r"::L\d+::", st):
            folded.append(st); i += 1; continue

        m_self = re.fullmatch(r"R(\d+) = ([^;]+); R(\d+) = \2(\.[A-Za-z_]\w*|\[.+\])", st)
        if m_self:
            r_self, obj, r_fn, acc = m_self.group(1), m_self.group(2), m_self.group(3), m_self.group(4)
            is_dot = acc.startswith(".")
            meth = acc[1:] if is_dot else acc
            j = i + 1
            arg_stmts: List[Tuple[str, str]] = []
            matched = None
            while j < len(stmts) and j - i <= 8:
                nst = stmts[j]
                if re.fullmatch(r"::L\d+::", nst) or nst.startswith("if ") or nst.startswith("goto "):
                    break
                m_c1 = re.fullmatch(rf"R{r_fn}\(R{r_self}(?:, (.+))?\)", nst)
                m_c2 = re.fullmatch(rf"(R\d+) = R{r_fn}\(R{r_self}(?:, (.+))?\)", nst)
                if m_c1 or m_c2:
                    extra = (m_c2.group(2) if m_c2 else m_c1.group(1)) or ""
                    if is_dot:
                        call_expr = f"{obj}:{meth}({extra})"
                    else:
                        call_args = f"{obj}, {extra}" if extra else obj
                        call_expr = f"{obj}{acc}({call_args})"
                    if m_c2:
                        matched = (j, f"{m_c2.group(1)} = {call_expr}")
                    elif j + 1 < len(stmts) and _count_ident_outside_strings(stmts[j + 1], f"R{r_fn}") > 0:
                        matched = (j, f"R{r_fn} = {call_expr}")
                    else:
                        matched = (j, call_expr)
                    break
                m_arg = re.fullmatch(r"(R\d+) = (.+)", nst)
                if m_arg and m_arg.group(1) not in (f"R{r_fn}", f"R{r_self}"):
                    arg_stmts.append((m_arg.group(1), m_arg.group(2)))
                    j += 1
                    continue
                break
            if matched:
                end_j, call_line = matched
                keep_args: List[str] = []
                for areg, aexpr in arg_stmts:
                    if is_safe_inline_expr(aexpr) and _count_ident_outside_strings(call_line, areg) == 1:
                        call_line = _replace_ident_outside_strings(call_line, areg, aexpr)
                    else:
                        keep_args.append(f"{areg} = {aexpr}")
                folded.extend(keep_args)
                folded.append(call_line)
                i = end_j + 1
                continue

            folded.append(f"R{r_fn} = {obj}{acc}")
            i += 1
            continue


        if "; " in st and '"' not in st and not st.startswith("if ") and not st.startswith("-- "):
            parts_sc = [p.strip() for p in st.split("; ") if p.strip()]
            folded.extend(parts_sc)
            i += 1
            continue

        folded.append(st)
        i += 1
    stmts = folded


    folded = []
    i = 0
    while i < len(stmts):
        st = stmts[i]
        m_tbl = re.fullmatch(r"(R\d+) = \{\}", st)
        if m_tbl:
            treg = m_tbl.group(1)

            fields: List[Tuple[str, str]] = []
            j = i + 1
            while j < len(stmts):
                nst = stmts[j]
                m_fld = re.fullmatch(rf"{re.escape(treg)}\.([A-Za-z_]\w*) = (.+)", nst)
                if m_fld:
                    fields.append((m_fld.group(1), m_fld.group(2)))
                    j += 1
                    continue
                break
            if fields:
                folded.append(f"{treg} = {{")
                for fk, fv in fields:
                    folded.append(f"  {fk} = {fv},")
                folded.append("}")
                i = j
                continue


            j = i + 1
            temp_assigns: Dict[str, str] = {}
            sl_items: Optional[List[str]] = None
            while j < len(stmts) and j - i <= 260:
                nst = stmts[j]
                if re.fullmatch(r"::L\d+::", nst):
                    break
                m_sl = re.fullmatch(rf"__SETLIST__\({re.escape(treg)}, \{{(.*)\}}\)", nst)
                if m_sl:
                    raw_items = [x.strip() for x in m_sl.group(1).split(",") if x.strip()]
                    sl_items = [temp_assigns.get(x, x) for x in raw_items]
                    break
                m_ta = re.fullmatch(r"(R\d+) = (.+)", nst)
                if m_ta and m_ta.group(1) != treg and is_simple_atomic(m_ta.group(2)):
                    temp_assigns[m_ta.group(1)] = m_ta.group(2)
                    j += 1
                    continue
                break
            if sl_items is not None:
                if len(sl_items) <= 5 and sum(len(x) for x in sl_items) <= 72:
                    folded.append(f"{treg} = {{{', '.join(sl_items)}}}")
                else:
                    folded.append(f"{treg} = {{")
                    for it in sl_items:
                        folded.append(f"  {it},")
                    folded.append("}")
                i = j + 1
                continue


        m_sl = re.fullmatch(r"__SETLIST__\((R\d+), \{(.*)\}\)", st)
        if m_sl:
            treg = m_sl.group(1)
            raw_items = [x.strip() for x in m_sl.group(2).split(",") if x.strip()]
            for it in raw_items:
                folded.append(f"table.insert({treg}, {it})")
            i += 1
            continue

        folded.append(st)
        i += 1
    stmts = folded


    resolved_stmts: List[str] = []
    for st in stmts:
        def repl_upv(m: re.Match) -> str:
            idx = int(m.group(1))
            if idx in parent_upval_map:
                return parent_upval_map[idx]
            return m.group(0)

        m_uw = re.fullmatch(r"__UPVAL__\[(\d+)\] = (.+)", st)
        if m_uw:
            idx = int(m_uw.group(1))
            rhs = re.sub(r"__UPVAL__\[(\d+)\]", repl_upv, m_uw.group(2))
            if idx in parent_upval_map and not is_lua_ident(parent_upval_map[idx]):
                continue
            if idx in parent_upval_map:
                resolved_stmts.append(f"{parent_upval_map[idx]} = {rhs}")
            else:
                resolved_stmts.append(f"__UPVAL__[{idx}] = {rhs}")
        else:
            resolved_stmts.append(re.sub(r"__UPVAL__\[(\d+)\]", repl_upv, st))
    stmts = resolved_stmts


    local_upv_map: Dict[str, str] = {}
    upv_reads: Set[str] = set()
    for st in stmts:
        if not re.match(r"^__UPVAL__\[\d+\] =", st):
            for um in re.finditer(r"__UPVAL__\[(\d+)\]", st):
                upv_reads.add(um.group(1))
        else:
            rhs = st.split("=", 1)[1]
            for um in re.finditer(r"__UPVAL__\[(\d+)\]", rhs):
                upv_reads.add(um.group(1))

    cleaned_upv: List[str] = []
    for st in stmts:
        m_uw = re.fullmatch(r"__UPVAL__\[(\d+)\] = (.+)", st)
        if m_uw:
            k, rhs = m_uw.group(1), m_uw.group(2)
            if k not in upv_reads:
                continue
            local_upv_map[k] = rhs
            continue

        m_cap = re.fullmatch(r"((?:captured|local)_\d+) = (R\d+)", st)
        if m_cap:
            cvar, rhs = m_cap.group(1), m_cap.group(2)
            local_upv_map[cvar] = rhs
            continue
        def repl_lu(m: re.Match) -> str:
            k = m.group(1)
            if k in local_upv_map:
                return local_upv_map[k]
            return f"upv{int(k) + 1}"
        st2 = re.sub(r"__UPVAL__\[(\d+)\]", repl_lu, st)
        for ck, cv in local_upv_map.items():
            if ck.startswith("captured_") or ck.startswith("local_"):
                st2 = _replace_ident_outside_strings(st2, ck, cv)
        cleaned_upv.append(st2)
    stmts = cleaned_upv


    junk_substrings = (
        "MoonSec_StringsHiddenAttr",
        "This file was protected with MoonSec V3",
    )
    filtered: List[str] = []
    skip_indices: Set[int] = set()

    head_text = "\n".join(stmts[:10])
    if any(js in head_text for js in junk_substrings) or any(
        re.fullmatch(r"R0 = _[A-Za-z0-9]{8,}", x) for x in stmts[:6]
    ):
        ret_idx = next((k for k in range(min(10, len(stmts))) if stmts[k] == "return"), -1)
        if ret_idx != -1:
            for k in range(ret_idx + 1):
                if re.fullmatch(r"::L\d+::", stmts[k]):
                    continue
                skip_indices.add(k)
        else:
            for k in range(min(6, len(stmts))):
                if stmts[k] == "R0 = true" or re.fullmatch(r"R0 = _[A-Za-z0-9]{8,}", stmts[k]):
                    skip_indices.add(k)
    if not skip_indices and len(stmts) >= 2 and stmts[0] == "R0 = true" and stmts[1] == "return":
        skip_indices.add(0)
        skip_indices.add(1)
    for i, st in enumerate(stmts):
        if i in skip_indices:
            continue
        if any(js in st for js in junk_substrings):
            continue

        if re.fullmatch(r"if (R\d+) (==|~=) \1 then goto L\d+ end", st):
            continue

        if re.fullmatch(r"(R\d+) = \1", st):
            continue
        filtered.append(st)
    stmts = filtered


    for _ in range(6):
        out: List[str] = []
        i = 0
        changed = False
        while i < len(stmts):
            st = stmts[i]

            m_a = re.fullmatch(r"(R\d+) = (.+)", st)
            if m_a and i + 1 < len(stmts) and is_safe_inline_expr(m_a.group(2)):
                reg, expr = m_a.group(1), m_a.group(2)
                nxt = stmts[i + 1]

                if re.fullmatch(rf"{reg} = {reg}\.[A-Za-z_]\w*", nxt):
                    stmts[i + 1] = f"{reg} = {expr}{nxt[len(reg) + 3 + len(reg):]}"
                    changed = True; i += 1; continue

                if re.fullmatch(rf"{reg} = {reg}:[A-Za-z_]\w*\(.*\)", nxt):
                    stmts[i + 1] = f"{reg} = {expr}{nxt[len(reg) + 3 + len(reg):]}"
                    changed = True; i += 1; continue

                if nxt == f"{reg} = {reg}()":
                    stmts[i + 1] = f"{reg} = {expr}()"
                    changed = True; i += 1; continue

                if nxt == f"{reg}()" and not is_simple_atomic(expr) or (nxt == f"{reg}()" and ("." in expr or ":" in expr)):
                    stmts[i + 1] = f"{expr}()"
                    changed = True; i += 1; continue

                m_call = re.fullmatch(rf"({reg})(\(.*\))", nxt)
                if m_call and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", expr) and not re.fullmatch(r"R\d+", expr):
                    if not re.match(rf"^{reg}\b", expr):
                        stmts[i + 1] = f"{expr}{m_call.group(2)}"
                        changed = True; i += 1; continue

                m_rcall = re.fullmatch(rf"(R\d+) = {reg}(\(.*\))", nxt)
                if m_rcall and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", expr) and not re.fullmatch(r"R\d+", expr):
                    stmts[i + 1] = f"{m_rcall.group(1)} = {expr}{m_rcall.group(2)}"
                    changed = True; i += 1; continue

                m_mrcall = re.fullmatch(rf"(R\d+(?:, R\d+)+) = {reg}(\(.*\))", nxt)
                if m_mrcall and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", expr) and not re.fullmatch(r"R\d+", expr):
                    stmts[i + 1] = f"{m_mrcall.group(1)} = {expr}{m_mrcall.group(2)}"
                    changed = True; i += 1; continue

                m_mrov = re.fullmatch(r"(R\d+(?:, R\d+)+) = ([A-Za-z_][A-Za-z0-9_.:]*)\((.*)\)", nxt)
                if m_mrov and is_safe_inline_expr(expr) and expr not in child_names:
                    lhs_regs = {x.strip() for x in m_mrov.group(1).split(",")}
                    rhs_only = nxt.split(" = ", 1)[1]
                    if reg in lhs_regs and _count_ident_outside_strings(rhs_only, reg) == 1:
                        lhs_part = m_mrov.group(1)
                        stmts[i + 1] = f"{lhs_part} = {_replace_ident_outside_strings(rhs_only, reg, expr)}"
                        changed = True; i += 1; continue

                m_mruse = re.fullmatch(r"(R\d+(?:, R\d+)+) = [A-Za-z_][A-Za-z0-9_.:]*\(.*\)", nxt)
                if m_mruse and is_safe_inline_expr(expr) and expr not in child_names and _count_ident_outside_strings(nxt, reg) == 1:
                    rhs_only = nxt.split(" = ", 1)[1]
                    if _count_ident_outside_strings(rhs_only, reg) == 1:
                        used_after = False
                        for k in range(i + 2, min(len(stmts), i + 12)):
                            if re.fullmatch(rf"{reg} = .+", stmts[k]):
                                break
                            if _count_ident_outside_strings(stmts[k], reg) > 0:
                                used_after = True; break
                        if not used_after:
                            lhs_part = nxt.split(" = ", 1)[0]
                            stmts[i + 1] = f"{lhs_part} = {_replace_ident_outside_strings(rhs_only, reg, expr)}"
                            changed = True; i += 1; continue

                m_cond = re.fullmatch(rf"if (not )?{reg}( (?:==|~=|<=|<|>=|>) [^t]+)? then goto (L\d+) end", nxt)
                if m_cond and expr not in child_names:

                    used_after = False
                    for k in range(i + 2, min(len(stmts), i + 12)):
                        if re.fullmatch(rf"{reg} = .+", stmts[k]):
                            break
                        if _count_ident_outside_strings(stmts[k], reg) > 0:
                            used_after = True; break
                    if not used_after:
                        prefix = m_cond.group(1) or ""
                        cmp_part = m_cond.group(2) or ""
                        lbl = m_cond.group(3)
                        stmts[i + 1] = f"if {prefix}{expr}{cmp_part} then goto {lbl} end"
                        changed = True; i += 1; continue

                m_use = re.fullmatch(r"(?:R\d+ = )?[A-Za-z_][A-Za-z0-9_.:]*\(.*\)", nxt)
                if m_use and is_safe_inline_expr(expr) and expr not in child_names and _count_ident_outside_strings(nxt, reg) == 1:
                    if not re.match(rf"^{reg}\s*=", nxt):
                        used_after = False
                        for k in range(i + 2, min(len(stmts), i + 15)):
                            if re.fullmatch(rf"{reg} = .+", stmts[k]):
                                break
                            if _count_ident_outside_strings(stmts[k], reg) > 0:
                                used_after = True; break
                        if not used_after:
                            stmts[i + 1] = _replace_ident_outside_strings(nxt, reg, expr)
                            changed = True; i += 1; continue

                if nxt == f"return {reg}":
                    stmts[i + 1] = f"return {expr}"
                    changed = True; i += 1; continue
            out.append(st)
            i += 1
        stmts = out
        if not changed:
            break


    pruned: List[str] = []
    for i, st in enumerate(stmts):
        m_gt = re.fullmatch(r"goto (L\d+)", st)
        if m_gt and i + 1 < len(stmts) and stmts[i + 1] == f"::{m_gt.group(1)}::":
            continue
        pruned.append(st)
    stmts = pruned


    if any(s == "goto L0" for s in stmts):
        stmts = ["goto L1" if s == "goto L0" else s for s in stmts]
        if stmts and not re.fullmatch(r"::L\d+::", stmts[0]):
            stmts.insert(0, "::L1::")

    dedup: List[str] = []
    i = 0
    while i < len(stmts):
        st = stmts[i]

        if re.fullmatch(r'if (?:false|nil|not "(?:\\.|[^"])*"|not \d+(?:\.\d+)?) then goto L\d+ end', st):
            i += 1
            continue
        m_ig = re.fullmatch(r"if .+ then goto (L\d+) end", st)
        if m_ig and i + 1 < len(stmts):
            tgt = m_ig.group(1)
            if stmts[i + 1] == f"::{tgt}::":

                i += 1
                continue
            if stmts[i + 1] == f"goto {tgt}":


                dedup.append(st)
                i += 2
                continue
        if dedup and st == dedup[-1] and re.fullmatch(r"goto L\d+", st):
            i += 1
            continue
        dedup.append(st)
        i += 1
    stmts = dedup


    used_labels: Set[str] = set()
    for st in stmts:
        for mm in re.finditer(r"\bgoto (L\d+)\b", st):
            used_labels.add(mm.group(1))
    stmts = [
        st for st in stmts
        if not (re.fullmatch(r"::(L\d+)::", st) and st[2:-2] not in used_labels)
    ]


    reg_to_var: Dict[str, str] = {}
    declared: Set[str] = set()
    used_names: Set[str] = set()
    next_v = 1

    def alloc_name(preferred: Optional[str] = None) -> str:
        nonlocal next_v
        if preferred and preferred not in used_names and preferred not in LUA_KEYWORDS:
            used_names.add(preferred)
            return preferred
        while True:
            cand = f"v{next_v}"
            next_v += 1
            if cand not in used_names:
                used_names.add(cand)
                return cand

    for p_idx in range(nparams):
        vname = alloc_name(f"arg{p_idx + 1}" if nparams > 1 else "arg1")
        reg_to_var[f"R{p_idx}"] = vname
        declared.add(vname)

    def rename_regs(text: str) -> str:
        parts = re.split(r'("(?:\\.|[^"])*")', text)
        for pi in range(0, len(parts), 2):
            def repl(m: re.Match) -> str:
                rname = m.group(0)
                if rname not in reg_to_var:
                    reg_to_var[rname] = alloc_name()
                return reg_to_var[rname]
            parts[pi] = re.sub(r"\bR\d+\b", repl, parts[pi])
        return "".join(parts)

    final_lines: List[str] = []
    for st in stmts:
        if st.startswith("-- ") or st.startswith("  ") or st == "}":
            final_lines.append(rename_regs(st))
            continue
        m_asgn = re.fullmatch(r"(R\d+) = (.+)", st)
        if m_asgn:
            lhs_r, rhs = m_asgn.group(1), m_asgn.group(2)
            rhs_clean = rename_regs(rhs)
            if lhs_r not in reg_to_var:
                reg_to_var[lhs_r] = alloc_name(suggest_var_name(rhs_clean))
            lhs_v = reg_to_var[lhs_r]
            if lhs_v not in declared:
                declared.add(lhs_v)
                final_lines.append(f"local {lhs_v} = {rhs_clean}")
            else:
                final_lines.append(f"{lhs_v} = {rhs_clean}")
            continue
        final_lines.append(rename_regs(st))


    polished: List[str] = []
    for ln in final_lines:
        ln = re.sub(r"__FORPREP__\(([^,]+), (\d+)\)", r"goto L\2  -- for prep \1", ln)
        ln = re.sub(r"__FORLOOP__\(([^,]+), (\d+)\)", r"-- for loop \1 -> L\2", ln)
        ln = re.sub(r"__TFORLOOP__\(([^,]+), (\d+)\)", r"-- for iter \1", ln)
        polished.append(ln)

    return structure_control_flow(polished)


def _negate_lua_cond(cond: str) -> str:

    c = cond.strip()
    if c.startswith("not "):
        inner = c[4:].strip()
        if inner.startswith("(") and inner.endswith(")"):
            return inner[1:-1].strip()
        return inner

    if " and " not in c and " or " not in c:
        for op_s, neg_s in (("==", "~="), ("~=", "=="), ("<=", ">"), (">=", "<"), ("<", ">="), (">", "<=")):
            parts = c.split(f" {op_s} ", 1)
            if len(parts) == 2:
                return f"{parts[0].strip()} {neg_s} {parts[1].strip()}"
    if is_simple_atomic(c):
        return f"not {c}"
    return f"not ({c})"


def structure_control_flow(lines: List[str]) -> List[str]:


    lines = list(lines)
    while lines and lines[-1].strip() == "return":
        lines.pop()

    def count_label_gotos(arr: List[str], lbl: str) -> int:
        pat = re.compile(rf"\bgoto {re.escape(lbl)}\b")
        return sum(len(pat.findall(x)) for x in arr)

    def has_any_label(arr: List[str]) -> bool:
        return any(re.fullmatch(r"::L\d+::", x.strip()) for x in arr)

    def has_any_goto(arr: List[str]) -> bool:
        return any(re.search(r"\bgoto L\d+\b", x) for x in arr)

    changed = True
    iters = 0
    while changed and iters < 14:
        changed = False
        iters += 1
        out: List[str] = []
        i = 0
        n = len(lines)
        while i < n:
            ln = lines[i].strip()


            m_fl_lbl = re.fullmatch(r"::(L\d+)::", ln)
            if m_fl_lbl and i + 1 < n:
                start_lbl = m_fl_lbl.group(1)
                m_fl_top = re.fullmatch(r"-- for loop ([A-Za-z_]\w*) -> (L\d+)", lines[i + 1].strip())
                if m_fl_top:
                    lvar, end_lbl = m_fl_top.group(1), m_fl_top.group(2)
                    e_idx = -1
                    for k in range(i + 2, min(n, i + 80)):
                        if (
                            lines[k].strip() == f"::{end_lbl}::"
                            and k + 1 < n
                            and lines[k + 1].strip() == f"-- for loop {lvar} -> {start_lbl}"
                        ):
                            e_idx = k
                            break
                    if e_idx != -1:
                        body = lines[i + 2 : e_idx]
                        out.append(f"for {lvar} = {lvar}, limit do")
                        out.extend(f"  {b}" for b in body)
                        out.append("end")
                        i = e_idx + 2
                        changed = True
                        continue


            m_gfor = re.fullmatch(r"goto (L\d+)", ln)
            if m_gfor and i + 1 < n:
                cond_lbl = m_gfor.group(1)
                m_body_lbl = re.fullmatch(r"::(L\d+)::", lines[i + 1].strip())
                if m_body_lbl:
                    body_lbl = m_body_lbl.group(1)
                    e_idx = -1
                    for k in range(i + 2, min(n, i + 200)):
                        if (
                            lines[k].strip() == f"::{cond_lbl}::"
                            and k + 1 < n
                            and lines[k + 1].strip().startswith("-- for iter ")
                        ):
                            e_idx = k
                            break
                    if e_idx != -1:
                        iter_var = lines[e_idx + 1].strip()[len("-- for iter "):].strip()
                        body = lines[i + 2 : e_idx]

                        iter_expr = iter_var
                        if out and re.fullmatch(rf"(?:local )?{re.escape(iter_var)} = (.+)", out[-1].strip()):
                            m_it = re.fullmatch(rf"(?:local )?{re.escape(iter_var)} = (.+)", out[-1].strip())
                            iter_expr = m_it.group(1)
                            out.pop()
                        if not has_any_label(body) and not has_any_goto(body):
                            out.append(f"for _, v in {iter_expr} do")
                            out.extend(f"  {b}" for b in body)
                            out.append("end")
                            i = e_idx + 2
                            changed = True
                            continue


            m_fp = re.fullmatch(r"goto (L\d+)  -- for prep ([A-Za-z_]\w*)", ln)
            if m_fp and i + 1 < n:
                cond_lbl, lvar = m_fp.group(1), m_fp.group(2)
                m_body_lbl = re.fullmatch(r"::(L\d+)::", lines[i + 1].strip())
                if m_body_lbl:
                    body_lbl = m_body_lbl.group(1)
                    e_idx = -1
                    for k in range(i + 2, min(n, i + 200)):
                        if (
                            lines[k].strip() == f"::{cond_lbl}::"
                            and k + 1 < n
                            and lines[k + 1].strip() == f"-- for loop {lvar} -> {body_lbl}"
                        ):
                            e_idx = k
                            break
                    if e_idx != -1:
                        body = lines[i + 2 : e_idx]
                        step_e = "1"
                        limit_e = "limit"
                        init_e = "1"

                        if len(out) >= 3:
                            m3 = re.fullmatch(r"(?:local )?([A-Za-z_]\w*) = (.+)", out[-1].strip())
                            m2 = re.fullmatch(r"(?:local )?([A-Za-z_]\w*) = (.+)", out[-2].strip())
                            m1 = re.fullmatch(r"(?:local )?([A-Za-z_]\w*) = (.+)", out[-3].strip())
                            if m1 and m2 and m3 and m1.group(1) == lvar:
                                init_e, limit_e, step_e = m1.group(2), m2.group(2), m3.group(2)
                                out = out[:-3]
                        hdr_step = "" if step_e == "1" else f", {step_e}"
                        out.append(f"for {lvar} = {init_e}, {limit_e}{hdr_step} do")
                        out.extend(f"  {b}" for b in body)
                        out.append("end")
                        i = e_idx + 2
                        changed = True
                        continue


            m_wt = re.fullmatch(r"::(L\d+)::", ln)
            if m_wt and count_label_gotos(lines, m_wt.group(1)) == 1:
                tlbl = m_wt.group(1)
                j_end = next((k for k in range(i + 1, min(n, i + 120)) if lines[k].strip() == f"goto {tlbl}"), -1)
                if j_end != -1 and j_end > i + 1:
                    body = lines[i + 1 : j_end]
                    if not has_any_label(body) and not has_any_goto(body):
                        out.append("while true do")
                        out.extend(f"  {b}" for b in body)
                        out.append("end")
                        i = j_end + 1
                        changed = True
                        continue


            m_lbl = re.fullmatch(r"::(L\d+)::", ln)
            if m_lbl and count_label_gotos(lines, m_lbl.group(1)) == 1:
                lbl = m_lbl.group(1)
                j = i + 1
                while j < n and j - i <= 120:
                    m_back = re.fullmatch(rf"if (.+) then goto {lbl} end", lines[j].strip())
                    if m_back:
                        body = lines[i + 1 : j]
                        if body and not has_any_label(body) and not has_any_goto(body):
                            cond_end = _negate_lua_cond(m_back.group(1))
                            out.append("repeat")
                            out.extend(f"  {b}" for b in body)
                            out.append(f"until {cond_end}")
                            i = j + 1
                            changed = True
                            break
                        break
                    if re.fullmatch(r"::L\d+::", lines[j].strip()):
                        break
                    j += 1
                if changed and i == j + 1:
                    continue


            m_if = re.fullmatch(r"if (.+) then goto (L\d+) end", ln)
            if m_if and count_label_gotos(lines, m_if.group(2)) == 1:
                cond_raw, target = m_if.group(1), m_if.group(2)

                t_idx = -1
                for k in range(i + 1, min(n, i + 120)):
                    if lines[k].strip() == f"::{target}::":
                        t_idx = k
                        break
                if t_idx != -1 and t_idx > i + 1:
                    then_body = lines[i + 1 : t_idx]

                    m_end_gt = re.fullmatch(r"goto (L\d+)", then_body[-1].strip())
                    if (
                        m_end_gt
                        and len(then_body) >= 2
                        and count_label_gotos(lines, m_end_gt.group(1)) == 1
                        and not has_any_label(then_body[:-1])
                        and not has_any_goto(then_body[:-1])
                    ):
                        end_lbl = m_end_gt.group(1)
                        e_idx = -1
                        for k in range(t_idx + 1, min(n, t_idx + 120)):
                            if lines[k].strip() == f"::{end_lbl}::":
                                e_idx = k
                                break
                        if e_idx != -1 and e_idx > t_idx + 1:
                            else_body = lines[t_idx + 1 : e_idx]
                            if not has_any_label(else_body) and not has_any_goto(else_body):
                                out.append(f"if {_negate_lua_cond(cond_raw)} then")
                                out.extend(f"  {b}" for b in then_body[:-1])
                                out.append("else")
                                out.extend(f"  {b}" for b in else_body)
                                out.append("end")
                                i = e_idx + 1
                                changed = True
                                continue

                    if not has_any_label(then_body) and not has_any_goto(then_body):
                        out.append(f"if {_negate_lua_cond(cond_raw)} then")
                        out.extend(f"  {b}" for b in then_body)
                        out.append("end")
                        i = t_idx + 1
                        changed = True
                        continue

            out.append(lines[i])
            i += 1
        lines = out


    still_used: Set[str] = set()
    for ln in lines:
        for mm in re.finditer(r"\bgoto (L\d+)\b", ln):
            still_used.add(mm.group(1))
    lines = [
        ln for ln in lines
        if not (re.fullmatch(r"::(L\d+)::", ln.strip()) and ln.strip()[2:-2] not in still_used)
    ]

    b_out: List[str] = []
    bi = 0
    while bi < len(lines):
        if bi + 4 < len(lines):
            l0 = lines[bi].strip()
            l1 = lines[bi + 1].strip()
            l2 = lines[bi + 2].strip()
            l3 = lines[bi + 3].strip()
            l4 = lines[bi + 4].strip()
            m_i = re.fullmatch(r"if (.+) then", l0)
            m_t = re.fullmatch(r"(?:local )?([A-Za-z_]\w*) = (true|false)", l1)
            m_e = re.fullmatch(r"(?:local )?([A-Za-z_]\w*) = (true|false)", l3)
            if m_i and m_t and l2 == "else" and m_e and l4 == "end" and m_t.group(1) == m_e.group(1) and m_t.group(2) != m_e.group(2):
                var = m_t.group(1)
                cond_e = m_i.group(1) if m_t.group(2) == "true" else _negate_lua_cond(m_i.group(1))
                prefix = "local " if l1.startswith("local ") or l3.startswith("local ") else ""
                b_out.append(f"{prefix}{var} = {cond_e}")
                bi += 5
                continue
        b_out.append(lines[bi])
        bi += 1
    lines = b_out


    return lines


def lift_proto_clean(
    proto: Dict[str, Any],
    handler_toks: Dict[int, List[Tok]],
    ctx: VmContext,
    r_table: Dict[str, Any],
    name: str = "main",
    depth: int = 0,
    parent_upval_map: Optional[Dict[int, str]] = None,
) -> str:
    parent_upval_map = parent_upval_map or {}
    indent = "  " * depth
    body_indent = indent + ("  " if depth > 0 else "")
    child_names = [f"func_{name.replace('.', '_')}_{i}" for i in range(len(proto["protos"]))]
    child_names_set = set(child_names)

    insts = proto["insts"]
    pc = 1
    n_insts = len(insts)
    emitted: List[Tuple[int, str]] = []
    unroll_cache: Dict[int, List[List[Tok]]] = {}
    child_upval_maps: Dict[int, Dict[int, str]] = {}
    reg_last_val: Dict[int, str] = {}

    while pc <= n_insts:
        ins = insts[pc - 1]
        op_id = ins["op"]
        htoks = handler_toks.get(op_id, [])
        if not htoks:
            emitted.append((pc, f"-- OP_{op_id}({ins['A']}, {ins['B']}, {ins['C']})"))
            pc += 1
            continue
        if op_id not in unroll_cache:
            unroll_cache[op_id] = unroll_handler_steps(htoks, ctx, r_table)
        steps = unroll_cache[op_id]
        if not steps:
            pc += 1
            continue

        consumed_extra = 0
        for j, st in enumerate(steps):
            cur_pc = pc + j
            if cur_pc > n_insts:
                break
            cur_ins = insts[cur_pc - 1]
            ls = classify_and_lift_step(st, cur_ins, ctx, child_names, cur_pc)
            if ls.text:
                emitted.append((cur_pc, ls.text))
            if ls.skip_next:
                emitted.append((cur_pc, f"goto L{cur_pc + 2}"))


            m_def = re.fullmatch(r"R(\d+) = (.+)", ls.text)
            if m_def:
                reg_last_val[int(m_def.group(1))] = m_def.group(2)


            if ls.is_closure and ls.closure_nups > 0 and ls.closure_idx is not None:
                c_upvals: Dict[int, str] = {}
                for u_idx in range(ls.closure_nups):
                    d_pc = cur_pc + 1 + u_idx
                    if d_pc > n_insts:
                        break
                    desc = insts[d_pc - 1]
                    is_move = (ctx.closure_move_op is not None and desc["op"] == ctx.closure_move_op)
                    b_val = desc["B"]
                    if is_move and isinstance(b_val, int):

                        val = reg_last_val.get(b_val)
                        if val and (is_simple_atomic(val) or val in child_names_set):
                            c_upvals[u_idx] = val
                        elif b_val < proto["nparams"]:
                            c_upvals[u_idx] = f"arg{b_val + 1}"
                        else:
                            c_upvals[u_idx] = f"upv_{b_val}"
                    elif not is_move and isinstance(b_val, int):

                        if b_val in parent_upval_map:
                            c_upvals[u_idx] = parent_upval_map[b_val]
                child_upval_maps[ls.closure_idx] = c_upvals
                consumed_extra = ls.closure_nups
                break

        pc += len(steps) + consumed_extra


    used_labels: Set[int] = set()
    for _, stmt in emitted:
        for mm in re.finditer(r"\bgoto L(\d+)\b", stmt):
            used_labels.add(int(mm.group(1)))

    raw_stmts: List[str] = []
    for cur_pc, stmt in emitted:
        if cur_pc in used_labels:
            raw_stmts.append(f"::L{cur_pc}::")
        raw_stmts.append(stmt)


    body_lines = post_process_stmts(raw_stmts, proto["nparams"], parent_upval_map, child_names_set)


    child_blocks: List[str] = []
    for i, child in enumerate(proto["protos"]):
        child_blocks.append(
            lift_proto_clean(
                child,
                handler_toks,
                ctx,
                r_table,
                f"{name}_{i}",
                depth + 1,
                parent_upval_map=child_upval_maps.get(i, {}),
            )
        )

    lines: List[str] = []
    if depth == 0:
        lines.append("-- Deobfuscated MoonSec V3 Lua Source")
        lines.append(f"-- Root chunk: {proto['nparams']} params, {n_insts} instructions, {len(proto['protos'])} nested functions")
        lines.append("")
    else:
        clean_params = ", ".join(f"arg{i}" for i in range(1, proto["nparams"] + 1))
        lines.append(f"{indent}local function func_{name.replace('.', '_')}({clean_params})")

    if child_blocks:
        lines.append("\n\n".join(child_blocks))
        lines.append("")

    for ln in body_lines:
        lines.append(f"{body_indent}{ln}")

    if depth > 0:
        lines.append(f"{indent}end")
    return "\n".join(lines)


def collect_used_ops(proto: Dict[str, Any], out: Optional[Set[int]] = None) -> Set[int]:
    if out is None:
        out = set()
    for ins in proto["insts"]:
        out.add(ins["op"])
    for child in proto["protos"]:
        collect_used_ops(child, out)
    return out


def collect_strings(proto: Dict[str, Any], out: Optional[List[str]] = None) -> List[str]:
    if out is None:
        out = []
    for c in proto["consts"]:
        if isinstance(c, str) and c not in out:
            out.append(c)
    for child in proto["protos"]:
        collect_strings(child, out)
    return out


def render_disassembly(
    proto: Dict[str, Any],
    handler_strs: Dict[int, str],
    r_table: Dict[str, Any],
    schema: DeserializerSchema,
    key: int,
    name: str = "root",
    depth: int = 0,
) -> str:
    lines: List[str] = []
    if depth == 0:
        lines.append(f"-- MoonSec V3 Disassembly: {name}")
        lines.append(f"-- Recovered stream key (mod 256): {key}")
        lines.append(
            f"-- Schema: bool_tag={schema.bool_tag} num_tag={schema.num_tag} str_tag={schema.str_tag} "
            f"sections={schema.section_order}"
        )
        lines.append(f"-- Resolved descriptor entries ({len(r_table)}):")
        for k, v in sorted(r_table.items()):
            lines.append(f"--   r.{k} = {v}")
        lines.append("")

    indent = "  " * depth
    lines.append(
        f"{indent}=== Proto[{name}] nparams={proto['nparams']} "
        f"consts={len(proto['consts'])} protos={len(proto['protos'])} insts={len(proto['insts'])} ==="
    )
    if proto["consts"]:
        lines.append(f"{indent}  Constants:")
        for idx, c in enumerate(proto["consts"], 1):
            lines.append(f"{indent}    [{idx:03d}] {fmt_const(c)}")
    lines.append(f"{indent}  Instructions:")
    for pc, ins in enumerate(proto["insts"], 1):
        op = ins["op"]
        def fv(slot: str) -> str:
            val = ins[slot]
            if ins["const"][slot]:
                return f"K({fmt_const(val)})"
            return "-" if val is None else str(val)
        h = handler_strs.get(op, "")
        short = h if len(h) <= 100 else h[:97] + "..."
        lines.append(
            f"{indent}  [{pc:04d}] OP_{op:03d}  A={fv('A')}  B={fv('B')}  C={fv('C')}"
            + (f"   ; {short}" if short else "")
        )
    for i, child in enumerate(proto["protos"]):
        lines.append("")
        lines.append(
            render_disassembly(child, handler_strs, r_table, schema, key, f"{name}.{i}", depth + 1)
        )
    return "\n".join(lines)


def try_decrypt_254_strings(proto: Dict[str, Any]) -> Optional[int]:

    all_254: List[str] = []

    def gather(p: Dict[str, Any]) -> None:
        for c in p["consts"]:
            if isinstance(c, str) and len(c) >= 2 and c[0] == "\xfe":
                all_254.append(c)
        for ch in p["protos"]:
            gather(ch)

    gather(proto)
    if len(all_254) < 3:
        return None


    hints = {
        "pcall", "type", "pairs", "ipairs", "next", "tostring", "tonumber",
        "setmetatable", "getmetatable", "rawget", "rawset", "select", "unpack",
        "string", "table", "math", "game", "workspace", "print", "warn", "error",
        "loadstring", "HttpGet", "GetService", "WaitForChild", "FindFirstChild",
        "Players", "LocalPlayer", "Character", "Humanoid", "Connect", "spawn",
        "task", "wait", "sub", "byte", "char", "gsub", "match", "find", "insert",
        "remove", "concat", "sort", "floor", "abs", "Instance", "new", "Vector3",
        "CFrame", "Color3", "fromRGB", "Enum", "require", "script", "Name",
        "Parent", "Enabled", "Visible", "Text", "Position", "Size", "Value",
        "true", "false", "function", "return", "local", "coroutine", "wrap",
    }

    sample = all_254[:120]
    best_delta = None
    best_score = -1.0
    for delta in range(256):
        printable = 0
        total = 0
        hits = 0
        for s in sample:
            dec = "".join(chr((ord(ch) + delta) % 256) for ch in s[1:])
            total += len(dec)
            p_cnt = sum(1 for ch in dec if 32 <= ord(ch) < 127 or ch in "\n\r\t")
            printable += p_cnt
            if dec in hints:
                hits += 1
        ratio = printable / max(1, total)
        if ratio < 0.88:
            continue
        score = ratio + hits * 0.15
        if score > best_score:
            best_score = score
            best_delta = delta

    if best_delta is None or best_score < 1.0:
        return None

    def apply(p: Dict[str, Any]) -> None:
        new_consts: List[Any] = []
        for c in p["consts"]:
            if isinstance(c, str) and len(c) >= 2 and c[0] == "\xfe":
                new_consts.append("".join(chr((ord(ch) + best_delta) % 256) for ch in c[1:]))
            else:
                new_consts.append(c)
        p["consts"] = new_consts

        for ins in p["insts"]:
            for slot in ("A", "B", "C"):
                if ins["const"][slot]:
                    v = ins[slot]
                    if isinstance(v, str) and len(v) >= 2 and v[0] == "\xfe":
                        ins[slot] = "".join(chr((ord(ch) + best_delta) % 256) for ch in v[1:])

        for ch in p["protos"]:
            apply(ch)

    apply(proto)
    return best_delta


def _count_lua_block_deltas(line: str) -> Tuple[int, int]:

    s = line.strip()
    if not s or s.startswith("--"):
        return 0, 0

    parts = _split_strings_linear(s)
    clean_parts: List[str] = []
    for i, p in enumerate(parts):
        if i % 2 == 1:
            clean_parts.append('""')
        else:
            c_idx = p.find("--")
            if c_idx != -1:
                clean_parts.append(p[:c_idx])
                break
            clean_parts.append(p)
    code_only = "".join(clean_parts).strip()
    if not code_only:
        return 0, 0

    toks = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b|[{}]", code_only)
    if not toks:
        return 0, 0

    leading_dedent = 0
    if toks[0] in ("end", "until", "else", "elseif", "}"):
        leading_dedent = 1


    opens = 0
    closes = 0
    for idx, t in enumerate(toks):
        if t in ("function", "repeat", "{"):
            opens += 1
        elif t in ("then", "do"):
            opens += 1
        elif t == "elseif":

            closes += 1
        elif t in ("end", "until", "}"):
            closes += 1
    return leading_dedent, opens - closes


def beautify_lua(source: str, stem: str) -> str:


    prefix_pat = re.compile(rf"\bfunc_{re.escape(stem.replace('.', '_'))}_([0-9_]+)\b")
    parts = _split_strings_linear(source)
    for i in range(0, len(parts), 2):
        parts[i] = prefix_pat.sub(r"fn_\1", parts[i])
    text = "".join(parts)


    raw_lines = [ln.rstrip() for ln in text.splitlines()]
    compact: List[str] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        ln = raw_lines[i]
        s = ln.strip()

        if (
            s.startswith("local function ")
            and i + 1 < n
            and raw_lines[i + 1].strip() == "end"
        ):
            compact.append(f"{s} end")
            i += 2
            continue

        if not s:
            if compact and compact[-1].strip() == "":
                i += 1
                continue
            compact.append("")
            i += 1
            continue

        if compact and compact[-1].strip() == "" and s in ("end", "else", "until") or (
            compact and compact[-1].strip() == "" and s.startswith("elseif ")
        ):
            compact.pop()
        compact.append(s)
        i += 1


    out: List[str] = []
    indent = 0
    for s in compact:
        if not s:
            out.append("")
            continue
        if s.startswith("::L") and s.endswith("::"):

            lbl_ind = max(0, indent - 1)
            out.append("  " * lbl_ind + s)
            continue
        dedent, delta = _count_lua_block_deltas(s)
        cur_ind = max(0, indent - dedent)
        out.append("  " * cur_ind + s)

        if s == "else" or s.startswith("else "):
            indent = cur_ind + 1
        elif s.startswith("elseif "):
            indent = cur_ind + 1
        else:
            indent = max(0, indent + delta)


    result = "\n".join(out).strip() + "\n"
    return result


def deobfuscate_file(path: str, out_dir: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        src = fh.read()
    base = os.path.basename(path)
    if "MoonSec V3" not in src[:600]:
        raise ValueError(f"{base}: Not a MoonSec V3 script")

    r_table = extract_r_table(src)
    schema = extract_schema(src, r_table)
    ctx = extract_vm_context(src, schema, r_table)
    key, raw_bc, proto = recover_bytecode(src, schema)
    str_shift = try_decrypt_254_strings(proto)
    used_ops = collect_used_ops(proto)
    handler_toks = extract_opcode_handler_tokens(src, used_ops, ctx, r_table)
    handler_strs = {op: detokenize(toks) for op, toks in handler_toks.items()}
    strings = collect_strings(proto)

    def count_tree(p: Dict[str, Any]) -> Tuple[int, int, int]:
        np, ni, nc = 1, len(p["insts"]), len(p["consts"])
        for ch in p["protos"]:
            cp, ci, cc = count_tree(ch)
            np += cp; ni += ci; nc += cc
        return np, ni, nc

    n_protos, n_insts, n_consts = count_tree(proto)

    os.makedirs(out_dir, exist_ok=True)
    stem = re.sub(r"\.lua(\s*\(\d+\))?\.txt$|\.txt$|\.lua$", "", base)

    disasm_path = os.path.join(out_dir, f"{stem}.disasm.txt")
    lua_path = os.path.join(out_dir, f"{stem}.deob.lua")
    str_path = os.path.join(out_dir, f"{stem}.strings.txt")
    bc_path = os.path.join(out_dir, f"{stem}.moonsec.bin")

    with open(disasm_path, "w", encoding="utf-8") as fh:
        fh.write(render_disassembly(proto, handler_strs, r_table, schema, key, stem))
    with open(lua_path, "w", encoding="utf-8") as fh:
        raw_lifted = lift_proto_clean(proto, handler_toks, ctx, r_table, stem)
        fh.write(beautify_lua(raw_lifted, stem))
    with open(str_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(strings))
    with open(bc_path, "wb") as fh:
        fh.write(raw_bc)

    return {
        "file": base,
        "key_mod_256": key,
        "bytecode_bytes": len(raw_bc),
        "r_entries": len(r_table),
        "protos": n_protos,
        "insts": n_insts,
        "consts": n_consts,
        "unique_ops": len(used_ops),
        "mapped_handlers": len(used_ops & set(handler_toks.keys())),
        "op_var": ctx.op_var,
        "closure_move_op": ctx.closure_move_op,
        "str_254_shift": str_shift,
        "strings": len(strings),
        "outputs": [disasm_path, lua_path, str_path, bc_path],
    }


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 moonsec_v3_deob.py <input.lua[.txt]> [output_dir]")
        return 1
    print(json.dumps(deobfuscate_file(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "deob_out"), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
