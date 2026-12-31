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

import os
import re
import sys
from typing import Dict, List, Optional, Set, Tuple

LUA_KEYWORDS: Set[str] = {
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
    "then", "true", "until", "while",
}

LUA_GLOBALS_KEEP: Set[str] = {
    "game", "workspace", "script", "shared", "getgenv", "getrenv", "getfenv",
    "setfenv", "loadstring", "load", "require", "pcall", "xpcall", "type",
    "typeof", "tostring", "tonumber", "pairs", "ipairs", "next", "select",
    "unpack", "rawget", "rawset", "rawequal", "setmetatable", "getmetatable",
    "print", "warn", "error", "assert", "string", "table", "math", "os",
    "coroutine", "task", "wait", "spawn", "delay", "tick", "Instance",
    "Vector3", "Vector2", "CFrame", "Color3", "UDim", "UDim2", "Enum",
    "BrickColor", "Rect", "Region3", "Ray", "RaycastParams", "TweenInfo",
    "Drawing", "bit32", "buffer", "utf8", "_G", "_ENV", "self",
}

GENERIC_VAR_RE = re.compile(r"^(?:v\d+|R\d+|upv_?\d+|local_\d+|captured_\d+)$")
GENERIC_FN_RE = re.compile(r"^(?:fn_[0-9_]+|func_[A-Za-z0-9_]+)$")
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


def _match_long_bracket(text: str, pos: int) -> int:

    if pos >= len(text) or text[pos] != "[":
        return -1
    j = pos + 1
    while j < len(text) and text[j] == "=":
        j += 1
    if j < len(text) and text[j] == "[":
        return j - pos - 1
    return -1


def _find_long_bracket_end(text: str, start: int, level: int) -> int:

    closer = "]" + ("=" * level) + "]"
    idx = text.find(closer, start)
    return len(text) if idx == -1 else idx + len(closer)


def strip_lua_comments(src: str) -> str:

    out: List[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]

        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue


        if ch == "[":
            lvl = _match_long_bracket(src, i)
            if lvl >= 0:
                end = _find_long_bracket_end(src, i + lvl + 2, lvl)
                out.append(src[i:end])
                i = end
                continue


        if ch == "-" and i + 1 < n and src[i + 1] == "-":
            lvl = _match_long_bracket(src, i + 2)
            if lvl >= 0:
                end = _find_long_bracket_end(src, i + 2 + lvl + 2, lvl)

                if "\n" in src[i:end]:
                    out.append("\n")
                i = end
                continue
            nl = src.find("\n", i + 2)
            if nl == -1:
                break
            i = nl
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def split_code_and_strings(text: str) -> List[Tuple[bool, str]]:

    segs: List[Tuple[bool, str]] = []
    cur: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            if cur:
                segs.append((False, "".join(cur)))
                cur = []
            quote = ch
            sbuf = [ch]
            i += 1
            while i < n:
                c = text[i]
                sbuf.append(c)
                if c == "\\" and i + 1 < n:
                    sbuf.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            segs.append((True, "".join(sbuf)))
            continue
        if ch == "[":
            lvl = _match_long_bracket(text, i)
            if lvl >= 0:
                if cur:
                    segs.append((False, "".join(cur)))
                    cur = []
                end = _find_long_bracket_end(text, i + lvl + 2, lvl)
                segs.append((True, text[i:end]))
                i = end
                continue
        cur.append(ch)
        i += 1
    if cur:
        segs.append((False, "".join(cur)))
    return segs


def replace_ident_safe(text: str, mapping: Dict[str, str]) -> str:

    if not mapping:
        return text
    segs = split_code_and_strings(text)
    out: List[str] = []
    for is_str, chunk in segs:
        if is_str:
            out.append(chunk)
        else:
            out.append(IDENT_RE.sub(lambda m: mapping.get(m.group(0), m.group(0)), chunk))
    return "".join(out)


def collect_non_string_idents(text: str) -> Set[str]:
    found: Set[str] = set()
    for is_str, chunk in split_code_and_strings(text):
        if not is_str:
            found.update(IDENT_RE.findall(chunk))
    return found


def to_camel(s: str) -> Optional[str]:
    words = [w for w in re.split(r"[^A-Za-z0-9]+", s) if w]
    if not words:
        return None
    cand = words[0][0].lower() + words[0][1:] + "".join(w[:1].upper() + w[1:] for w in words[1:])
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", cand):
        return None
    if cand in LUA_KEYWORDS or cand in LUA_GLOBALS_KEEP or len(cand) > 26:
        return None
    return cand


def infer_var_name(rhs: str) -> Optional[str]:

    e = rhs.strip()
    if not e:
        return None

    m = re.fullmatch(r'game:GetService\("([A-Za-z0-9_]+)"\)', e)
    if m:
        return to_camel(m.group(1))
    m = re.fullmatch(r'Instance\.new\("([A-Za-z0-9_]+)"(?:,.*)?\)', e)
    if m:
        return to_camel(m.group(1))


    prop_map = (
        (".LocalPlayer", "localPlayer"),
        (".Players", "players"),
        (".Character", "character"),
        (".Humanoid", "humanoid"),
        (".HumanoidRootPart", "hrp"),
        (".PlayerGui", "playerGui"),
        (".Backpack", "backpack"),
        (".CurrentCamera", "camera"),
        (".CoreGui", "coreGui"),
        (".Head", "head"),
        (".Torso", "torso"),
        (".UpperTorso", "upperTorso"),
        (".LowerTorso", "lowerTorso"),
        (".PrimaryPart", "primaryPart"),
        (".Position", "pos"),
        (".CFrame", "cf"),
        (".Velocity", "vel"),
        (".AssemblyLinearVelocity", "vel"),
        (".Parent", "parent"),
        (".Name", "name"),
        (".Text", "text"),
        (".Value", "value"),
        (".Size", "size"),
        (".Color", "color"),
        (".Enabled", "isEnabled"),
        (".Visible", "isVisible"),
    )
    for suffix, nm in prop_map:
        if e.endswith(suffix):
            return nm


    m = re.search(r':(?:FindFirstChild|WaitForChild|FindFirstChildOfClass|FindFirstChildWhichIsA)\("([A-Za-z0-9_ ]+)"\)$', e)
    if m:
        nm = to_camel(m.group(1))
        if nm:
            return nm


    for suffix, nm in (
        (":GetMouse()", "mouse"),
        (":GetChildren()", "children"),
        (":GetDescendants()", "descendants"),
        (":GetPlayers()", "playerList"),
        (":GetPivot()", "pivot"),
        (":Clone()", "clone"),
        (":GetService()", "service"),
    ):
        if e.endswith(suffix):
            return nm

    if ":Connect(" in e:
        return "conn"
    if ":Create(" in e and "tween" in e.lower():
        return "tween"
    if ":HttpGet(" in e or ":HttpGetAsync(" in e:
        return "response"
    if ":JSONDecode(" in e:
        return "decoded"
    if ":JSONEncode(" in e:
        return "encoded"
    if ":InvokeServer(" in e or ":FireServer(" in e:
        return "result"


    for meth, nm in (
        ("CreateWindow", "window"), ("AddWindow", "window"),
        ("CreateTab", "tab"), ("AddTab", "tab"),
        ("CreateSection", "section"), ("AddSection", "section"),
        ("CreateButton", "button"), ("AddButton", "button"),
        ("CreateToggle", "toggle"), ("AddToggle", "toggle"),
        ("CreateSlider", "slider"), ("AddSlider", "slider"),
        ("CreateDropdown", "dropdown"), ("AddDropdown", "dropdown"),
        ("CreateLabel", "label"), ("AddLabel", "label"),
        ("CreateTextbox", "textbox"), ("AddTextbox", "textbox"),
        ("CreateKeybind", "keybind"), ("AddKeybind", "keybind"),
        ("CreateColorPicker", "colorPicker"), ("AddColorPicker", "colorPicker"),
        ("Notify", "notification"),
    ):
        if f":{meth}(" in e:
            return nm


    prefix_map = (
        ("loadstring(", "chunk"),
        ("tonumber(", "num"),
        ("tostring(", "str"),
        ("type(", "valType"),
        ("typeof(", "valType"),
        ("string.match(", "matched"),
        ("string.gsub(", "replaced"),
        ("string.split(", "parts"),
        ("string.format(", "formatted"),
        ("string.sub(", "substr"),
        ("string.lower(", "lowerStr"),
        ("string.upper(", "upperStr"),
        ("string.find(", "foundIdx"),
        ("string.char(", "ch"),
        ("string.byte(", "byteVal"),
        ("math.floor(", "floored"),
        ("math.clamp(", "clamped"),
        ("math.random(", "randVal"),
        ("math.abs(", "absVal"),
        ("math.huge", "inf"),
        ("pcall(", "ok"),
        ("xpcall(", "ok"),
        ("ipairs(", "iter"),
        ("pairs(", "iter"),
        ("setmetatable(", "obj"),
        ("getmetatable(", "meta"),
        ("require(", "mod"),
        ("Color3.fromRGB(", "color"),
        ("Color3.new(", "color"),
        ("Color3.fromHex(", "color"),
        ("Vector3.new(", "vec"),
        ("Vector2.new(", "vec2"),
        ("CFrame.new(", "cf"),
        ("CFrame.Angles(", "rot"),
        ("UDim2.new(", "udim"),
        ("UDim2.fromOffset(", "udim"),
        ("UDim2.fromScale(", "udim"),
        ("UDim.new(", "udim"),
        ("TweenInfo.new(", "tweenInfo"),
        ("RaycastParams.new(", "rayParams"),
        ("Drawing.new(", "drawing"),
        ("task.spawn(", "thread"),
        ("coroutine.wrap(", "co"),
        ("coroutine.create(", "co"),
    )
    for pref, nm in prefix_map:
        if e.startswith(pref):
            return nm

    if e in ("tick()", "os.clock()", "os.time()"):
        return "timestamp"
    if e.startswith("Enum."):
        tail = e.split(".")[-1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tail):
            return to_camel(tail) or "enumVal"
    if re.fullmatch(r'"https?://[^"]+"', e) or re.fullmatch(r"'https?://[^']+'", e):
        return "url"
    if e == "{}":
        return "tbl"
    if e in ("true", "false"):
        return "flag"
    if e == "table.sort":
        return "sortFn"
    if e == "string.match":
        return "matchFn"
    if e == "table.insert":
        return "insertFn"
    return None


def infer_var_name_from_usage(var: str, full_text: str) -> Optional[str]:

    ev = re.escape(var)
    if re.search(rf"\btable\.insert\(\s*{ev}\s*,", full_text):
        return "items"
    if re.search(rf"\btable\.sort\(\s*{ev}\s*[,)]", full_text):
        return "list"
    if re.search(rf"\b{ev}:(?:FireServer|InvokeServer)\(", full_text):
        return "remote"
    if re.search(rf"\b{ev}:(?:Play|Stop|Cancel)\(", full_text):
        return "tween"
    if re.search(rf"\b{ev}:Disconnect\(", full_text):
        return "conn"
    if re.search(rf"\b{ev}\.(?:Enabled|Visible)\s*=", full_text):
        return "gui"
    if re.search(rf"\b{ev}\.WalkSpeed\s*=", full_text):
        return "humanoid"
    if re.search(rf"\b{ev}\.CFrame\s*=", full_text):
        return "hrp"
    if re.search(rf"\b(?:task\.)?wait\(\s*{ev}\s*\)", full_text):
        return "delay"
    if re.search(rf"\b{ev}\s*=\s*\w+\s*\+\s*1\b", full_text):
        return "count"
    if re.search(rf"\b{ev}\s*=\s*\w+\s*-\s*0?\.\d+\b", full_text):
        return "timer"
    return None


def infer_func_name(body_text: str) -> Optional[str]:

    b = body_text.strip()
    if not b:
        return "noop"
    if "HttpGet" in b and "loadstring" in b:
        return "loadRemoteScript"
    if "JSONDecode" in b:
        return "parseJson"
    if "JSONEncode" in b:
        return "encodeJson"
    if "CreateWindow" in b or "AddWindow" in b:
        return "buildUI"
    if "CreateTab" in b or "AddTab" in b:
        return "setupTab"
    if "FireServer" in b or "InvokeServer" in b:
        return "sendRemote"
    if "TweenService" in b or ":Create(" in b:
        return "playTween"
    if "table.sort" in b:
        return "sortItems"
    if "string.match" in b and "tonumber" in b:
        return "compareItems"
    if "% 256" in b and (".sub" in b or ":sub" in b):
        return "decryptString"
    if "FindFirstChild" in b or "WaitForChild" in b:
        return "findTarget"
    if "setmetatable" in b and "__tostring" in b:
        return "checkEnv"
    if "setmetatable" in b:
        return "createObject"
    if ":Connect(" in b:
        return "bindEvents"
    if "pcall" in b:
        return "safeCall"
    if "TeleportService" in b:
        return "teleport"
    if "task.wait" in b or "wait(" in b:
        return "runLoop"
    if "HumanoidRootPart" in b or "CFrame" in b:
        return "moveCharacter"
    if "Instance.new" in b:
        return "createUI"
    if "GetPlayers" in b:
        return "scanPlayers"
    return "helper"


class NameAllocator:
    def __init__(self, reserved: Set[str]) -> None:
        self.used: Set[str] = set(reserved) | LUA_KEYWORDS | LUA_GLOBALS_KEEP
        self.counts: Dict[str, int] = {}

    def alloc(self, base: str) -> str:
        clean = re.sub(r"[^A-Za-z0-9_]", "", base)
        if not clean or clean[0].isdigit():
            clean = "val"
        if clean not in self.used:
            self.used.add(clean)
            return clean
        n = self.counts.get(clean, 1)
        while True:
            cand = f"{clean}{n}"
            n += 1
            if cand not in self.used:
                self.counts[clean] = n
                self.used.add(cand)
                return cand


def _extract_func_body(lines: List[str], start_idx: int) -> str:

    hdr = lines[start_idx].strip()
    if re.fullmatch(r"local function [A-Za-z_][A-Za-z0-9_]*\([^)]*\)\s*end", hdr):
        return ""
    if start_idx + 1 < len(lines) and lines[start_idx + 1].strip() == "end":
        return ""
    depth = 1
    buf: List[str] = []
    for k in range(start_idx + 1, min(len(lines), start_idx + 60)):
        s = lines[k].strip()
        if not s:
            continue
        toks = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", s)
        for t in toks:
            if t in ("function", "then", "do", "repeat"):
                depth += 1
            elif t in ("end", "until"):
                depth -= 1
                if depth == 0:
                    return "\n".join(buf)
        buf.append(s)
    return "\n".join(buf)


def _split_top_and_nested_scopes(lines: List[str]) -> Tuple[List[Tuple[int, int]], Dict[int, List[int]]]:

    scopes: List[Tuple[int, int]] = [(0, max(0, len(lines) - 1))]
    stack: List[Tuple[int, int]] = []
    line_scope: Dict[int, List[int]] = {}
    depth = 0
    for i, ln in enumerate(lines):
        s = ln.strip()
        segs = split_code_and_strings(s)
        code_only = "".join('""' if is_s else c for is_s, c in segs)
        toks = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", code_only)

        if re.fullmatch(r"local function [A-Za-z_][A-Za-z0-9_]*\([^)]*\)\s*end", s):
            line_scope[i] = [s_id for _, s_id in stack] or [0]
            continue
        is_fn_hdr = bool(re.match(r"^local function [A-Za-z_][A-Za-z0-9_]*\s*\(", s))
        if is_fn_hdr:
            sid = len(scopes)
            scopes.append((i, i))
            stack.append((depth, sid))
        cur_chain = [0] + [s_id for _, s_id in stack]
        line_scope[i] = cur_chain
        for t in toks:
            if t in ("function", "then", "do", "repeat"):
                depth += 1
            elif t == "elseif":
                pass
            elif t in ("end", "until"):
                depth = max(0, depth - 1)
                if stack and depth == stack[-1][0]:
                    _, closed_sid = stack.pop()
                    st_l, _ = scopes[closed_sid]
                    scopes[closed_sid] = (st_l, i)

    while stack:
        _, closed_sid = stack.pop()
        st_l, _ = scopes[closed_sid]
        scopes[closed_sid] = (st_l, len(lines) - 1)
    return scopes, line_scope


def rename_identifiers(code: str) -> str:

    lines = code.splitlines()
    all_idents = collect_non_string_idents(code)
    reserved_global = {x for x in all_idents if not GENERIC_VAR_RE.match(x) and not GENERIC_FN_RE.match(x)}
    fn_alloc = NameAllocator(reserved_global)


    fn_map: Dict[str, str] = {}
    for i, ln in enumerate(lines):
        m = re.match(r"^\s*local function ([A-Za-z_][A-Za-z0-9_]*)\s*\(", ln)
        if m:
            fname = m.group(1)
            if GENERIC_FN_RE.match(fname) and fname not in fn_map:
                body = _extract_func_body(lines, i)
                hint = infer_func_name(body) or "helper"
                fn_map[fname] = fn_alloc.alloc(hint)

    if fn_map:
        code = replace_ident_safe(code, fn_map)
        lines = code.splitlines()


    scopes, line_scope = _split_top_and_nested_scopes(lines)

    scope_direct_lines: Dict[int, List[int]] = {sid: [] for sid in range(len(scopes))}
    for i in range(len(lines)):
        owner = line_scope[i][-1]
        scope_direct_lines[owner].append(i)


    scope_var_maps: Dict[int, Dict[str, str]] = {}
    for sid in range(len(scopes)):
        own_idxs = scope_direct_lines[sid]
        if not own_idxs:
            scope_var_maps[sid] = {}
            continue
        own_text = "\n".join(lines[i] for i in own_idxs)
        own_idents = collect_non_string_idents(own_text)

        s_reserved = reserved_global | set(fn_map.values()) | {x for x in own_idents if not GENERIC_VAR_RE.match(x)}
        s_alloc = NameAllocator(s_reserved)
        vmap: Dict[str, str] = {}


        for i in own_idxs:
            ln = lines[i]
            m = re.match(r"^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", ln)
            if m:
                lhs, rhs = m.group(1), m.group(2).strip()
                if GENERIC_VAR_RE.match(lhs) and lhs not in vmap:
                    hint = infer_var_name(rhs)
                    if hint:
                        vmap[lhs] = s_alloc.alloc(hint)
                continue

            m_mr = re.match(r"^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)+)\s*=\s*(.+)$", ln)
            if m_mr:
                rhs = m_mr.group(2).strip()
                lhs_vars = [x.strip() for x in m_mr.group(1).split(",")]
                if rhs.startswith("string.match(") and len(lhs_vars) >= 2:
                    for idx_v, lv in enumerate(lhs_vars):
                        if GENERIC_VAR_RE.match(lv) and lv not in vmap:
                            vmap[lv] = s_alloc.alloc("match" if idx_v == 0 else f"match{idx_v + 1}")


        for ident in sorted(own_idents):
            if GENERIC_VAR_RE.match(ident) and ident not in vmap:
                hint = infer_var_name_from_usage(ident, own_text)
                if hint:
                    vmap[ident] = s_alloc.alloc(hint)

        scope_var_maps[sid] = vmap


    out_lines: List[str] = []
    for i, ln in enumerate(lines):
        owner = line_scope[i][-1]
        vmap = scope_var_maps.get(owner, {})
        if vmap:
            ln = replace_ident_safe(ln, vmap)
        out_lines.append(ln)

    return "\n".join(out_lines)

def _block_deltas(line: str) -> Tuple[int, int]:

    segs = split_code_and_strings(line.strip())
    code_only = "".join('""' if is_str else chunk for is_str, chunk in segs).strip()
    if not code_only:
        return 0, 0
    toks = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b|[{}]", code_only)
    if not toks:
        return 0, 0
    leading = 1 if toks[0] in ("end", "until", "else", "elseif", "}") else 0
    opens = 0
    closes = 0
    for t in toks:
        if t in ("function", "repeat", "{", "then", "do"):
            opens += 1
        elif t == "elseif":
            closes += 1
        elif t in ("end", "until", "}"):
            closes += 1
    return leading, opens - closes


def beautify_code(code: str) -> str:

    raw = [ln.strip() for ln in code.splitlines()]


    compact: List[str] = []
    i = 0
    n = len(raw)
    while i < n:
        s = raw[i]

        if s.endswith(";"):
            segs = split_code_and_strings(s)
            if segs and not segs[-1][0] and segs[-1][1].rstrip().endswith(";"):
                s = s.rstrip()[:-1].rstrip()
        if not s:
            if compact and compact[-1] != "":
                compact.append("")
            i += 1
            continue

        if (
            s.startswith("local function ")
            and i + 1 < n
            and raw[i + 1] == "end"
        ):
            compact.append(f"{s} end")
            i += 2
            continue

        if compact and compact[-1] == "" and (
            s in ("end", "else", "until", "}") or s.startswith("elseif ")
        ):
            compact.pop()
        compact.append(s)
        i += 1


    out: List[str] = []
    indent = 0
    for s in compact:
        if not s:
            if out and out[-1] != "":
                out.append("")
            continue
        if s.startswith("::L") and s.endswith("::"):
            out.append("  " * max(0, indent - 1) + s)
            continue
        dedent, delta = _block_deltas(s)
        cur = max(0, indent - dedent)

        if cur == 0 and s.startswith("local function ") and out and out[-1] != "":
            out.append("")
        out.append("  " * cur + s)
        if s == "else" or s.startswith("else ") or s.startswith("elseif "):
            indent = cur + 1
        else:
            indent = max(0, indent + delta)

    return "\n".join(out).strip() + "\n"


def beautify_and_rename(source: str, strip_comments: bool = True) -> str:

    text = strip_lua_comments(source) if strip_comments else source
    text = rename_identifiers(text)
    text = beautify_code(text)
    return text


def process_path(inp: str, out_dir: str) -> Tuple[int, int]:
    os.makedirs(out_dir, exist_ok=True)
    if os.path.isfile(inp):
        files = [inp]
    else:
        files = sorted(
            os.path.join(inp, f)
            for f in os.listdir(inp)
            if f.endswith(".lua")
        )
    ok = 0
    for p in files:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        cleaned = beautify_and_rename(src, strip_comments=True)
        out_path = os.path.join(out_dir, os.path.basename(p))
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(cleaned)
        ok += 1
    return ok, len(files)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 lua_rename_beautify.py <input.lua | input_dir> [output_dir]")
        return 1
    inp = sys.argv[1]
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "beautified_out"
    ok, total = process_path(inp, out_dir)
    print(f"Processed {ok}/{total} Lua files -> {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
