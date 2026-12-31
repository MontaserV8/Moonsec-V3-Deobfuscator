# MoonSec V3 Deobfuscator & Lua Beautifier Bundle
# credits
Made By Montaser
dc (xmasfire)
Pure Python 3, zero-dependency toolkit for deobfuscating MoonSec V3 Lua scripts and renaming/beautifying lifted Lua output.

## Contents

- `moonsec_v3_deob.py` — MoonSec V3 deobfuscator & bytecode lifter (comment-free source).
- `lua_rename_beautify.py` — Standalone Lua comment stripper, per-function scoped variable/function renamer, and 2-space beautifier (comment-free source).
- `samples/0f23eb7ecea32b28.deob.lua` — Clean sample output (199 lines, 0 gotos, 0 labels, 0 comments, 0 byte escapes).
- `samples/0f3e2d412a611a7b.deob.lua` — Clean sample output (136 lines, 0 gotos, 0 labels, 0 comments, 0 byte escapes, UTF-8 decoded).

## Requirements

- Python 3.8+ (standard library only; no `pip install` needed).

## Usage

### 1. Deobfuscate a MoonSec V3 script

```bash
python3 moonsec_v3_deob.py <input.lua> [output_dir]
```

Generates four files inside `output_dir` (default: `deob_out/`):
- `<name>.deob.lua` — Lifted and beautified Lua source.
- `<name>.disasm.txt` — Full prototype tree disassembly and resolved `r.<key>` table.
- `<name>.strings.txt` — Extracted deduplicated string constants.
- `<name>.moonsec.bin` — Decoded raw bytecode stream.

### 2. Rename, beautify, and strip comments from Lua output

```bash
python3 lua_rename_beautify.py <input.lua | input_dir> [output_dir]
```

Performs:
1. String-safe removal of single-line (`--`) and block (`--[=[ ... ]=]`) comments.
2. Global semantic function renaming (`loadRemoteScript`, `findTarget`, `sendRemote`, `buildUI`, `compareItems`, `noop`, `helper`, etc.).
3. Strict per-function scoped variable renaming based on RHS expressions and usage patterns.
4. Consistent 2-space Lua indentation, empty-function collapsing, and blank-line/semicolon cleanup.

## Verified 100-Sample Benchmark

| Metric | Result |
|---|---|
| MoonSec V3 samples decoded & lifted | 100 / 100 |
| `VmContext` fields extracted (all 14) | 100 / 100 |
| `GETGLOBAL`-as-string bug files | 0 / 100 |
| Unhandled `-- OP_` lines | 0 |
| Raw `local_N` upvalue leaks | 0 |
| `\xfe` byte-shifted string tables decoded | 34 / 34 |
| Comment leaks in beautified outputs | 0 |
| Remaining generic `fn_*` names | 0 |
| Semantically named functions | 2,455 |
| Semantically named local vars (scoped) | 4,188 |

## Known Limitations

- Some `MoonSec_StringsHiddenAttr` samples contain Layer-2 string decryptor calls referencing an external runtime global table that is not embedded inside the inner bytecode, so those specific call arguments remain escaped until supplied at runtime.
- Complex non-reducible bytecode branches can retain `goto L...` jumps and `::L...::` labels.
