#!/usr/bin/env python3
"""Exhaustive differential correctness test & fuzz suite for DewJQ vs /usr/bin/jq.

Covers:
  1. 130+ curated filter, operator, builtin, CLI flag, Unicode, number, and edge-case tests
     verified byte-for-byte (stdout + exit code) against /usr/bin/jq.
  2. Dedicated tests for `leaf_paths` (removed in jq 1.8.2, required by DewJQ spec).
  3. 1,500+ randomized JSON & filter differential fuzz tests verified byte-for-byte vs /usr/bin/jq.
  4. 2,500+ malformed / adversarial / deep-nesting fuzz inputs (`[`x100000, `{`x100000,
     truncated escapes, lone surrogates, invalid UTF-8, leading zeros, trailing commas,
     unquoted keys, control chars, random mutations) verifying clean non-zero exit with ZERO crashes/hangs.
"""

from __future__ import annotations

import json
import os
import pathlib
import random
import select
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWJQ = ROOT / "build" / "dewjq" / "dewjq"
JQ = "/usr/bin/jq"


def run_tool(cmd: list[str], stdin_bytes: bytes = b"", timeout: float = 10.0) -> tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def assert_same(desc: str, args: list[str], stdin_bytes: bytes = b"", check_rc_exact: bool = True) -> None:
    d_rc, d_out, d_err = run_tool([str(DEWJQ), *args], stdin_bytes)
    j_rc, j_out, j_err = run_tool([JQ, *args], stdin_bytes)
    rc_ok = (d_rc == j_rc) if check_rc_exact else ((d_rc == 0) == (j_rc == 0))
    if not rc_ok or d_out != j_out:
        print(f"FAIL [{desc}]")
        print(f"  args : {args!r}")
        print(f"  stdin: {stdin_bytes[:200]!r}")
        print(f"  dewjq: rc={d_rc} out={d_out[:300]!r} err={d_err[:200]!r}")
        print(f"  jq   : rc={j_rc} out={j_out[:300]!r} err={j_err[:200]!r}")
        sys.exit(1)


def run_curated_tests() -> int:
    count = 0

    def chk(desc: str, args: list[str], inp: str | bytes = b"null", check_rc_exact: bool = True) -> None:
        nonlocal count
        b = inp.encode("utf-8") if isinstance(inp, str) else inp
        assert_same(desc, args, b, check_rc_exact=check_rc_exact)
        count += 1

    # --- 1. Strict JSON parsing, formatting, flags ---
    chk("pretty empty obj/arr", ["."], '{"a":[1,2],"b":{},"c":[]}')
    chk("pretty nested indent", ["."], '{"x":{"y":[true,false,null,"hi"]}}')
    chk("pretty --tab", ["--tab", "."], '{"a":[1,2],"b":{}}')
    chk("pretty --indent 4", ["--indent", "4", "."], '{"a":[1,2]}')
    chk("compact -c", ["-c", "."], '{\n  "a": [ 1 , 2 , 3 ] ,\n  "b": "hello" \n}')
    chk("sort-keys -S", ["-S", "."], '{"z":1,"a":{"d":4,"b":2},"m":3}')
    chk("sort-keys -Sc", ["-Sc", "."], '{"z":1,"a":{"d":4,"b":2},"m":3}')
    chk("raw output -r str", ["-r", "."], '"hello\\nworld"')
    chk("raw output -r num", ["-r", "."], '42')
    chk("join output -j", ["-j", ".[]"], '["a","b","c"]')
    chk("monochrome -M", ["-Mc", "."], '{"k":1}')
    chk("null input -n", ["-nc", "1 + 2 * 3"], "")
    chk("slurp -s", ["-sc", "."], "1\n2\n3\n")
    chk("slurp -s empty", ["-sc", "."], "")
    chk("slurp -s concatenated", ["-sc", "."], '{"a":1}{"b":2}[3]')
    chk("raw input -R", ["-Rc", "."], "alpha\nbeta\ngamma\n")
    chk("raw input -R no trailing nl", ["-Rc", "."], "alpha\nbeta")
    chk("raw input -R crlf", ["-Rc", "."], "a\r\nb\r\n")
    chk("raw input -Rs", ["-Rsc", "."], "line1\nline2\n")
    chk("exit status -e truthy", ["-ec", "."], "0")
    chk("exit status -e false", ["-ec", "."], "false")
    chk("exit status -e null", ["-ec", "."], "null")
    chk("exit status -e empty", ["-ec", "empty"], "1")
    chk("exit status -e empty input", ["-ec", "."], "")
    chk("default filter omitted", ["-c"], '{"x":1}')
    chk("--arg binding", ["-nc", "--arg", "k", "hello world", '{"msg":$k}'], "")
    chk("--argjson binding", ["-nc", "--argjson", "n", "[1,2,3]", '{"nums":$n}'], "")
    chk("multi --arg and --argjson", ["-nc", "--arg", "a", "x", "--argjson", "b", "42", '[$a, $b]'], "")
    chk("double dash --", ["-c", "--", ".a"], '{"a":99}')

    # --- 2. Numbers & Dragon4 F64 & literal preservation ---
    chk("num literals", ["-c", "."], '[0,-0,0.0,-0.0,1.500,9007199254740993,9007199254740992]')
    chk("num exp literals", ["-c", "."], '[1e0,1e1,1e5,1e-1,1e-4,1e-5,1e-6,1e-7,1.0e2,1.23e-5,0e0,-0e0,1e+5]')
    chk("num float math", ["-c", "[0.1+0.2, 1/3, 10%3, -10%3, 10.9%3.2]"], "null")
    chk("num thresholds", ["-c", "[1e15+0, 1e16+0, 1e-4+0, 1e-5+0, 0-0.0, -0.0+0]"], "null")
    chk("num large exp clamp", ["-c", "[1e500+0, 1e-500+0]"], "null")
    chk("num unary neg", ["-c", "[-5, -(-3), -0.5]"], "null")

    # --- 3. Strings, escapes, UTF-16 surrogates, Unicode ---
    chk("str escapes", ["-c", "."], r'"\"\\\/\b\f\n\r\t\u0000\u001f\u0020\u0041"')
    chk("str surrogate pair emoji", ["-c", "."], r'"\uD83D\uDE00\uD83C\uDF89"')
    chk("str long >128B SIMD scan", ["-c", "."], json.dumps("x" * 150 + "\n" + "y" * 150 + "😀" + "z" * 100))
    chk("str unicode length vs bytes", ["-c", "[length, utf8bytelength]"], '"héllo😀"')
    chk("str unicode slice", ["-c", "[.[1:3], .[:2], .[4:], .[-2:]]"], '"héllo😀"')
    chk("str interpolation", ["-c", r'"hi \(.name), score=\(.n + 1)"'], '{"name":"dew","n":41}')
    chk("dup object key in-place", ["-c", "."], '{"a":1,"b":2,"a":3}')
    chk("ndjson stream", ["-c", ".x"], '{"x":1}\n{"x":2}\n{"x":3}\n')

    # --- 4. Core accessors, indexing, slicing, pipes, comma, constructors ---
    chk("identity .", ["-c", "."], '{"a":1}')
    chk("recursive descent ..", ["-c", ".."], '{"a":[1,{"b":2}]}')
    chk("field access", ["-c", ".a.b"], '{"a":{"b":42}}')
    chk("quoted field access", ["-c", '."a b"."c-d"'], '{"a b":{"c-d":7}}')
    chk("optional field ?", ["-c", ".a?"], "123")
    chk("array index pos/neg/oob", ["-c", "[.[0], .[2], .[-1], .[-2], .[99], .[-99]]"], "[10,20,30]")
    chk("array slice", ["-c", "[.[1:3], .[:2], .[2:], .[-3:-1], .[3:1], .[-100:100]]"], "[0,1,2,3,4]")
    chk("iteration .[] arr", ["-c", ".[]"], "[1,2,3]")
    chk("iteration .[] obj", ["-c", ".[]"], '{"x":10,"y":20}')
    chk("iteration .[]? on scalar", ["-c", ".[]?"], "42")
    chk("pipe and comma", ["-c", ".a, .b | . * 10"], '{"a":2,"b":3}')
    chk("parens precedence", ["-c", "(1 + 2) * (3 + 4)"], "null")
    chk("array construction", ["-c", "[.[] | . * 2]"], "[1,2,3]")
    chk("obj construction full", ["-c", '{a: .x, y, "k z": .z, (.k): .v}'], '{"x":1,"y":2,"z":3,"k":"dyn","v":9}')
    chk("obj construction cartesian", ["-c", '{a: (1,2), b: ("x","y")}'], "null")
    chk("variable binding as $x", ["-c", ".a as $x | .b + $x"], '{"a":10,"b":5}')
    chk("nested variable shadowing", ["-c", "1 as $x | (2 as $x | $x), $x"], "null")
    chk("obj shorthand $var", ["-c", "99 as $foo | {$foo}"], "null")

    # --- 5. Operators ---
    chk("add null/num/str/arr/obj", ["-c", '[null+5, 5+null, 2+3, "a"+"b", [1]+[2,3], {a:1}+{b:2,a:9}]'], "null")
    chk("sub num/arr", ["-c", "[10-3, [1,2,3,2,4]-[2,4]]"], "null")
    chk("mul num/str/obj", ["-c", '[3*4, "ab"*3, "ab"*0, "ab"*-1, {a:1,b:{x:1,y:2}}*{b:{y:9,z:3},c:4}]'], "null")
    chk("div num/str", ["-c", '[7/2, "a,b,,c"/","]'], "null")
    chk("comparisons", ["-c", "[1==1, 1!=2, 1<2, 2<=2, 3>2, 2>=3, null<false, false<true, true<0, 0<\"a\"]"], "null")
    chk("and/or/not", ["-c", "[true and false, true and 1, false or null, null or 0, (true|not), (false|not), (null|not), (0|not)]"], "null")
    chk("alternative //", ["-c", "[false // 1, null // 2, 0 // 3, \"\" // 4, empty // 5, (false, null, 7, 8) // 9]"], "null")
    chk("update |= field", ["-c", ".a |= . + 10"], '{"a":5,"b":1}')
    chk("update |= iter", ["-c", ".[] |= . * 3"], "[1,2,3]")
    chk("update |= empty deletes", ["-c", ".[] |= if . > 2 then empty else . end"], "[1,2,3,4,2]")
    chk("assign = field", ["-c", ".a = 99"], '{"b":1}')
    chk("assign = nested create", ["-c", ".a.b = 7"], "{}")
    chk("assign += and -=", ["-c", ".a += 5 | .b -= 3"], '{"a":10,"b":10}')
    chk("assign *= /= //=", ["-c", ".a *= 2 | .b /= 4 | .c //= 7"], '{"a":3,"b":8,"c":null}')

    # --- 6. Control flow ---
    chk("if/then/elif/else/end", ["-c", '[.[] | if . < 0 then "neg" elif . == 0 then "zero" else "pos" end]'], "[-2,0,5]")
    chk("if without else", ["-c", "[.[] | if . > 2 then . * 10 end]"], "[1,2,3,4]")
    chk("try catch", ["-c", 'try (1/0) catch "caught"'], "null")
    chk("try without catch", ["-c", "try .a"], "123")
    chk("try partial stream + error(msg)", ["-c", 'try (1, error("boom")) catch .'], "null")
    chk("empty", ["-c", "1, empty, 2"], "null")
    chk("error bare", ["-c", "try error catch ."], '"myerr"')

    # --- 7. ALL Required Builtins ---
    chk("keys and keys_unsorted", ["-c", "[keys, keys_unsorted]"], '{"c":1,"a":2,"b":3}')
    chk("keys on array", ["-c", "keys"], "[10,20,30]")
    chk("values", ["-c", "[.[] | values]"], "[1,null,false,0,null,\"\"]")
    chk("type", ["-c", "[.[] | type]"], '[null,false,true,1,1.5,"s",[],{}]')
    chk("has", ["-c", '[has("a"), has("b"), has("c")]'], '{"a":null,"b":1}')
    chk("has on array", ["-c", "[has(0), has(2), has(-1)]"], "[10,20]")
    chk("in", ["-c", '[("a","z") | in({"a":1,"b":2})]'], "null")
    chk("contains", ["-c", '[contains([2,1]), contains([4]), ("foobar"|contains("bar")), ({a:[1,2],b:3}|contains({a:[1]}))]'], "[1,2,3]")
    chk("inside", ["-c", '[([2,1]|inside([1,2,3])), ("bar"|inside("foobar")), ({a:1}|inside({a:1,b:2}))]'], "null")
    chk("map", ["-c", "map(. * . + 1)"], "[1,2,3,4]")
    chk("map_values arr/obj", ["-c", '[([1,2,3]|map_values(.+1)), ({a:1,b:2}|map_values(.*10))]'], "null")
    chk("select", ["-c", "[.[] | select(. % 2 == 0)]"], "[1,2,3,4,5,6]")
    chk("add empty/num/str/arr/obj", ["-c", '[([]|add), ([1,2,3]|add), (["a","b","c"]|add), ([[1],[2,3]]|add), ([{a:1},{b:2}]|add)]'], "null")
    chk("any and all", ["-c", '[([false,null]|any), ([false,0]|any), ([true,1,""]|all), ([true,null]|all), ([1,2,3]|any(.>2)), ([1,2,3]|all(.>0))]'], "null")
    chk("min and max", ["-c", '[([3,1,2]|min), ([3,1,2]|max), ([]|min), ([]|max)]'], "null")
    chk("min_by and max_by", ["-c", "[min_by(.v), max_by(.v)]"], '[{"id":1,"v":30},{"id":2,"v":10},{"id":3,"v":20}]')
    chk("sort all types", ["-c", "sort"], '[null,true,false,1,0,"a","b",[],[1],{},{"a":1},{"b":0},{"a":2},{"a":1,"b":2}]')
    chk("sort_by stable", ["-c", "sort_by(.k)"], '[{"k":2,"i":1},{"k":1,"i":2},{"k":2,"i":3},{"k":1,"i":4}]')
    chk("group_by", ["-c", "group_by(.k)"], '[{"k":2,"v":1},{"k":1,"v":2},{"k":2,"v":3}]')
    chk("unique", ["-c", "unique"], "[3,1,2,1,3,2,0]")
    chk("unique_by", ["-c", "unique_by(.k)"], '[{"k":2,"v":1},{"k":1,"v":2},{"k":2,"v":3}]')
    chk("reverse", ["-c", "reverse"], "[1,2,3,4,5]")
    chk("flatten and flatten(d)", ["-c", "[flatten, flatten(0), flatten(1), flatten(2)]"], "[1,[2,[3,[4]]],5]")
    chk("range 1/2/3 args", ["-c", "[[range(5)], [range(2;6)], [range(0;10;3)], [range(5;0;-2)]]"], "null")
    chk("first/last/nth", ["-c", "[first, last, nth(1), first(10,20,30), last(10,20,30), nth(2; 10,20,30)]"], "[5,6,7,8]")
    chk("indices/index/rindex str", ["-c", '[indices("ab"), index("ab"), rindex("ab"), index("zz")]'], '"xababyab"')
    chk("indices/index/rindex arr", ["-c", "[indices(2), index(2), rindex(2), indices([1,2])]"], "[1,2,1,2,3,2]")
    chk("to_entries", ["-c", "to_entries"], '{"b":2,"a":1}')
    chk("from_entries", ["-c", "from_entries"], '[{"key":"a","value":1},{"name":"b","value":2},{"Key":"c","Value":3},{"Name":"d"}]')
    chk("with_entries", ["-c", 'with_entries(.key = "k_" + .key | .value += 1)'], '{"a":1,"b":2}')
    chk("del obj & arr & slice", ["-c", '[({a:1,b:2,c:3}|del(.a,.c)), ([10,20,30,40]|del(.[1])), ([10,20,30,40]|del(.[1:3]))]'], "null")
    chk("startswith/endswith", ["-c", '[startswith("foo"), startswith("bar"), endswith("bar"), endswith("foo")]'], '"foobar"')
    chk("ltrimstr/rtrimstr", ["-c", '[ltrimstr("ab"), ltrimstr("zz"), rtrimstr("bc"), rtrimstr("zz")]'], '"ababc"')
    chk("split and join", ["-c", '[("a,b,c"|split(",")), ("hé😀"|split("")), (["a",1,true,null,"b"]|join(","))]'], "null")
    chk("ascii_downcase/upcase", ["-c", "[ascii_downcase, ascii_upcase]"], '"HeLLo World 1234567890 ÄöÜ!"')
    chk("tonumber/tostring/tojson/fromjson", ["-c", '[("42"|tonumber), ("1.5"|tonumber), (123|tostring), ("abc"|tostring), ("a\\nb"|tojson), ("{\\"x\\":1}"|fromjson)]'], "null")
    chk("floor/ceil/round/fabs", ["-c", "[(-1.2|floor), (-1.2|ceil), (2.5|round), (-2.5|round), (1.5|round), (-1.5|round), (-3.5|fabs), (-0.0|fabs)]"], "null")
    chk("paths and paths(scalars)", ["-c", "[[paths], [paths(scalars)]]"], '{"a":[1,{"b":2}],"c":3}')
    chk("recurse 0/1/2 args", ["-c", '[[recurse], [recurse(.next? | values)], (1 | [recurse(. + 1; . < 5)])]'], '{"v":1,"next":{"v":2,"next":null}}')
    chk("recurse error propagation", ["-c", "recurse(. + 1)"], '{"a":1}')

    # --- 8. File input & -f filter file ---
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        f1 = tdir / "data1.json"
        f2 = tdir / "data2.json"
        flt = tdir / "prog.jq"
        f1.write_text('{"name":"alice","score":10}\n{"name":"bob","score":25}\n')
        f2.write_text('{"name":"carol","score":15}\n')
        flt.write_text("# comment in filter file\nmap(.score) | add\n")
        chk("file input multi-file -s -f", ["-sc", "-f", str(flt), str(f1), str(f2)], "")
        chk("file input direct", ["-c", ".name", str(f1)], "")

    # --- 9. Dedicated `leaf_paths` test (required by spec; deprecated/removed in jq 1.8.2) ---
    rc, out, err = run_tool([str(DEWJQ), "-c", "[leaf_paths]"], b'{"a":[1,{"b":2}],"c":null,"d":true}')
    assert rc == 0 and out == b'[["a",0],["a",1,"b"],["c"],["d"]]\n', f"leaf_paths failed: rc={rc} out={out!r} err={err!r}"
    count += 1

    # --- 10. Permanent P1 & P2 Regression Suite (all 12 P1 + 16 P2 findings vs /usr/bin/jq!) ---
    # P1 #1: Carry-free SWAR whitespace detection rejects '!', 0x0B, 0x08, 0x0C
    chk("reg P1#1 swar !", ["-c", "."], b"   !123456")
    chk("reg P1#1 swar 0x0b", ["-c", "."], b"   \x0b123456")
    chk("reg P1#1 swar 0x08", ["-c", "."], b"   \x08123456")
    chk("reg P1#1 swar 0x0c", ["-c", "."], b"   \x0c123456")

    # P1 #2: Array CoW in-place updates (4096 & 5000 elements)
    chk("reg P1#2 arr update 4096", ["-nc", "[range(4096)] | .[] = 4 | length"], "")
    chk("reg P1#2 arr update 5000", ["-nc", "[range(5000)] | .[] = 4 | [length, .[0], .[-1]]"], "")

    # P1 #5: Nested sorting bump-stack (no shared global scratch corruption)
    chk("reg P1#5 sort_by(min)", ["-nc", "[[3,4],[1,2]] | sort_by(min)"], "")
    chk("reg P1#5 group_by(max)", ["-nc", "[[3,4],[1,2],[0,4]] | group_by(max)"], "")
    chk("reg P1#5 unique_by(min)", ["-nc", "[[3,4],[1,2],[2,1]] | unique_by(min)"], "")
    chk("reg P1#5 min_by(max)", ["-nc", "[[3,4],[1,2],[0,5]] | min_by(max)"], "")
    chk("reg P1#5 max_by(min)", ["-nc", "[[3,4],[1,2],[0,5]] | max_by(min)"], "")

    # P1 #6: Array updates, index overflow, negative del, dedup delpaths, slice path update
    chk("reg P1#6 idx overflow 2^32", ["-nc", "[1,2] | .[4294967296] = 9"], "")
    chk("reg P1#6 del neg indices", ["-nc", "[1,2,3] | del(.[-2], .[-1])"], "")
    chk("reg P1#6 delpaths duplicate", ["-nc", "[1,2,3] | delpaths([[1],[1]])"], "")
    chk("reg P1#6 delpaths neg", ["-nc", "[1,2,3] | delpaths([[-1],[-2]])"], "")
    chk("reg P1#6 slice path update", ["-nc", "[1,2] | .[0:1][0] = 4"], "")

    # P1 #7: Error rollback prevents leaking temporary operand values
    chk("reg P1#7 try 1+error", ["-nc", 'try (1 + error("x")) catch .'], "")
    chk("reg P1#7 opt 1+error", ["-nc", '(1 + error("x"))?'], "")

    # P1 #8: Per-element optional `?` preserves subsequent stream results
    chk("reg P1#8 opt .x?", ["-nc", '[{"x":1},2,{"x":3}] | [.[] .x?]'], "")
    chk("reg P1#8 opt [0]?", ["-nc", "([1,2], 3, [4,5])[0]?"], "")
    chk("reg P1#8 opt []?", ["-nc", "([1,2], 3, [4,5])[]?"], "")
    chk("reg P1#8 opt [0:2]?", ["-nc", '("abc", 3, "def")[0:2]?'], "")

    # P1 #9: Iterative 500-level deep flatten, .., paths, ==, contains (past old 180-200 limit!)
    deep500_a = "[" * 500 + "42" + "]" * 500
    deep500_b = "[" * 500 + "43" + "]" * 500
    chk("reg P1#9 500-deep flatten", ["-c", "flatten"], deep500_a)
    chk("reg P1#9 500-deep ..", ["-c", "[..] | length"], deep500_a)
    chk("reg P1#9 500-deep paths", ["-c", "[paths] | length"], deep500_a)
    chk("reg P1#9 500-deep == false", ["-c", ".[0] == .[1]"], f"[{deep500_a},{deep500_b}]")
    chk("reg P1#9 500-deep == true", ["-c", ".[0] == .[1]"], f"[{deep500_a},{deep500_a}]")
    chk("reg P1#9 500-deep contains false", ["-c", ".[0] as $a | .[1] as $b | $a | contains($b)"], f"[{deep500_a},{deep500_b}]")
    chk("reg P1#9 500-deep contains true", ["-c", ".[0] as $a | .[1] as $b | $a | contains($b)"], f"[{deep500_a},{deep500_a}]")

    # P1 #10: Exact decimal literal comparison precision
    chk("reg P1#10 1 vs 1.0000000000000001", ["-c", "unique"], "[1, 1.0000000000000001]")
    chk("reg P1#10 1e309 vs 2e309", ["-c", "unique"], "[1e309, 2e309]")
    chk("reg P1#10 2^63 vs 2^63+1", ["-c", "unique"], "[9223372036854775808, 9223372036854775809]")
    chk("reg P1#10 1 == 1.0 == 1e0", ["-c", "unique"], "[1, 1.0, 1e0, 1.000]")

    # P1 #11: >1M range/sort, >16MiB tojson, >65KB --arg, >256KB -f filter file
    chk("reg P1#11 range 1048577", ["-nc", "[range(1048577)] | length"], "")
    chk("reg P1#11 sort 1048577", ["-nc", "[range(1048576), -1] | sort | .[0]"], "")
    chk("reg P1#11 16MiB tojson", ["-nc", '"a" * 16777216 | tojson | length'], "")
    chk("reg P1#11 100KB --arg", ["-nc", "--arg", "k", "x" * 100000, "$k | length"], "")
    with tempfile.TemporaryDirectory() as td:
        bigf = pathlib.Path(td) / "big.jq"
        bigf.write_text("# " + ("a" * 300000) + "\n. + 1\n")
        chk("reg P1#11 300KB -f file", ["-c", "-f", str(bigf)], "41")

    # P1 #12: >600-key nested object comparison (no fixed depth*1024 scratch overlap!)
    obj600 = "{" + ",".join(f'"k{i}":{{"a":{i}}}' for i in range(600)) + "}"
    obj600_diff = "{" + ",".join(f'"k{i}":{{"a":{i if i != 599 else 999}}}' for i in range(600)) + "}"
    chk("reg P1#12 600-key nested eq", ["-c", ".[0] == .[1]"], f"[{obj600},{obj600}]")
    chk("reg P1#12 600-key nested ne", ["-c", ".[0] == .[1]"], f"[{obj600},{obj600_diff}]")

    # P2 #13: Precedence, interpolation order, lazy first, has/in null, add(f), with_entries arr
    chk("reg P2#13 as $x precedence", ["-nc", "1, 2 as $x | $x * 10"], "")
    chk("reg P2#13 as $x prec body comma", ["-nc", "1, 2 as $x | $x, $x + 1"], "")
    chk("reg P2#13 interp cartesian order", ["-nc", r'"x\(1,2)y\(3,4)"'], "")
    chk("reg P2#13 lazy first(1, error)", ["-nc", 'first(1, error("x"))'], "")
    chk("reg P2#13 null | has", ["-nc", 'null | has("x")'], "")
    chk("reg P2#13 in(null)", ["-nc", '"x" | in(null)'], "")
    chk("reg P2#13 add(f)", ["-nc", "[1,2] | add(.[] | . * 2)"], "")
    chk("reg P2#13 with_entries arr", ["-nc", "[1,2] | with_entries(.key |= tostring)"], "")

    # P2 #14: Format filters & reduce/foreach
    chk("reg P2#14 @base64 str", ["-nc", '"hello" | @base64'], "")
    chk("reg P2#14 @base64 num", ["-nc", "123 | @base64"], "")
    chk("reg P2#14 @base64d ok", ["-nc", '"aGVsbG8=" | @base64d'], "")
    chk("reg P2#14 @base64d nopad", ["-nc", '"aGVsbG8" | @base64d'], "")
    chk("reg P2#14 @base64d bad", ["-nc", '"!" | @base64d'], "")
    chk("reg P2#14 @uri", ["-nc", '"a b/c?d=e&f=1~-._" | @uri'], "")
    chk("reg P2#14 @uri template", ["-nc", r'"a b" | @uri "x=\(.)"'], "")
    chk("reg P2#14 @csv", ["-nc", '[1, "a\\"b", null, true, false] | @csv'], "")
    chk("reg P2#14 @csv bad", ["-nc", "[1, [2]] | @csv"], "")
    chk("reg P2#14 @tsv", ["-nc", r'[1, "a\tb\nc\rd\\e", null, true] | @tsv'], "")
    chk("reg P2#14 @json", ["-nc", '"hi" | @json'], "")
    chk("reg P2#14 @text", ["-nc", "123 | @text"], "")
    chk("reg P2#14 reduce", ["-nc", "reduce (1,2,3) as $x (0; . + $x)"], "")
    chk("reg P2#14 reduce empty", ["-nc", "reduce empty as $x (42; . + $x)"], "")
    chk("reg P2#14 reduce multi init", ["-nc", "reduce (1,2) as $x ((10,20); . + $x)"], "")
    chk("reg P2#14 foreach 2-arg", ["-nc", "foreach (1,2,3) as $x (0; . + $x)"], "")
    chk("reg P2#14 foreach 3-arg", ["-nc", "foreach (1,2,3) as $x (0; . + $x; [$x, .])"], "")
    chk("reg P2#14 foreach empty", ["-nc", "foreach empty as $x (42; . + $x)"], "")

    # P2 #15: round, unary -, -R invalid UTF-8, /proc/version, NDJSON err cont, neg filter, dup --arg, --indent, /dev/full
    chk("reg P2#15 round 0.49999999999999994", ["-nc", "0.49999999999999994 | round"], "")
    chk("reg P2#15 round -0.49999999999999994", ["-nc", "-0.49999999999999994 | round"], "")
    chk("reg P2#15 unary - lit precision", ["-nc", "[-1.0000000000000001]"], "")
    chk("reg P2#15 -R invalid UTF-8 U+FFFD", ["-Rc", "."], b"a\xffb\n")
    chk("reg P2#15 /proc/version zero-size", ["-R", ".", "/proc/version"], "")
    chk("reg P2#15 ndjson err cont ok", ["-ce", ".x"], b'1\n{"x":2}\n')
    chk("reg P2#15 ndjson err cont fail", ["-ce", ".x"], b'{"x":2}\n1\n')
    chk("reg P2#15 neg positional filter", ["-nc", "-1"], "")
    chk("reg P2#15 dup --arg first wins", ["--arg", "a", "1", "--arg", "a", "2", "-nc", "$a"], "")
    chk("reg P2#15 --indent 0", ["--indent", "0", "."], '{"a":[1,2]}')
    chk("reg P2#15 --indent -1", ["--indent", "-1", "."], '{"a":[1,2]}')
    chk("reg P2#15 --indent 8 invalid", ["--indent", "8", "."], '{"a":[1,2]}')
    chk("reg P2#15 --indent abc invalid", ["--indent", "abc", "."], '{"a":[1,2]}')

    # P1 #3: Large NDJSON arena reclamation (200,000 records, 0 fabricated nulls!)
    nd200k = b"1\n" * 200000
    rc, out, err = run_tool([str(DEWJQ), "-c", "select(. == null)"], nd200k, timeout=15.0)
    assert rc == 0 and out == b"", f"reg P1#3 200K NDJSON failed: rc={rc} out={out[:40]!r} err={err[:80]!r}"
    count += 1

    # P1 #4: True live streaming NDJSON flush BEFORE EOF!
    proc = subprocess.Popen([str(DEWJQ), "-c", ".x"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(b'{"x":1}\n')
    proc.stdin.flush()
    rlist, _, _ = select.select([proc.stdout], [], [], 2.0)
    assert rlist, "reg P1#4 streaming NDJSON did not flush before EOF!"
    first_line = proc.stdout.readline()
    assert first_line == b"1\n", f"reg P1#4 unexpected streamed line: {first_line!r}"
    proc.stdin.write(b'{"x":2}\n')
    proc.stdin.close()
    rest = proc.stdout.read()
    assert proc.wait(timeout=5.0) == 0 and rest == b"2\n", f"reg P1#4 tail failed: {rest!r}"
    count += 1

    # P2 #15: /dev/full write failure exits 2 with stderr diagnostic
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as ffull:
            pfull = subprocess.run([str(DEWJQ), "-nc", "1"], stdout=ffull, stderr=subprocess.PIPE, timeout=5.0)
        assert pfull.returncode == 2 and len(pfull.stderr) > 0, f"reg P2#15 /dev/full failed: rc={pfull.returncode} err={pfull.stderr!r}"
        count += 1

    # --- 11. Permanent Round 2 Regression Suite (all 9 P1 + 4 P2 findings vs /usr/bin/jq!) ---
    # R2 P1 #1: Streaming 4.4 MB JSON array (2,200,000 zeros) piped via stdin (no incomplete-parse arena leak / O(N^2))
    big_zeros = b"[" + b"0," * 2199999 + b"0]\n"
    rc_z, out_z, err_z = run_tool([str(DEWJQ), "-c", "length"], big_zeros, timeout=15.0)
    assert rc_z == 0 and out_z == b"2200000\n", f"reg R2 P1#1 2.2M zeros stdin failed: rc={rc_z} out={out_z!r} err={err_z[:120]!r}"
    count += 1

    # R2 P1 #2: Safe CoW via spine_gen (never mutates shared sibling arrays!)
    chk("reg R2 P1#2 cow shared sibling", ["-nc", '[[0]] | (.,.[0][0]) |= if type=="array" then ([1]|[.,.]) else 5 end'], "")

    # R2 P1 #3: Overlapping & nested slice deletions
    chk("reg R2 P1#3A del overlap slice", ["-nc", "[1,2,3,4] | del(.[0:2],.[1:3])"], "")
    chk("reg R2 P1#3B del nested slice", ["-nc", "[1,2,3] | del(.[0:1][0])"], "")
    chk("reg R2 P1#3C del nested slice2", ["-nc", "[1,2,3,4] | del(.[1:3][0])"], "")
    chk("reg R2 P1#3D del nested slice3", ["-nc", "[[10,20],[30,40]] | del(.[0:1][0][0])"], "")

    # R2 P1 #4: O(N) bulk array deletion (10,000 elements)
    chk("reg R2 P1#4A del 10000", ["-nc", "[range(10000)] | del(.[]) | length"], "")
    chk("reg R2 P1#4B |= empty 10000", ["-nc", "[range(10000)] | .[] |= empty | length"], "")

    # R2 P1 #5: Deep iterative setpath (>180 segments)
    chk("reg R2 P1#5 setpath 181", ["-nc", "setpath([range(181)|0];1) | [paths] | length"], "")
    chk("reg R2 P1#5 setpath 500", ["-nc", "setpath([range(500)|0];1) | [paths] | length"], "")

    # R2 P1 #6: Arbitrary-length (>256-digit) decimal comparison & computed vs literal numbers
    chk("reg R2 P1#6A 256+ digits ==", ["-c", ".[0] == .[1]"], "[1, 1." + "0" * 255 + "1]")
    chk("reg R2 P1#6A 256+ digits <", ["-c", ".[0] < .[1]"], "[1, 1." + "0" * 255 + "1]")
    chk("reg R2 P1#6A 1000 digits ==", ["-c", ".[0] == .[1]"], "[1, 1." + "0" * 1000 + "1]")
    chk("reg R2 P1#6B computed vs lit", ["-nc", "[(1+0)==1.0000000000000001, 1==1.0000000000000001]"], "")
    chk("reg R2 P1#6B computed vs lit2", ["-nc", "[1.0000000000000001==(1+0), (1+0)<1.0000000000000001]"], "")
    chk("reg R2 P1#6B computed vs huge", ["-nc", "[(1e308*10)==1e309, (1e308*10)==2e309]"], "")

    # R2 P1 #7: reduce & foreach empty and multi-output update semantics
    chk("reg R2 P1#7A reduce empty upd", ["-nc", "reduce (1,2) as $x (5; select($x==2) | .+$x)"], "")
    chk("reg R2 P1#7A2 reduce empty all", ["-nc", "reduce (1,2) as $x (5; empty)"], "")
    chk("reg R2 P1#7A3 reduce multi upd", ["-nc", "reduce (1,2) as $x (0; .+$x, .-$x)"], "")
    chk("reg R2 P1#7B foreach empty upd", ["-nc", "[foreach (1,2) as $x (0; empty)]"], "")
    chk("reg R2 P1#7C foreach multi upd", ["-nc", "[foreach (1,2) as $x (0; .+$x, .-$x)]"], "")
    chk("reg R2 P1#7D foreach multi+ext", ["-nc", "[foreach (1,2) as $x (0; .+$x, .-$x; [$x,.])]"], "")
    chk("reg R2 P1#7E foreach empty then ok", ["-nc", "[foreach (1,2) as $x (5; select($x==2) | .+$x)]"], "")
    chk("reg R2 P1#7F foreach 3-item multi", ["-nc", "[foreach (1,2,3) as $x (0; .+$x, .-$x)]"], "")

    # R2 P1 #8: Error rollback preserving completed outputs & discarding uncommitted intermediates
    chk("reg R2 P1#8A try 1+(2,err)", ["-nc", 'try (1+(2,error("x"))) catch .'], "")
    chk("reg R2 P1#8A2 try (2,err)+1", ["-nc", 'try ((2,error("x"))+1) catch .'], "")
    chk("reg R2 P1#8B try map(1,err)", ["-nc", 'try ([1] | map(1,error("x"))) catch .'], "")
    chk("reg R2 P1#8B2 try [1,err]", ["-nc", 'try [1,error("x")] catch .'], "")
    chk("reg R2 P1#8C err+err", ["-nc", 'try (error("a") + error("b")) catch .'], "")
    chk("reg R2 P1#8D empty+err", ["-nc", 'try (empty + error("x")) catch .'], "")
    chk("reg R2 P1#8E err+empty", ["-nc", 'try (error("x") + empty) catch .'], "")

    # R2 P1 #9: @base64d invalid UTF-8 replacement with U+FFFD
    chk("reg R2 P1#9 @base64d invalid utf8", ["-nc", '"/w==" | @base64d'], "")

    # R2 P2 #10: Lazy first(range(...)) multi-arg & numeric bound type checks
    chk("reg R2 P2#10A first(range(0,2))", ["-nc", "first(range(0,2))"], "")
    chk("reg R2 P2#10B first(range(\"a\"))", ["-nc", 'first(range("a"))'], "")
    chk("reg R2 P2#10C first(range(1;3))", ["-nc", "first(range(1;3))"], "")
    chk("reg R2 P2#10D first(range(5;5))", ["-nc", "first(range(5;5))"], "")
    chk("reg R2 P2#10E range(\"a\")", ["-nc", 'range("a")'], "")

    # R2 P2 #11: Lazy first-output-only in |= and map_values
    chk("reg R2 P2#11A |= lazy first", ["-nc", '[1,2] | .[] |= (3,error("x"))'], "")
    chk("reg R2 P2#11B map_values arr lazy", ["-nc", '[1,2] | map_values(3,error("x"))'], "")
    chk("reg R2 P2#11C map_values obj lazy", ["-nc", '{"a":1,"b":2} | map_values(3,error("x"))'], "")

    # R2 P2 #12: Streaming -R raw-input pre-EOF flush!
    proc_r = subprocess.Popen([str(DEWJQ), "-Rc", "."], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc_r.stdin is not None and proc_r.stdout is not None
    proc_r.stdin.write(b"raw line 1\n")
    proc_r.stdin.flush()
    rl_r, _, _ = select.select([proc_r.stdout], [], [], 2.0)
    assert rl_r, "reg R2 P2#12 -Rc . did not flush complete line before EOF!"
    rline1 = proc_r.stdout.readline()
    assert rline1 == b'"raw line 1"\n', f"reg R2 P2#12 unexpected line: {rline1!r}"
    proc_r.stdin.write(b"raw line 2")
    proc_r.stdin.close()
    rrest = proc_r.stdout.read()
    assert proc_r.wait(timeout=5.0) == 0 and rrest == b'"raw line 2"\n', f"reg R2 P2#12 tail failed: {rrest!r}"
    count += 1

    # R2 P2 #13: @csv and @tsv embedded NUL escaping
    chk("reg R2 P2#13A @csv NUL", ["-nc", r'["a\u0000b"] | @csv'], "")
    chk("reg R2 P2#13B @tsv NUL", ["-nc", r'["a\u0000b"] | @tsv'], "")

    # --- 12. Permanent Round 3 Regression Suite (all 7 P1 + 5 P2 + -R O(N) cursor vs /usr/bin/jq!) ---
    # R3 P1 #1: Shared containers mutated through existing spine_gen tag
    chk("reg R3 P1#1 shared spine_gen", ["-nc", '[[0]] | (.[0][0],.,.[0][0]) |= if type=="array" then [.[0],.[0]] else .+1 end'], "")
    chk("reg R3 P1#1 nested 3-lvl shared", ["-nc", '[[[0]]] | (.[0][0][0],.,.[0][0][0]) |= if type=="array" then [.[0],.[0]] else .+1 end'], "")
    chk("reg R3 P1#1 shared obj wrap", ["-nc", '{"a":{"b":0}} | (.a.b,., .a.b) |= if type=="object" then {x:.a, y:.a} else .+1 end'], "")
    chk("reg R3 P1#1 10k container upd", ["-nc", "[range(10000) | [0]] | .[] |= [1] | length"], "")

    # R3 P1 #2: 64-bit spine_gen never exhausts after 65,534+ assignments
    chk("reg R3 P1#2 65534 spine_gen", ["-nc", "[range(65534) | . = 0] | .[] |= .+1 | length"], "")
    chk("reg R3 P1#2 70000 spine_gen", ["-nc", "[range(70000) | . = 0] | .[] |= .+1 | length"], "")

    # R3 P1 #3: Mixed nested-slice and index deletions (exact jq jv_delpaths order)
    chk("reg R3 P1#3A del slice+idx", ["-nc", "[[1],[2],[3],[4]] | del(.[1:3][0],.[2])"], "")
    chk("reg R3 P1#3B del idx+slice", ["-nc", "[[1],[2],[3],[4]] | del(.[2],.[1:3][0])"], "")
    chk("reg R3 P1#3C del slice+idx1", ["-nc", "[[1],[2],[3],[4]] | del(.[1:3][0],.[1])"], "")
    chk("reg R3 P1#3D del slice+idx0", ["-nc", "[[1],[2],[3],[4]] | del(.[1:3][0],.[0])"], "")
    chk("reg R3 P1#3E del slice+sub-idx", ["-nc", "[[1,2],[3,4],[5,6]] | del(.[0:2][0],.[1][1])"], "")
    chk("reg R3 P1#3F del slice+sub+term", ["-nc", "[[1,2],[3,4],[5,6]] | del(.[0:2][0],.[1][1],.[1])"], "")
    chk("reg R3 P1#3G del overlap slices", ["-nc", '[[1],[2],[3],[4]] | delpaths([[{"start":1,"end":3},0],[{"start":0,"end":2},0]])'], "")
    chk("reg R3 P1#3H del float -0.9", ["-nc", "[1,2] | del(.[-0.9])"], "")
    chk("reg R3 P1#3I del float -1.1", ["-nc", "[1,2] | del(.[-1.1])"], "")
    chk("reg R3 P1#3J idx float -0.9", ["-nc", "[1,2] | .[-0.9]"], "")

    # R3 P1 #4: O(total elements) bulk nested array deletion
    chk("reg R3 P1#4A del(.[][]) 10k", ["-nc", "[range(10000) | [0,1]] | del(.[][]) | length"], "")
    chk("reg R3 P1#4B .[][] |= empty 10k", ["-nc", "[range(10000) | [0,1]] | .[][] |= empty | length"], "")

    # R3 P1 #5: Exact 0.5-ULP decimal-to-F64 conversion
    chk("reg R3 P1#5A 0.9999999999999999", ["-nc", "(1+0)==0.9999999999999999"], "")
    chk("reg R3 P1#5B 0.9999999999999999+0", ["-nc", "0.9999999999999999 + 0"], "")
    chk("reg R3 P1#5C halfway & subnorm", ["-nc", "[9007199254740992.5+0, 9007199254740993.5+0, 2.2250738585072011e-308+0, 2.2250738585072014e-308+0, 5e-324+0, 2.47e-324+0]"], "")
    # 1,000 random 15..22-digit decimal-to-F64 exactness checks vs Python IEEE-754 float(s)
    import struct
    rng_f = random.Random(20270102)
    f_lits = []
    for _ in range(1000):
        sign = rng_f.choice(["", "-"])
        ndig = rng_f.randint(15, 22)
        digs = "".join(rng_f.choice("0123456789") for _ in range(ndig))
        if digs[0] == "0":
            digs = rng_f.choice("123456789") + digs[1:]
        dot = rng_f.randint(1, ndig - 1)
        exp = rng_f.choice([0, rng_f.randint(-305, 305), rng_f.randint(-324, -305)])
        f_lits.append(f"{sign}{digs[:dot]}.{digs[dot:]}" + (f"e{exp}" if exp != 0 else ""))
    rc_f, out_f, err_f = run_tool([str(DEWJQ), "-c", "map(. + 0)"], ("[" + ",".join(f_lits) + "]").encode(), timeout=10.0)
    assert rc_f == 0, f"reg R3 P1#5 1000 random F64 failed: rc={rc_f} err={err_f[:120]!r}"
    dj_f_outs = out_f.decode().strip()[1:-1].split(",")
    assert len(dj_f_outs) == 1000
    for lit_s, dj_s in zip(f_lits, dj_f_outs):
        py_v = float(lit_s)
        if py_v != float("inf") and py_v != float("-inf"):
            u_py = struct.unpack("<Q", struct.pack("<d", py_v))[0]
            u_dj = struct.unpack("<Q", struct.pack("<d", float(dj_s)))[0]
            assert u_py == u_dj, f"reg R3 P1#5 F64 mismatch on {lit_s}: py={u_py:#018x} dj={u_dj:#018x}"
    count += 1000

    # R3 P1 #6: foreach preserves completed outputs before propagating error
    chk("reg R3 P1#6A foreach err partial", ["-nc", 'try (foreach 1 as $x (0; 1,error("x"))) catch .'], "")
    chk("reg R3 P1#6B foreach err extract", ["-nc", 'try (foreach 1 as $x (0; 1,error("x"); .*10)) catch .'], "")
    chk("reg R3 P1#6C foreach 2-item err", ["-nc", 'try (foreach (1,2) as $x (0; 1,error("x"))) catch .'], "")

    # R3 P1 #7: nth rolls back temporary index-arg slot on error & checks numeric idx
    chk("reg R3 P1#7A |= nth err", ["-nc", '[1] | .[] |= nth(0; error("x"))'], "")
    chk("reg R3 P1#7B try 1+nth err", ["-nc", 'try (1 + nth(0; error("x"))) catch .'], "")
    chk("reg R3 P1#7C nth 0 before err", ["-nc", 'try nth(0; 1, error("x")) catch .'], "")
    chk("reg R3 P1#7D nth 1 hits err", ["-nc", 'try nth(1; 1, error("x")) catch .'], "")
    chk("reg R3 P1#7E nth non-num 2arg", ["-nc", 'nth("a"; 1, 2)'], "")
    chk("reg R3 P1#7F nth non-num 1arg", ["-nc", '[1,2] | nth("a")'], "")

    # R3 P2 #8: Lazy first(range(...)) with trailing error
    chk("reg R3 P2#8A first range(2,err)", ["-nc", 'first(range(2, error("x")))'], "")
    chk("reg R3 P2#8B first range(0,2,err)", ["-nc", 'first(range(0, 2, error("x")))'], "")
    chk("reg R3 P2#8C first range(0,err)", ["-nc", 'first(range(0, error("x")))'], "")
    chk("reg R3 P2#8D first range(1;2,err)", ["-nc", 'first(range(1; 2, error("x")))'], "")
    chk("reg R3 P2#8E first range(1,err;2)", ["-nc", 'first(range(1, error("x"); 2))'], "")
    chk("reg R3 P2#8F try range(2,\"a\")", ["-nc", 'try range(2, "a") catch .'], "")

    # R3 P2 #9: range with empty second/first/third bound exits 0 with empty
    chk("reg R3 P2#9A range(\"a\"; empty)", ["-nc", 'range("a"; empty)'], "")
    chk("reg R3 P2#9B range(empty; \"a\")", ["-nc", 'range(empty; "a")'], "")
    chk("reg R3 P2#9C range(\"a\";2;empty)", ["-nc", 'range("a"; 2; empty)'], "")
    chk("reg R3 P2#9D first range(\"a\";empty)", ["-nc", 'first(range("a"; empty))'], "")

    # R3 P2 #10: range preserves raw literal on initial value
    chk("reg R3 P2#10A first range raw lit", ["-nc", "first(range(1.0000000000000001; 2)) == 1"], "")
    chk("reg R3 P2#10B range raw lit arr", ["-nc", "[range(1.0000000000000001; 3)]"], "")

    # R3 P2 #11: RFC 3629 maximal-subpart U+FFFD replacement in @base64d and -R
    chk("reg R3 P2#11A @base64d 4oI=", ["-nc", '"4oI=" | @base64d'], "")
    chk("reg R3 P2#11B -R maximal subpart", ["-Rc", "."], b"\xe2\x82\n\xf0\x9f\x98\n\xe2\x82a\n\xe0\x80\x80\n\xc0\x80\n\xff\xfe\n")

    # R3 P2 #12: Reject malformed slice objects in delpaths
    chk("reg R3 P2#12A delpaths [[{}]]", ["-nc", "[1,2,3] | delpaths([[{}]])"], "")
    chk("reg R3 P2#12B delpaths start null", ["-nc", '[1,2,3] | delpaths([[{"start":null}]])'], "")
    chk("reg R3 P2#12C delpaths extra key", ["-nc", '[1,2,3] | delpaths([[{"start":0,"extra":1}]])'], "")
    chk("reg R3 P2#12D delpaths both null", ["-nc", '[1,2,3] | delpaths([[{"start":null,"end":null}]])'], "")

    # R3 Perf #13: O(N) -R streaming single large line (8 MiB line fast path)
    big_raw_line = b"x" * (8 * 1024 * 1024) + b"\n"
    t_r0 = time.perf_counter()
    rc_rl, out_rl, _ = run_tool([str(DEWJQ), "-Rc", "length"], big_raw_line, timeout=5.0)
    dt_rl = time.perf_counter() - t_r0
    assert rc_rl == 0 and out_rl == b"8388608\n" and dt_rl < 2.0, f"reg R3 #13 8MiB -R failed: rc={rc_rl} out={out_rl!r} dt={dt_rl:.3f}s"
    count += 1

    # --- 13. Permanent Round 4 Regression Suite (all 6 P1 + 8 P2 findings vs /usr/bin/jq!) ---
    # R4 P1 #1: Slice replacement bumps spine_gen so shared containers are never mutated
    chk("reg R4 P1#1A slice shared cow", ["-nc", '[[0]] | (.[0][0],.[0:1],.[0][0]) |= if type=="array" then [.[0],.[0]] else .+1 end'], "")
    chk("reg R4 P1#1B nested slice cow", ["-nc", '[[[0]]] | (.[0][0][0],.[0:1][0],.[0][0][0]) |= if type=="array" then [.[0],.[0]] else .+1 end'], "")

    # R4 P1 #2: Terminal slice suppresses descendants sharing same slice segment
    chk("reg R4 P1#2A del slice+nested", ["-nc", "[1,2] | del(.[0:1],.[0:1][0])"], "")
    chk("reg R4 P1#2B |= empty slice+nested", ["-nc", "[1,2] | (.[0:1],.[0:1][0]) |= empty"], "")
    chk("reg R4 P1#2C del nested+slice", ["-nc", "[1,2] | del(.[0:1][0],.[0:1])"], "")
    chk("reg R4 P1#2D del 3lvl slice", ["-nc", "[[1,2],[3,4]] | del(.[0:1],.[0:1][0][0])"], "")
    chk("reg R4 P1#2E del diff slices", ["-nc", "[[1],[2],[3]] | del(.[0:1],.[0:2][0])"], "")

    # R4 P1 #3: Negative and positive index aliases stay distinct groups in ascending order
    chk("reg R4 P1#3A del pos+neg alias", ["-nc", "[[1,2]] | del(.[0][0],.[-1][0])"], "")
    chk("reg R4 P1#3B del neg+pos alias", ["-nc", "[[1,2]] | del(.[-1][0],.[0][0])"], "")
    chk("reg R4 P1#3C del pos+pos dup", ["-nc", "[[1,2]] | del(.[0][0],.[0][0])"], "")
    chk("reg R4 P1#3D del pos1+neg0 ord", ["-nc", "[[1,2,3]] | del(.[0][1],.[-1][0])"], "")

    # R4 P1 #4: Multi-valued range bounds stop immediately on nested generator error
    chk("reg R4 P1#4A first range multi err", ["-nc", 'first(range(1,0;1,error("x")))'], "")
    chk("reg R4 P1#4B try range3 err", ["-nc", 'try range(0;1,2;1,error("x")) catch .'], "")
    chk("reg R4 P1#4C try range2 err", ["-nc", 'try range(1,0;1,error("x")) catch .'], "")
    chk("reg R4 P1#4D try range2 ok+err", ["-nc", 'try range(0,1;1,error("x")) catch .'], "")
    chk("reg R4 P1#4E first range3 ok", ["-nc", 'first(range(0;1,2;1,error("x")))'], "")
    chk("reg R4 P1#4F first range3 err", ["-nc", 'first(range(0;1,2;0,error("x")))'], "")

    # R4 P1 #5: any / all short-circuit before deferred generator errors
    chk("reg R4 P1#5A any short-circuit", ["-nc", '[1] | .[] |= any(true,error("x");.)'], "")
    chk("reg R4 P1#5B all short-circuit", ["-nc", '[1] | .[] |= all(false,error("x");.)'], "")
    chk("reg R4 P1#5C any gen2 short", ["-nc", 'any(1,2,error("x"); . == 2)'], "")
    chk("reg R4 P1#5D all gen2 short", ["-nc", 'all(1,2,error("x"); . == 1)'], "")
    chk("reg R4 P1#5E any 1arg short", ["-nc", '[1] | any(true,error("x"))'], "")
    chk("reg R4 P1#5F any err propagates", ["-nc", 'any(false,error("x");.)'], "")

    # R4 P1 #6: foreach preserves completed outputs before input or initializer error (and reduce empty init)
    chk("reg R4 P1#6A foreach inp err", ["-nc", 'try (foreach (1,error("x")) as $x (0; .+$x)) catch .'], "")
    chk("reg R4 P1#6B foreach init err", ["-nc", 'try (foreach 1 as $x ((0,error("x")); .+$x)) catch .'], "")
    chk("reg R4 P1#6C foreach multi init err", ["-nc", 'try (foreach (1,2) as $x ((0,10,error("x")); .+$x)) catch .'], "")
    chk("reg R4 P1#6D reduce empty init+err", ["-nc", 'try (reduce (1,error("y")) as $x (empty; .+$x)) catch .'], "")

    # R4 P2 #7: Exact jq 1.8.2 slice object validation (requires start+end, allows extra keys)
    chk("reg R4 P2#7A delpaths start only", ["-nc", '[1,2] | delpaths([[{"start":0}]])'], "")
    chk("reg R4 P2#7B delpaths end only", ["-nc", '[1,2] | delpaths([[{"end":1}]])'], "")
    chk("reg R4 P2#7C delpaths extra key", ["-nc", '[1,2] | delpaths([[{"start":0,"end":1,"x":1}]])'], "")
    chk("reg R4 P2#7D setpath start only", ["-nc", '[1,2] | setpath([{"start":0}];[9])'], "")
    chk("reg R4 P2#7E setpath extra key", ["-nc", '[1,2] | setpath([{"start":0,"end":1,"x":1}];[9])'], "")

    # R4 P2 #8: Deep multi-path deletion (>= 180 nested levels for arrays & objects)
    chk("reg R4 P2#8A deep 180 arr 2-path", ["-nc", "reduce range(180) as $i ([1,2]; [.]) | delpaths([([range(180)|0]+[0]),([range(180)|0]+[1])]) | length"], "")
    chk("reg R4 P2#8B deep 500 arr 2-path", ["-nc", "reduce range(500) as $i ([1,2]; [.]) | delpaths([([range(500)|0]+[0]),([range(500)|0]+[1])]) | length"], "")
    chk("reg R4 P2#8C deep 185 obj 2-path", ["-nc", 'reduce range(185) as $i ({a:1,b:2}; {k:.}) | delpaths([([range(185)|"k"]+["a"]),([range(185)|"k"]+["b"])]) | length'], "")

    # R4 P2 #9: 1-arg nth($n) == .[$n] (object key, slice object, subarray, null)
    chk("reg R4 P2#9A obj nth str", ["-nc", '{"x":3} | nth("x")'], "")
    chk("reg R4 P2#9B arr nth slice", ["-nc", '[1,2] | nth({"start":0,"end":1})'], "")
    chk("reg R4 P2#9C arr nth subarr", ["-nc", "[1,2,1,2] | nth([1,2])"], "")
    chk("reg R4 P2#9D arr idx slice", ["-nc", '[1,2][{"start":0,"end":1}]'], "")

    # R4 P2 #10: 2-arg nth rejects negative floats (-0.5) and prevents U32 wrap (4294967296)
    chk("reg R4 P2#10A nth -0.5", ["-nc", "nth(-0.5;0)"], "")
    chk("reg R4 P2#10B nth 4294967296", ["-nc", "nth(4294967296;7)"], "")
    chk("reg R4 P2#10C nth 1e30", ["-nc", "nth(1e30;7)"], "")
    chk("reg R4 P2#10D nth -1e30", ["-nc", "nth(-1e30;7)"], "")
    chk("reg R4 P2#10E nth 0.9", ["-nc", "nth(0.9;7,8)"], "")

    # R4 P2 #11: Partial indices/index/rindex output before error
    chk("reg R4 P2#11A indices partial err", ["-nc", '"aba" | indices("a",error("x"))'], "")
    chk("reg R4 P2#11B try indices err", ["-nc", 'try ("aba" | indices("a",error("x"))) catch .'], "")
    chk("reg R4 P2#11C try index err", ["-nc", 'try ("aba" | index("a",error("x"))) catch .'], "")
    chk("reg R4 P2#11D try rindex err", ["-nc", 'try ("aba" | rindex("a",error("x"))) catch .'], "")

    # R4 P2 #12: 3-arg range exact initial bound comparison vs 2-arg F64 comparison
    chk("reg R4 P2#12A range3 prec", ["-nc", "[range(1;1.0000000000000001;1)]"], "")
    chk("reg R4 P2#12B range2 prec", ["-nc", "[range(1;1.0000000000000001)]"], "")
    chk("reg R4 P2#12C range3 neg prec", ["-nc", "[range(1.0000000000000001;1;-1)]"], "")

    # R4 P2 #13: Truncated UTF-8 at EOF in @base64d and -R matching jq jvp_utf8_next
    chk("reg R4 P2#13A base64d 4kE=", ["-nc", '"4kE=" | @base64d'], "")
    chk("reg R4 P2#13B base64d 4kEB", ["-nc", '"4kEB" | @base64d'], "")
    chk("reg R4 P2#13C base64d 8J+YQQ==", ["-nc", '"8J+YQQ==" | @base64d'], "")
    chk("reg R4 P2#13D -R truncated EOF", ["-Rc", "."], b"\xe2A\n\xf0AB\n\xe2AB\n")

    # R4 P2 #14: O(N log N) mixed bulk deletion ([range(8000)|[0]]|del(.[],.[][])|length < 50ms)
    t_bd0 = time.perf_counter()
    rc_bd, out_bd, _ = run_tool([str(DEWJQ), "-nc", "[range(8000)|[0]] | del(.[],.[][]) | length"], b"", timeout=5.0)
    dt_bd = time.perf_counter() - t_bd0
    assert rc_bd == 0 and out_bd == b"0\n" and dt_bd < 0.25, f"reg R4 P2#14 bulk del failed: rc={rc_bd} out={out_bd!r} dt={dt_bd:.3f}s"
    count += 1

    # --- 14. Permanent Round 5 Regression Suite (all 2 P1 + 6 P2 functional/scaling fixes!) ---
    # R5 P1 #1: 100% iterative delpaths (deep slices & deep branching never trap with exit 70)
    chk("reg R5 P1#1A deep slice 256", ["-nc", "[1,2] | delpaths([([range(256)|{start:0,end:2}]+[0])])"], "")
    chk("reg R5 P1#1B deep slice 1000", ["-nc", "[1,2] | delpaths([([range(1000)|{start:0,end:2}]+[0])])"], "")
    chk("reg R5 P1#1C deep branch 260", ["-nc", "reduce range(260) as $i ([1,2]; [., 9]) | delpaths([([range(260)|0]+[0]),([range(260)|0]+[1])]) | length"], "")
    chk("reg R5 P1#1D deep branch 300", ["-nc", "reduce range(300) as $i ([1,2]; [., [3]]) | delpaths([([range(300)|0]+[0]), [0,1,0], [1,0]]) | length"], "")

    # R5 P1 #2: O(N) slice updates without spurious spine_gen bumps (9,000 elements)
    chk("reg R5 P1#2A slice |= [1] 9k", ["-nc", "[range(9000)|[0]] | .[][0:1] |= [1] | length"], "")
    chk("reg R5 P1#2B slice += [1] 9k", ["-nc", "[range(9000)|[0]] | .[][0:1] += [1] | length"], "")
    chk("reg R5 P1#2C slice |= [[1]] 9k", ["-nc", "[range(9000)|[[0]]] | .[][0:1] |= [[1]] | length"], "")

    # R5 P2 #3: Reject invalid keys when indexing null (bool, null, array; accept str, num, obj)
    chk("reg R5 P2#3A null nth false", ["-nc", "null | nth(false)"], "")
    chk("reg R5 P2#3B null nth null", ["-nc", "null | nth(null)"], "")
    chk("reg R5 P2#3C null nth arr", ["-nc", "null | nth([1])"], "")
    chk("reg R5 P2#3D null nth obj {}", ["-nc", "null | nth({})"], "")
    chk("reg R5 P2#3E null[false]", ["-nc", "null[false]"], "")
    chk("reg R5 P2#3F null[null]", ["-nc", "null[null]"], "")
    chk("reg R5 P2#3G null[[1]]", ["-nc", "null[[1]]"], "")
    chk("reg R5 P2#3H null[{}]", ["-nc", "null[{}]"], "")

    # R5 P2 #4: Exact jq negative fractional slice bounds (arrays & strings)
    chk("reg R5 P2#4A slice 0:-0.5", ["-nc", "[1,2,3] | nth({start:0,end:-0.5})"], "")
    chk("reg R5 P2#4B slice -0.5:2", ["-nc", "[1,2,3] | nth({start:-0.5,end:2})"], "")
    chk("reg R5 P2#4C slice 0.5:2.5", ["-nc", "[1,2,3] | nth({start:0.5,end:2.5})"], "")
    chk("reg R5 P2#4D slice -1.5:-0.5", ["-nc", "[1,2,3] | nth({start:-1.5,end:-0.5})"], "")
    chk("reg R5 P2#4E slice -0.1:", ["-nc", "[1,2,3] | .[-0.1:]"], "")
    chk("reg R5 P2#4F str 0:-0.5", ["-nc", '"abc" | .[0:-0.5]'], "")
    chk("reg R5 P2#4G str -0.5:2", ["-nc", '"abc" | .[-0.5:2]'], "")

    # R5 P2 #5: Nonterminal float index truncation in delpaths
    chk("reg R5 P2#5A delpaths [-0.5,0]", ["-nc", "[[1,2]] | delpaths([[-0.5,0]])"], "")
    chk("reg R5 P2#5B delpaths [-0.5]", ["-nc", "[1,2] | delpaths([[-0.5]])"], "")
    chk("reg R5 P2#5C delpaths [-1.5,0]", ["-nc", "[[1,2],[3,4]] | delpaths([[-1.5,0]])"], "")

    # R5 P2 #6: getpath slice-object & null-key validation
    chk("reg R5 P2#6A getpath start only", ["-nc", "[1,2] | getpath([{start:0}])"], "")
    chk("reg R5 P2#6B getpath {}", ["-nc", "[1,2] | getpath([{}])"], "")
    chk("reg R5 P2#6C getpath extra key", ["-nc", "[1,2] | getpath([{start:0,end:1,x:1}])"], "")
    chk("reg R5 P2#6D getpath null false", ["-nc", "null | getpath([false])"], "")
    chk("reg R5 P2#6E getpath null {}", ["-nc", "null | getpath([{}])"], "")

    # R5 P2 #7: Exact negativity check in 2-arg nth (-1e-500 < 0 -> exit 5, -0 == 0 -> ok)
    chk("reg R5 P2#7A nth -1e-500", ["-nc", "nth(-1e-500;42)"], "")
    chk("reg R5 P2#7B nth -0", ["-nc", "nth(-0;42)"], "")
    chk("reg R5 P2#7C nth 1e-500", ["-nc", "nth(1e-500;42)"], "")

    # R5 P2 #8: O(N + M) overlapping terminal slice deletion via difference array (32K slices)
    t_os0 = time.perf_counter()
    rc_os, out_os, _ = run_tool([str(DEWJQ), "-nc", "[range(32000)] | delpaths([[0]]+[range(32000)|[{start:.,end:null}]]) | length"], b"", timeout=5.0)
    dt_os = time.perf_counter() - t_os0
    assert rc_os == 0 and out_os == b"0\n" and dt_os < 0.5, f"reg R5 P2#8 32K overlap slices failed: rc={rc_os} out={out_os!r} dt={dt_os:.3f}s"
    count += 1

    # --- 15. Permanent Round 6 Regression Suite (Exact O(1) Ancestor spine_gen + getpath/path parity!) ---
    # R6 P1 #1: Nested slice updates never corrupt shared siblings (arbitrary depth)
    chk("reg R6 P1#1 nested slice cow", ["-nc", "[[[1]]] | (.[0][0:1][0][0], .[0:1], .[0][0][0]) |= .+. "], "")
    chk("reg R6 P1#1 deep nested slice cow", ["-nc", "[[[[1]]]] | (.[0][0][0:1][0][0], .[0:1], .[0][0][0][0]) |= .+. "], "")

    # R6 P1 #2: Ordinary array updates stay strictly O(N) even when elements have >64 items
    chk("reg R6 P1#2A 65x9000 |= [1]", ["-nc", "[range(65)] as $a | [range(9000)|$a] | .[] |= [1] | length"], "")
    chk("reg R6 P1#2B 65x9000 += [1]", ["-nc", "[range(65)] as $a | [range(9000)|$a] | .[] += [1] | length"], "")

    # R6 P2 #3: getpath continues validating remaining segments after hitting null
    chk("reg R6 P2#3A null getpath x,false", ["-nc", 'null | getpath(["x",false])'], "")
    chk("reg R6 P2#3B null getpath x,null", ["-nc", 'null | getpath(["x",null])'], "")
    chk("reg R6 P2#3C null getpath x,[1]", ["-nc", 'null | getpath(["x",[1]])'], "")
    chk("reg R6 P2#3D {} getpath a,false", ["-nc", '{} | getpath(["a",false])'], "")
    chk("reg R6 P2#3E null getpath x,{}", ["-nc", 'null | getpath(["x",{}])'], "")

    # R6 P2 #4: getpath supports string slice objects and array-subsequence keys
    chk("reg R6 P2#4A str getpath slice", ["-nc", '"abc" | getpath([{start:0,end:1}])'], "")
    chk("reg R6 P2#4B str getpath bad slice", ["-nc", '"abc" | getpath([{start:0}])'], "")
    chk("reg R6 P2#4C arr getpath subarr", ["-nc", "[1,2] | getpath([[1]])"], "")
    chk("reg R6 P2#4D arr getpath subarr+idx", ["-nc", "[1,2,1,2] | getpath([[1,2], 1])"], "")

    # R6 P2 #5: path(...) and del(...) validate index key types on null & containers
    chk("reg R6 P2#5A null path .[false]", ["-nc", "null | path(.[false])"], "")
    chk("reg R6 P2#5B null del .[false]", ["-nc", "null | del(.[false])"], "")
    chk("reg R6 P2#5C null path .[false]?", ["-nc", "null | path(.[false]?)"], "")
    chk("reg R6 P2#5D null path .[null]", ["-nc", "null | path(.[null])"], "")
    chk("reg R6 P2#5E null path .[[1]]", ["-nc", "null | path(.[[1]])"], "")
    chk("reg R6 P2#5F null path .[{}]", ["-nc", "null | path(.[{}])"], "")
    chk("reg R6 P2#5G {} path .a[false]", ["-nc", "{} | path(.a[false])"], "")
    chk("reg R6 P2#5H [1] path .[0][false]", ["-nc", "[1] | path(.[0][false])"], "")

    # --- 16. Permanent Round 7 Regression Suite (3 P1 + 3 P2 final polish!) ---
    # R7 P1 #1: Optional piped paths never leak intermediate LHS paths on RHS error
    chk("reg R7 P1#1A del opt pipe", ["-nc", '{"a":null} | del((.a | .[false])?)'], "")
    chk("reg R7 P1#1B upd opt pipe", ["-nc", '{"a":null} | ((.a | .[false])?) |= 42'], "")
    chk("reg R7 P1#1C path opt pipe partial", ["-nc", '{"a":null,"b":null} | [path(((.a,.b) | .[0,false])?)]'], "")

    # R7 P1 #2: Multi-slice row updates stay O(N) while preserving deep slice CoW aliasing
    chk("reg R7 P1#2A 9k multi-slice |=", ["-nc", "[range(9000)|[0,0]] | (.[] | (.[0:1],.[1:2])) |= [1] | length"], "")
    chk("reg R7 P1#2B 9k multi-slice +=", ["-nc", "[range(9000)|[0,0]] | (.[] | (.[0:1],.[1:2])) += [1] | length"], "")
    chk("reg R7 P1#2C 10lvl nested slice cow", ["-nc", "reduce range(10) as $i (1; [.]) | (.[0][0:1][0][0], .[0:1], .[0][0][0]) |= .+. | length"], "")

    # R7 P1 #3: Base slice materialized ONCE in path(.[0:9000][range(9000)])
    t_sp0 = time.perf_counter()
    rc_sp, out_sp, _ = run_tool([str(DEWJQ), "-nc", "[range(9000)] | [path(.[0:9000][range(9000)])] | length"], b"", timeout=5.0)
    dt_sp = time.perf_counter() - t_sp0
    assert rc_sp == 0 and out_sp == b"9000\n" and dt_sp < 0.5, f"reg R7 P1#3 9k slice path failed: rc={rc_sp} out={out_sp!r} dt={dt_sp:.3f}s"
    count += 1

    # R7 P2 #4: Open-ended slice path objects always include both "start" and "end" keys
    chk("reg R7 P2#4A path .[:1]", ["-nc", "[1,2] | path(.[:1])"], "")
    chk("reg R7 P2#4B path .[1:]", ["-nc", "[1,2] | path(.[1:])"], "")
    chk("reg R7 P2#4C path .[:1][[1]] len", ["-nc", "[1,2] | path(.[:1][[1]]) | length"], "")

    # R7 P2 #5: Nested index errors preserve earlier completed paths
    chk("reg R7 P2#5A null path .[0,false][0]?", ["-nc", "null | path(.[0,false][0])?"], "")
    chk("reg R7 P2#5B null path .[0,false]?", ["-nc", "null | [path(.[0,false])?]"], "")

    # R7 P2 #6: getpath preserves completed results emitted before an invalid path or arg error
    chk("reg R7 P2#6A getpath partial?", ["-nc", 'null | [getpath([],["x",false])?]'], "")
    chk("reg R7 P2#6B try getpath partial", ["-nc", 'try (null | getpath([],["x",false])) catch "err"'], "")
    chk("reg R7 P2#6C try getpath arg err", ["-nc", 'try (null | getpath([],error("e"))) catch .'], "")

    # --- 17. Permanent Round 8 Regression Suite (localized clear_gen_subtree + (val, path) stream!) ---
    # R8 P1 #1: select(pred) inside path(...) emits completed truthy paths before error
    chk("reg R8 P1#1A del select non-empty", ["-nc", '{"a":["b"],"b":2} | del((.a | select(getpath([],[false])))?)'], "")
    chk("reg R8 P1#1B del select empty arr", ["-nc", '{"a":[],"b":2} | del((.a | select(getpath([],[false])))?)'], "")
    chk("reg R8 P1#1C select multi true+err", ["-nc", '{"a":1} | [path((.a | select(true,true,error("x")))?)]'], "")

    # R8 P1 #2: Exact jq base[idx] order (idx outer, base inner) stops on base error
    chk("reg R8 P1#2A del .[0,false][0,1]?", ["-nc", "[[1,2]] | del((. | .[0,false][0,1])?)"], "")
    chk("reg R8 P1#2B upd .[0,false][0,1]?", ["-nc", "[[1,2]] | ((. | .[0,false][0,1])?) |= 42"], "")

    # R8 P1 #3: Localized djq_clear_gen_subtree keeps nested row slice updates strictly O(N)
    chk("reg R8 P1#3A 9k [[0,0]] |= [1]", ["-nc", "[range(9000)|[[0,0]]] | (.[] | (.[0][0:1],.[0:1])) |= [1] | length"], "")
    chk("reg R8 P1#3B 9k [[0,0]] += [1]", ["-nc", "[range(9000)|[[0,0]]] | (.[] | (.[0][0:1],.[0:1])) += [1] | length"], "")
    chk("reg R8 P1#3C 9k [[0,0]] |= .+.", ["-nc", "[range(9000)|[[0,0]]] | (.[] | (.[0][0:1],.[0:1])) |= .+. | length"], "")

    # R8 P1 #4: Carried (val, path) avoids rematerializing base slices across pipes/chained indexes
    t_cp0 = time.perf_counter()
    rc_cp, out_cp, _ = run_tool([str(DEWJQ), "-nc", "[range(9000)] | [path(.[0:9000][range(9000)] | .)] | length"], b"", timeout=5.0)
    dt_cp = time.perf_counter() - t_cp0
    assert rc_cp == 0 and out_cp == b"9000\n" and dt_cp < 0.5, f"reg R8 P1#4A 9k piped slice path failed: rc={rc_cp} out={out_cp!r} dt={dt_cp:.3f}s"
    count += 1
    chk("reg R8 P1#4B 9k chained idx path", ["-nc", "[range(9000)|[.]] | [path(.[0:9000][range(9000)][0])] | length"], "")

    # R8 P2 #5: Index expression evaluated BEFORE base in path(base[idx])
    chk("reg R8 P2#5 empty[error]", ["-nc", 'null | [try path(empty[error("x")]) catch .]'], "")

    # R8 P2 #6: EX_ITER preserves completed paths before base error
    chk("reg R8 P2#6 path .[0,false][]?", ["-nc", "[[1,2]] | [path(.[0,false][])?]"], "")

    # R8 P2 #7: EX_SLICE streams all bound combinations & preserves completed paths before error
    chk("reg R8 P2#7A path .[(0,err):1]?", ["-nc", '[1,2] | [path(.[(0,error("e")):1])?]'], "")
    chk("reg R8 P2#7B path .[0:(1,err)]?", ["-nc", '[1,2] | [path(.[0:(1,error("e"))])?]'], "")
    chk("reg R8 P2#7C path .[(0,1):(1,2)]", ["-nc", "[1,2] | path(.[(0,1):(1,2)])"], "")
    chk("reg R8 P2#7D path .[(0,1):2]", ["-nc", "[1,2] | [path(.[(0,1):2])]"], "")
    chk("reg R8 P2#7E path .[0,false][0:1]?", ["-nc", "[[1,2]] | [path(.[0,false][0:1])?]"], "")

    # --- 18. Permanent Round 9 Regression Suite (grouped (e)?, lazy terminal slice/subarr, exact errors!) ---
    # R9 P1 #1: Grouped (e)? != postfix .a? / .[0:1]? / .[]?
    chk("reg R9 P1#1A del((.[].a)?)", ["-nc", '[1,{"a":2}] | del((.[].a)?)'], "")
    chk("reg R9 P1#1B del(.[].a?)", ["-nc", '[1,{"a":2}] | del(.[].a?)'], "")
    chk("reg R9 P1#1C ((.[][0:1])?) |= [9]", ["-nc", "[1,[2]] | ((.[][0:1])?) |= [9]"], "")
    chk("reg R9 P1#1D (.[][0:1]?) |= [9]", ["-nc", "[1,[2]] | (.[][0:1]?) |= [9]"], "")
    chk("reg R9 P1#1E 1 | del((.a[])?)", ["-nc", "1 | del((.a[])?)"], "")
    chk("reg R9 P1#1F 1 | del(.a[]?)", ["-nc", "1 | del(.a[]?)"], "")
    chk("reg R9 P1#1G [(.[].a)?]", ["-nc", '[1,{"a":2}] | [(.[].a)?]'], "")
    chk("reg R9 P1#1H [.[].a?]", ["-nc", '[1,{"a":2}] | [.[].a?]'], "")

    # R9 P1 #2: Lazy need_val avoids materializing terminal slices & array subsequences (9K/4.2K O(N) RAM!)
    chk("reg R9 P1#2A 9k slice key path", ["-nc", "[range(9000)] | [path(.[range(9000) | {start:0,end:9000}])] | length"], "")
    chk("reg R9 P1#2B 9k iter slice path", ["-nc", "[range(9000)] as $a | [range(9000)|$a] | [path(.[][0:9000])] | length"], "")
    chk("reg R9 P1#2C 4.2k subarr path", ["-nc", "[range(4200)|1] | [path(.[range(4200) | [1]])] | length"], "")
    chk("reg R9 P1#2D 9k slice+pipe+dot", ["-nc", "[range(9000)] | [path(.[range(9000) | {start:0,end:9000}] | .)] | length"], "")

    # R9 P2 #3: Exact jq 1.8.2 type-specific error strings in path(...)
    chk("reg R9 P2#3A 1 | path(.a)", ["-nc", "1 | try path(.a) catch ."], "")
    chk("reg R9 P2#3B true | path(.a)", ["-nc", "true | try path(.a) catch ."], "")
    chk("reg R9 P2#3C [1] | path(.a)", ["-nc", "[1] | try path(.a) catch ."], "")
    chk("reg R9 P2#3D 1 | path(.[0:1])", ["-nc", "1 | try path(.[0:1]) catch ."], "")
    chk("reg R9 P2#3E {} | path(.[0:1])", ["-nc", "{} | try path(.[0:1]) catch ."], "")
    chk("reg R9 P2#3F {} | path(.[0])", ["-nc", "{} | try path(.[0]) catch ."], "")

    # --- 19. Permanent Round 10 Regression Suite (postfix partial results, |.|. lazy, exact trunc/slice errs!) ---
    # R10 P1 #1: Ordinary postfix evaluators preserve completed results before propagating base error
    chk("reg R10 P1#1A field chain", ["-nc", '[{"a":{"b":1}},1] | [(.[].a.b)?]'], "")
    chk("reg R10 P1#1B idx chain", ["-nc", "[[[1]],1] | [(.[][0][0])?]"], "")
    chk("reg R10 P1#1C iter chain", ["-nc", "[[[1,2]],1] | [(.[][0][])?]"], "")
    chk("reg R10 P1#1D slice chain", ["-nc", "[[[1,2]],1] | [(.[][0][0:1])?]"], "")
    chk("reg R10 P1#1E idx err+base ok", ["-nc", "[1,2] | [(.[0,false])?]"], "")
    chk("reg R10 P1#1F slice bound+err", ["-nc", '[1,2] | [(.[(0,error("e")):1])?]'], "")

    # R10 P1 #2: Recursive djq_path_is_ident_chain keeps chained | . | . pipes lazy
    chk("reg R10 P1#2A pipe .|.", ["-nc", "[range(9000)] | [path(.[range(9000)|{start:0,end:9000}] | . | .)] | length"], "")
    chk("reg R10 P1#2B pipe (.|.)?", ["-nc", "[range(9000)] | [path(.[range(9000)|{start:0,end:9000}] | (. | .)?)] | length"], "")
    chk("reg R10 P1#2C pipe .,.", ["-nc", "[range(9000)] | [path(.[range(9000)|{start:0,end:9000}] | ., .)] | length"], "")
    chk("reg R10 P1#1G try iter err", ["-nc", "[[1],2] | [try (.[][]) catch .]"], "")

    # R10 P2 #3: Exact jq 1.8.2 invalid slice bound/object error messages
    chk("reg R10 P2#3A [] slice str", ["-nc", '[] | try path(.["a":2]) catch .'], "")
    chk("reg R10 P2#3B str slice str", ["-nc", '"" | try path(.["a":2]) catch .'], "")
    chk("reg R10 P2#3C [] slice {}", ["-nc", "[] | try path(.[{}]) catch ."], "")
    chk("reg R10 P2#3D str slice {}", ["-nc", '"" | try path(.[{}]) catch .'], "")
    chk("reg R10 P2#3E [] slice start only", ["-nc", '[] | try path(.[{"start":0}]) catch .'], "")
    chk("reg R10 P2#3F null slice str", ["-nc", 'null | try path(.["a":2]) catch .'], "")

    # R10 P2 #4: Exact jq 1.8.2 jv_dump_string_trunc(30) key truncation in djq_err_cannot_index
    chk("reg R10 P2#4A key len 27", ["-nc", '1 | try path(.["a"*27]) catch .'], "")
    chk("reg R10 P2#4B key len 28", ["-nc", '1 | try path(.["a"*28]) catch .'], "")
    chk("reg R10 P2#4C key len 250", ["-nc", '1 | try path(.["a"*250]) catch .'], "")
    chk("reg R10 P2#4D long obj key", ["-nc", "1 | try path(.[{a:1,b:2,c:3,d:4,e:5}]) catch ."], "")
    chk("reg R10 P2#4E long arr key", ["-nc", "1 | try path(.[[1,2,3,4,5,6,7,8,9,10,11,12,13]]) catch ."], "")
    chk("reg R10 P2#4F utf8 fit", ["-nc", '1 | try path(.["a"*20 + "😀" + "b"*10]) catch .'], "")
    chk("reg R10 P2#4G utf8 split", ["-nc", '1 | try path(.["a"*23 + "😀" + "b"*10]) catch .'], "")
    chk("reg R10 P2#4H escape key", ["-nc", '1 | try path(.["a"*23 + "\\"" + "b"*10]) catch .'], "")
    chk("reg R10 P2#4I long num key", ["-nc", "1 | try path(.[12345678901234567890123456789012345]) catch ."], "")

    # --- 20. Permanent Round 11 Regression Suite (zero-arena EX_INDEX / EX_SLICE LIFO scratch!) ---
    chk("reg R11 P1#1A 1M nested index", ["-nc", "[[[[[[[[1]]]]]]]] | [range(1000000) as $i | .[0][0][0][0][0][0][0][0]] | length"], "")
    chk("reg R11 P1#1B 3.4M str slice", ["-nc", '"abc" | [range(3400000) as $i | .[0:1]] | length'], "")
    chk("reg R11 P1#1C 500K multi-idx", ["-nc", "[1,2] | [range(500000) as $i | .[0,1]] | length"], "")
    chk("reg R11 P1#1D 500K multi-slice", ["-nc", '"abc" | [range(500000) as $i | .[(0,1):2]] | length'], "")

    print(f"  [ok] {count} curated & regression tests passed 100% byte-for-byte identical to /usr/bin/jq!")
    return count


def gen_random_json(rng: random.Random, depth: int = 0):
    if depth >= 3:
        kind = rng.choice(["null", "bool", "int", "float", "str"])
    else:
        kind = rng.choices(
            ["null", "bool", "int", "float", "str", "arr", "obj"],
            weights=[1, 2, 4, 3, 4, 3, 3],
        )[0]
    if kind == "null":
        return None
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "int":
        return rng.choice([0, -1, 1, 42, -999, rng.randint(-100000, 100000)])
    if kind == "float":
        return rng.choice([0.5, -0.25, 1.5, 3.14159, 1e-4, 1e-6, 1e10, round(rng.uniform(-100, 100), 3)])
    if kind == "str":
        alphabet = ["a", "b", "c", "X", "Y", "0", " ", "\t", "\n", '"', "\\", "/", "é", "😀", "日本"]
        return "".join(rng.choices(alphabet, k=rng.randint(0, 12)))
    if kind == "arr":
        return [gen_random_json(rng, depth + 1) for _ in range(rng.randint(0, 5))]
    keys = ["a", "b", "c", "k", "x", "y", "z", "num", "a b"]
    return {rng.choice(keys): gen_random_json(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def gen_composed_filter(rng: random.Random) -> str:
    """Generate a random valid multi-stage composed jq filter."""
    stages = [
        ".",
        "if type == \"array\" then sort | unique else . end",
        "if type == \"array\" then reverse else . end",
        "if type == \"array\" then map(select(. != null)) else . end",
        "if type == \"array\" then flatten(1) else . end",
        "if type == \"object\" then with_entries(.key = \"k_\" + .key) else . end",
        "if type == \"object\" then del(.a) | .z = 1 else . end",
        "if type == \"object\" then to_entries | map(.key) | sort else . end",
        "if type == \"string\" then ascii_downcase | @uri else . end",
        "if type == \"string\" then @base64 | @base64d else . end",
        "if type == \"number\" then floor + (round - ceil) else . end",
        "if type == \"array\" then reduce .[] as $x (0; . + (if ($x|type) == \"number\" then $x else 1 end)) else . end",
        "if type == \"array\" then [foreach .[] as $x (0; . + 1; [., ($x|type)])] else . end",
        "try (.a? // .[0]? // .) catch \"err\"",
        "[.. | scalars?]",
        "tojson | fromjson",
    ]
    k = rng.randint(2, 4)
    return " | ".join(rng.sample(stages, k))


def run_differential_fuzz(n_cases: int = 1500, n_composed: int = 500) -> int:
    rng = random.Random(20270101)
    filters = [
        ".",
        "type",
        "length? // -1",
        "tostring",
        "tojson",
        "tojson | fromjson",
        "[..]",
        "[paths]",
        "[paths(scalars)]",
        "if type == \"array\" then sort | unique | reverse elif type == \"object\" then keys else . end",
        "if type == \"array\" then [.[0], .[-1], .[1:3], length] elif type == \"object\" then to_entries | from_entries else . end",
        "if type == \"string\" then [length, utf8bytelength, ascii_downcase, ascii_upcase, split(\"a\")] else . end",
        "if type == \"number\" then [floor, ceil, round, fabs, . + 1.5, . * 2] else . end",
        "if type == \"object\" then del(.a, .k) | .new = 42 elif type == \"array\" then map(select(. != null)) else . end",
        "if type == \"array\" then [min, max, add?] else . end",
        "if type == \"object\" then with_entries(.key = \"p_\" + .key) else . end",
        "if type == \"array\" then flatten(1) else . end",
        "try (.a // .b // .[0] // .) catch \"err\"",
    ]
    flag_sets = [["-c"], ["-S", "-c"], [], ["--tab"], ["-r"]]

    for i in range(n_cases):
        obj = gen_random_json(rng, 0)
        raw = json.dumps(obj, ensure_ascii=(i % 3 == 0)).encode("utf-8")
        filt = filters[i % len(filters)]
        flags = flag_sets[i % len(flag_sets)]
        assert_same(f"diff-fuzz #{i} {flags} {filt}", [*flags, filt], raw)

    for i in range(n_composed):
        obj = gen_random_json(rng, 0)
        raw = json.dumps(obj, ensure_ascii=(i % 2 == 0)).encode("utf-8")
        filt = gen_composed_filter(rng)
        assert_same(f"composed-fuzz #{i} {filt}", ["-c", filt], raw)

    total = n_cases + n_composed
    print(f"  [ok] {total} randomized JSON & composed-filter differential fuzz tests passed 100% byte-for-byte vs /usr/bin/jq!")
    return total


def run_malformed_fuzz(n_cases: int = 2500) -> int:
    rng = random.Random(99912345)
    bad_inputs: list[tuple[str, bytes]] = [
        ("deep [x100000", b"[" * 100000),
        ("deep [x100000+]", b"[" * 100000 + b"]" * 100000),
        ("deep {x100000", b'{"a":' * 100000),
        ("deep [x10001 balanced", b"[" * 10001 + b"]" * 10001),
        ("leading zero 01", b"01"),
        ("leading zero -01", b"-01"),
        ("leading plus +1", b"+1"),
        ("bare minus -", b"-"),
        ("trailing dot 1.", b"1."),
        ("dot exp 1.e5", b"1.e5"),
        ("leading dot .5", b".5"),
        ("bad exp 1e", b"1e"),
        ("bad exp 1e+", b"1e+"),
        ("bad exp 1e-", b"1e-"),
        ("trailing comma arr", b"[1,2,]"),
        ("trailing comma obj", b'{"a":1,}'),
        ("unquoted key", b"{a:1}"),
        ("single quoted str", b"'hello'"),
        ("missing colon", b'{"a" 1}'),
        ("missing comma arr", b"[1 2]"),
        ("missing comma obj", b'{"a":1 "b":2}'),
        ("raw NUL in str", b'"a\x00b"'),
        ("raw newline in str", b'"a\nb"'),
        ("raw tab in str", b'"a\tb"'),
        ("raw 0x1f in str", b'"a\x1fb"'),
        ("unterminated str", b'"hello'),
        ("bad escape \\x", b'"\\x41"'),
        ("bad escape \\a", b'"\\a"'),
        ("bad unicode \\u123", b'"\\u123"'),
        ("bad unicode \\uZZZZ", b'"\\uZZZZ"'),
        ("lone high surrogate EOF", b'"\\uD800"'),
        ("lone high surrogate + ascii", b'"\\uD800x"'),
        ("high surrogate + non-low", b'"\\uD800\\u0041"'),
        ("invalid UTF-8 0xFF", b'"\xff"'),
        ("invalid UTF-8 overlong", b'"\xc0\x80"'),
        ("invalid UTF-8 surrogate bytes", b'"\xed\xa0\x80"'),
        ("invalid UTF-8 truncated 3B", b'"\xe2\x82"'),
        ("bare NaN", b"NaN"),
        ("bare Infinity", b"Infinity"),
        ("bare undefined", b"undefined"),
        ("truncated true", b"tru"),
        ("truncated false", b"fals"),
        ("truncated null", b"nul"),
        ("trailing garbage after num", b"123abc"),
        ("trailing garbage after true", b"truefalse"),
        ("extra closing ]", b"[1]]"),
        ("extra closing }", b'{"a":1}}'),
        ("mismatched [}", b"[1}"),
        ("mismatched {]", b'{"a":1]'),
    ]

    # Generate 2,450+ mutated / adversarial random malformed inputs
    seeds = [
        b'{"a":[1,2,3],"b":"hello\\nworld","c":true}',
        b'[{"x":1.5e-3},{"y":"\\uD83D\\uDE00"}]',
        b'[[[[[[[[[[1]]]]]]]]]]',
        b'"abcdefghijklmnopqrstuvwxyz0123456789\\u0041"',
    ]
    while len(bad_inputs) < n_cases:
        idx = len(bad_inputs)
        mode = idx % 6
        if mode == 0:
            # Truncate valid JSON inside a structure/string
            base = rng.choice(seeds)
            cut = rng.randint(1, len(base) - 1)
            cand = base[:cut]
        elif mode == 1:
            # Inject illegal control byte inside string
            cand = b'"' + b"a" * rng.randint(0, 70) + bytes([rng.randint(0, 31)]) + b"b" * rng.randint(0, 40) + b'"'
        elif mode == 2:
            # Bad number syntax
            cand = rng.choice([b"0", b"-0", b"1.", b"1e", b"00", b"-00", b"+", b"."]) + bytes(str(rng.randint(0, 999)), "ascii")
            if cand in (b"0", b"-0"):
                cand = b"00"
        elif mode == 3:
            # Unmatched brackets/braces
            cand = b"".join(rng.choices([b"[", b"]", b"{", b"}", b":", b",", b'"'], k=rng.randint(3, 60)))
        elif mode == 4:
            # Random invalid escape inside string
            bad_esc = rng.choice(b"acdeghijklmopqsvwxyz0123456789'")
            cand = b'"' + b"x" * rng.randint(0, 50) + b"\\" + bytes([bad_esc]) + b'y"'
        else:
            # Random invalid UTF-8 bytes inside string
            bad_u8 = rng.choice([b"\x80", b"\xbf", b"\xc0\x80", b"\xc1\xbf", b"\xe0\x80\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xfe", b"\xff"])
            cand = b'"' + b"p" * rng.randint(0, 40) + bad_u8 + b"q" * rng.randint(0, 20) + b'"'

        # Only include inputs that are genuinely invalid JSON (skip accidental valid JSON)
        try:
            json.loads(cand.decode("utf-8"))
            # Check strict RFC 8259 edge cases Python json accepts (like NaN) or just skip
            continue
        except Exception:
            pass
        bad_inputs.append((f"malformed #{idx}", cand))

    for desc, payload in bad_inputs:
        rc, _, _ = run_tool([str(DEWJQ), "-c", "."], payload, timeout=5.0)
        if rc < 0:
            print(f"CRASH [{desc}]: killed by signal {-rc}! payload={payload[:100]!r}")
            sys.exit(1)
        if rc != 5:
            print(f"FAIL [{desc}]: expected parse error exit code 5, got rc={rc}! payload={payload[:100]!r}")
            sys.exit(1)

    # Also test depth 10000 succeeds cleanly without stack overflow!
    deep_ok = b"[" * 10000 + b"1" + b"]" * 10000
    rc, out, _ = run_tool([str(DEWJQ), "-c", "."], deep_ok, timeout=5.0)
    assert rc == 0 and out == deep_ok + b"\n", f"depth 10000 valid JSON failed: rc={rc}"

    print(f"  [ok] {len(bad_inputs)} malformed/adversarial/deep-nesting fuzz inputs cleanly rejected (0 crashes, 0 hangs) + depth-10000 valid pass!")
    return len(bad_inputs)


def main() -> None:
    if not DEWJQ.exists():
        print(f"Missing binary: {DEWJQ}", file=sys.stderr)
        sys.exit(1)
    t0 = time.perf_counter()
    print("==> Running DewJQ exhaustive differential & fuzz test suite vs /usr/bin/jq")
    n_curated = run_curated_tests()
    n_diff = run_differential_fuzz(1500)
    n_bad = run_malformed_fuzz(2500)
    dt = time.perf_counter() - t0
    print(f"ALL {n_curated + n_diff + n_bad:,} TESTS PASSED IN {dt:.2f}s (curated={n_curated}, diff_fuzz={n_diff}, malformed_fuzz={n_bad})!")


if __name__ == "__main__":
    main()
