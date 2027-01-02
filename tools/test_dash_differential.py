#!/usr/bin/env python3
"""
GNU Bash 5.3 Differential Conformance & Randomized Script Fuzzer for DewOS `dash`.
Compares `build/dash/dash` directly against `/bin/bash` on:
  1. 180+ curated POSIX & GNU Bash 5.3 conformance tests covering every subsystem
  2. N randomized grammar-generated Bash scripts (default: 400) comparing stdout + exit code
"""
import argparse
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

DASH_BIN = os.path.abspath("build/dash/dash")
BASH_BIN = "/bin/bash"

CURATED_TESTS = [
    # 1. Quoting & Escapes
    ("quote_single", r"""echo 'hello $USER "world" \n'"""),
    ("quote_double", r"""x=world; echo "hello $x \"quoted\" \$x \\" """),
    ("quote_ansic", r"""printf '[%s]\n' $'a\tb\nc\x41\102'"""),
    ("quote_nested_dq", r"""unset x; echo "${x:-"a   b"}" """),
    ("quote_empty_args", r"""f() { echo "$#:$1:$2:$3"; }; f "" "x" ''"""),
    ("quote_line_cont", "echo hel\\\nlo"),
    ("quote_backslash_dq", r"""echo "a\$b\`c\"d\\e\f" """),
    ("quote_concat", r"""echo 'a'"b"c$'d'"""),

    # 2. Variables, Attributes, Declare, Unset
    ("var_basic", "a=1; b=hello; echo $a $b ${a}${b}"),
    ("var_append", "a=foo; a+=bar; a+=baz; echo $a"),
    ("var_int_attr", "declare -i n=2+3*4; n+=10; echo $n"),
    ("var_lower_upper", "declare -l lo=HeLLo; declare -u up=WoRLd; echo $lo $up"),
    ("var_readonly_block", "readonly r=42; r=99 2>/dev/null; echo $?:$r"),
    ("var_declare_plus_r", "readonly r=7; declare +r r 2>/dev/null; echo $?:$r"),
    ("var_declare_p", "x=hello; declare -p x"),
    ("var_nameref", "target=abc; declare -n ref=target; ref=xyz; echo $target:$ref"),
    ("var_unset_basic", "x=1; unset x; echo \"${x-UNSET}\""),
    ("var_unset_ro", "readonly r=1; unset r 2>/dev/null; echo $?:$r"),
    ("var_unset_func", "myf() { echo hi; }; unset myf; type -t myf 2>/dev/null; echo $?"),
    ("var_unset_invalid", "unset 123bad 2>/dev/null; echo $?"),
    ("var_unset_v_invalid", "unset -v 123bad 2>/dev/null; echo $?"),
    ("var_export_env", "export MY_DASH_ENV=ok123; /usr/bin/env | grep '^MY_DASH_ENV='"),
    ("var_prefix_env", "FOO=bar /usr/bin/env | grep '^FOO='; echo \"after=${FOO-UNSET}\""),

    # 3. Special Parameters & Shift
    ("spec_status", "true; a=$?; false; b=$?; echo $a:$b"),
    ("spec_argc_args", "set -- alpha beta gamma; echo \"$#|$1|$2|$3\""),
    ("spec_shift", "set -- a b c d e; shift; echo \"$#:$1\"; shift 2; echo \"$#:$1\""),
    ("spec_shift_err", "set -- a; shift 5 2>/dev/null; echo $?"),
    ("spec_at_dq", "f() { echo $#; for x in \"$@\"; do echo \"[$x]\"; done; }; f 'a b' '' 'c'"),
    ("spec_at_empty_dq", "f() { set -- \"$@\"; echo $#; }; f"),
    ("spec_star_dq_ifs", "IFS=:; set -- a b c; echo \"$*\""),
    ("spec_at_unquoted_empty", "set -- '' 'a' '' 'b' ''; set -- $@; echo \"$#:$1:$2\""),
    ("spec_set_plus", "set -- x y; set +; echo \"$#:$1:$2\""),
    ("spec_arg0_c", "echo $0:$1:$2"),  # tested via extra args below too

    # 4. Parameter Expansion
    ("pe_def_unset", "unset a; b=''; c=ok; echo \"${a-1}:${b-2}:${c-3}|${a:-1}:${b:-2}:${c:-3}\""),
    ("pe_alt", "unset a; b=''; c=ok; echo \"${a+1}:${b+2}:${c+3}|${a:+1}:${b:+2}:${c:+3}\""),
    ("pe_assign", "unset a; b=''; echo \"${a:=foo}:$a:${b:=bar}:$b\""),
    ("pe_assign_pat", "unset x; [[ '*' == ${x:='*'} ]] && echo ok:$x"),
    ("pe_len", "s='hello world'; echo ${#s}"),
    ("pe_slice_pos", "s=abcdefghij; echo ${s:2:4} ${s:5} ${s: -3} ${s:1:-2}"),
    ("pe_slice_dyn", "s=abcdefghij; i=2; n=4; echo ${s:$i:$n}"),
    ("pe_strip_prefix", "p=/usr/local/bin/dash; echo ${p#*/} ${p##*/}"),
    ("pe_strip_suffix", "p=archive.tar.gz; echo ${p%.*} ${p%%.*}"),
    ("pe_strip_lit_suffix", "f=hello.txt; echo ${f%.txt} ${f%.bak}"),
    ("pe_subst_first_all", "s=banana; echo ${s/a/o} ${s//a/o} ${s/#ba/BA} ${s/%na/NA}"),
    ("pe_subst_quoted_slash", "x=a/b/c; echo \"${x/\"/\"/-}\" \"${x//\"/\"/-}\""),
    ("pe_case_mod", "s=hello; echo ${s^} ${s^^}; t=WORLD; echo ${t,} ${t,,}"),
    ("pe_indirect", "a=b; b=42; echo ${!a}"),
    ("pe_prefix_names", "zz_one=1; zz_two=2; echo ${!zz_*}"),
    ("pe_pos_slice", "set -- a b c d e; echo \"${@:2:3}\" | cat; echo \"${@:4}\""),
    ("pe_pos_default", "set --; echo \"${@:-empty}\"; set -- x y; echo \"${@:+has}\""),

    # 5. Brace Expansion
    ("brace_comma", "echo pre{a,b,c}post"),
    ("brace_nested", "echo {a,b}{1,2}"),
    ("brace_deep", "echo {a,{b,c}}"),
    ("brace_seq_inc", "echo {1..6}"),
    ("brace_seq_dec", "echo {5..1}"),
    ("brace_seq_step", "echo {0..10..2} {10..0..3}"),
    ("brace_seq_pad", "echo {01..05}"),
    ("brace_seq_alpha", "echo {a..e} {e..a..2}"),
    ("brace_quoted_no", "echo '{a,b}' \"{1..3}\""),
    ("brace_off", "set +B; echo {a,b}"),

    # 6. Arithmetic
    ("arith_prec", "echo $((1 + 2 * 3 - 4 / 2)) $(( (1+2)*(3+4) ))"),
    ("arith_pow", "echo $((2 ** 0)) $((2 ** 10)) $((3 ** 4))"),
    ("arith_bitwise", "echo $(( (0xff & 0x0f) | (1 << 8) ^ 3 )) $(( ~0 ))"),
    ("arith_cmp_logic", "echo $((3 < 5)) $((5 < 3)) $((1 && 0)) $((0 || 5)) $((!0)) $((!5))"),
    ("arith_shortcircuit", "echo $((1 || 1/0)) $((0 && 1/0)) $((0 ? 1/0 : 99)) $((1 ? 77 : 1/0))"),
    ("arith_assign_inc", "a=5; echo $((a++)) $a $((++a)) $((a--)) $((--a)) $((a+=10))"),
    ("arith_comma", "echo $((a=3, b=4, a*a + b*b))"),
    ("arith_bases", "echo $((0x10)) $((010)) $((2#101010)) $((16#ff)) $((36#z)) $((64#_))"),
    ("arith_div_zero", "echo $((1/0)) 2>/dev/null; echo rc=$?"),
    ("arith_cmd", "(( 2 + 2 == 4 )); a=$?; (( 0 )); b=$?; echo $a:$b"),
    ("arith_let", "let 'x = 3 + 4' 'y = x * 2'; echo $x:$y:$?; let '0'; echo $?"),
    ("arith_neg_shift", "x=-100; echo $((x / 7)) $((x % 7))"),

    # 7. IFS Word Splitting
    ("ifs_default", "x='  a   b\tc  '; set -- $x; echo \"$#|$1|$2|$3\""),
    ("ifs_colon", "IFS=:; x='a:b::c:'; set -- $x; echo \"$#|$1|$2|$3|$4\""),
    ("ifs_empty", "IFS=''; x='a b c'; set -- $x; echo \"$#|$1\""),
    ("ifs_lit_no_split", "IFS=:; set -- a:b; echo \"$#|$1\""),
    ("ifs_mixed_lit_exp", "IFS=:; v='x:y'; set -- pre$v:post; echo \"$#|$1|$2\""),

    # 8. Indexed & Associative Arrays
    ("arr_lit", "a=(one two three); echo \"${#a[@]}|${a[0]}|${a[1]}|${a[2]}|${a[-1]}\""),
    ("arr_append", "a=(x y); a+=(z w); echo \"${a[@]}\""),
    ("arr_sparse", "a=([2]=two [5]=five [0]=zero); echo \"${!a[@]}|${a[@]}\""),
    ("arr_slice", "a=(p q r s t); echo \"${a[@]:1:3}|${a[@]:3}\""),
    ("arr_assign_str", "arr=(a b c); x=\"${arr[@]}\"; echo \"$x\""),
    ("arr_unset_elem", "a=(x y z); unset 'a[1]'; echo \"${#a[@]}|${!a[@]}|${a[@]}\""),
    ("arr_unset_all", "a=(x y z); unset 'a[@]'; echo \"${#a[@]}\""),
    ("arr_scalar_promote", "a=hello; a[1]=world; echo \"${a[0]}:${a[1]}\""),
    ("arr_assoc", "declare -A m; m[foo]=1; m[bar]=2; echo \"${#m[@]}|${m[foo]}|${m[bar]}\""),
    ("arr_assoc_lit", "declare -A m=([k1]=v1 [k2]=v2); echo \"${m[k1]}:${m[k2]}\""),
    ("arr_local_shadow", "a=(1 2 3); f() { local -a a; a[0]=99; echo in:${a[0]}; }; f; echo out:${a[0]}:${#a[@]}"),
    ("arr_tombstone_stress", "for ((i=0; i<4500; i++)); do a[$i]=1; unset \"a[$i]\"; done; a[7]=ok; echo \"${a[7]}\""),

    # 9. Control Flow & Loops
    ("ctrl_if_elif_else", "for n in 1 2 3; do if ((n==1)); then echo A; elif ((n==2)); then echo B; else echo C; fi; done"),
    ("ctrl_for_in", "for x in a b c; do printf '%s,' \"$x\"; done; echo"),
    ("ctrl_for_pos", "set -- p q r; for x; do printf '%s-' \"$x\"; done; echo"),
    ("ctrl_for_arith", "s=0; for ((i=1; i<=100; i++)); do ((s+=i)); done; echo $s"),
    ("ctrl_while_until", "i=0; while ((i<3)); do printf $i; ((i++)); done; until ((i==0)); do ((i--)); printf $i; done; echo"),
    ("ctrl_break_cont", "for i in 1 2 3 4 5; do if ((i==2)); then continue; fi; if ((i==4)); then break; fi; echo $i; done"),
    ("ctrl_break_2", "for i in 1 2 3; do for j in a b c; do echo $i$j; if [[ $j == b ]]; then break 2; fi; done; done; echo done"),
    ("ctrl_cont_2", "for i in 1 2; do for j in a b c; do if [[ $j == b ]]; then continue 2; fi; echo $i$j; done; done"),
    ("ctrl_loop_status_0iter", "false; while false; do echo no; done; echo $?"),
    ("ctrl_loop_status_last", "i=0; while ((i<2)); do ((i++)); false; done; echo $?"),
    ("ctrl_for_empty_nested", "for o in 1 2; do for i in ; do echo no; done; echo $o; done"),

    # 10. Case
    ("case_basic", "for w in foo bar baz; do case $w in foo) echo 1;; b?r) echo 2;; *) echo 3;; esac; done"),
    ("case_multi_pat", "case x in (a|x|z) echo hit;; esac"),
    ("case_fallthrough_sa", "case a in a) echo 1;& b) echo 2;; c) echo 3;; esac"),
    ("case_fallthrough_dsa", "case a in a) echo 1;;& a*) echo 2;;& b) echo 3;; esac"),
    ("case_dsa_status", "case a in a) false;;& b) echo no;; esac; echo $?"),
    ("case_last_no_dsemi", "case a in a) false\nesac; echo $?"),
    ("case_nomatch_status", "false; case z in a) echo no;; esac; echo $?"),
    ("case_pipe", "case x in a|if) echo no;; x) echo ok;; esac | tr a-z A-Z"),

    # 11. Functions & Recursion
    ("fn_basic", "add() { echo $(($1 + $2)); }; add 17 25"),
    ("fn_keyword", "function mul { echo $(($1 * $2)); }; mul 6 7"),
    ("fn_return", "f() { return 13; echo no; }; f; echo $?"),
    ("fn_local_dyn", "x=outer; g() { echo $x; }; f() { local x=inner; g; }; f; echo $x"),
    ("fn_recursion", "fib() { local n=$1; if ((n<=1)); then echo $n; else echo $(( $(fib $((n-1))) + $(fib $((n-2))) )); fi; }; fib 7"),
    ("fn_prefix_assign", "x=orig; f() { echo in:$x; }; x=temp f; echo out:$x"),

    # 12. Pipelines, Lists, Subshells, Async
    ("pipe_3stage", "printf 'c\\na\\nb\\n' | sort | tr a-z A-Z"),
    ("pipe_err", "{ echo out; echo err >&2; } |& sort"),
    ("pipe_status", "true | false | true; echo \"${PIPESTATUS[@]}\""),
    ("pipe_pipefail", "set -o pipefail; true | false | true; echo $?; true | true; echo $?"),
    ("list_and_or", "true && echo A || echo B; false && echo C || echo D"),
    ("list_negate", "! false; echo $?; ! true; echo $?"),
    ("list_negate_subshell", "!(false); echo $?; !(true); echo $?"),
    ("subshell_isolation", "x=1; (x=2; echo in:$x); echo out:$x"),
    ("group_shared", "x=1; { x=2; echo in:$x; }; echo out:$x"),
    ("async_wait", "(sleep 0.05; exit 7) & pid=$!; wait $pid; echo $?"),

    # 13. Redirections & Heredocs
    ("redir_herestr", "cat <<< 'hello world'"),
    ("redir_heredoc_exp", "x=42; cat <<EOF\nval=$x\nEOF"),
    ("redir_heredoc_quoted", "x=42; cat <<'EOF'\nval=$x\nEOF"),
    ("redir_heredoc_strip", "cat <<-EOF\n\t\tindented\n\tEOF"),
    ("redir_multi_heredoc", "cat <<A; cat <<B\nfirst\nA\nsecond\nB"),
    ("redir_dup_stderr", "{ echo O; echo E >&2; } 2>&1 | sort"),
    ("redir_file_rw", "f=$(mktemp); echo line1 > \"$f\"; echo line2 >> \"$f\"; cat < \"$f\"; rm -f \"$f\""),
    ("redir_noclobber", "f=$(mktemp); set -C; echo x > \"$f\" 2>/dev/null; echo rc=$?; echo y >| \"$f\"; cat \"$f\"; rm -f \"$f\""),
    ("redir_compound", "f=$(mktemp); for i in 1 2 3; do echo $i; done > \"$f\"; cat \"$f\"; rm -f \"$f\""),
    ("redir_exec_perm", "f=$(mktemp); (exec > \"$f\"; echo one; echo two); cat \"$f\"; rm -f \"$f\""),

    # 14. [[ ... ]] & test / [
    ("cond_str_glob", "[[ foobar == foo* && foobar != bar* ]] && echo ok"),
    ("cond_str_quoted_rhs", "[[ 'foo*' == 'foo*' && foobar != 'foo*' ]] && echo ok"),
    ("cond_str_lex", "[[ abc < abd && z > a ]] && echo ok"),
    ("cond_num", "[[ 10 -gt 2 && 5 -eq 5 && -3 -lt 0 ]] && echo ok"),
    ("cond_regex", "[[ 'user42@host' =~ ^([a-z]+)([0-9]+)@([a-z]+)$ ]] && echo \"${BASH_REMATCH[0]}|${BASH_REMATCH[1]}|${BASH_REMATCH[2]}|${BASH_REMATCH[3]}\""),
    ("cond_regex_long", "s=$(printf 'a%.0s' {1..200}); [[ \"$s\" =~ ^([a-z])+$ ]] && echo ok:${#BASH_REMATCH[0]}"),
    ("cond_regex_invalid", "[[ abc =~ '[' ]]; echo $?"),
    ("cond_regex_quoted_lit", "[[ 'a[b' =~ '[' ]]; echo $?"),
    ("cond_regex_unquoted_err", "[[ abc =~ [ ]]; echo $?"),
    ("cond_files", "[[ -d /tmp && -e /bin/sh && ! -f /nonexistent_xyz ]] && echo ok"),
    ("cond_var_set", "x=''; unset y; [[ -v x && ! -v y ]] && echo ok"),
    ("test_posix_3arg", "[ ! = ! ] && echo 1; [ '(' = '(' ] && echo 2; [ '(' -a ')' ] && echo 3"),
    ("test_posix_4arg", "[ ! a = b ] && echo 1; [ '(' -n x ')' ] && echo 2"),
    ("test_and_or", "[ 1 -eq 1 -a 2 -gt 1 ] && [ 1 -eq 2 -o a = a ] && echo ok"),

    # 15. Builtins
    ("bi_echo_flags", r"""echo -n "a"; echo -e "b\tc\nd"; echo -E 'x\ny'"""),
    ("bi_printf_fmt", r"""printf '%05d|%-5s|%.3s|%#08x|%.4d|%.0d\n' 42 hi abcdef 26 7 0"""),
    ("bi_printf_reuse", r"""printf '(%s)' a b c; echo"""),
    ("bi_printf_v", r"""printf -v out '%d+%d=%d' 2 3 5; echo "$out" """),
    ("bi_printf_q", r"""printf -v q '%q' "a b'c"; eval "echo $q" """),
    ("bi_printf_unknown_esc", r"""printf 'a\ b\n'"""),
    ("bi_read_basic", "printf 'one two three four\\n' | { read a b c; echo \"[$a][$b][$c]\"; }"),
    ("bi_read_esc", r"""printf 'a\ b c\n' | { read x y; echo "[$x][$y]"; }"""),
    ("bi_read_raw", r"""printf 'a\ b c\n' | { read -r x y; echo "[$x][$y]"; }"""),
    ("bi_read_n_delim", "printf 'ab\\ncd\\n' | { read -n 5 x; read -n 5 y; echo \"[$x][$y]\"; }"),
    ("bi_read_arr", "printf 'p q r\\n' | { read -a arr; echo \"${#arr[@]}:${arr[0]}:${arr[2]}\"; }"),
    ("bi_mapfile", "printf 'l1\\nl2\\nl3\\n' | { mapfile -t lines; echo \"${#lines[@]}|${lines[0]}|${lines[2]}\"; }"),
    ("bi_getopts", "set -- -a -b val -- rest; while getopts ':ab:' opt; do echo \"$opt:$OPTARG\"; done; shift $((OPTIND-1)); echo \"rem=$*\""),
    ("bi_trap_exit", "trap 'echo exiting:$?' EXIT; (exit 9)"),
    ("bi_type", "f() { :; }; type -t if f echo /bin/sh"),
    ("bi_cd_pwd", "d=$(pwd); cd /tmp; p1=$(pwd); cd - >/dev/null; p2=$(pwd); [[ $p1 == /tmp && $p2 == $d ]] && echo ok"),
    ("bi_pushd_popd", "d=$(pwd); pushd /tmp >/dev/null; p1=$(pwd); popd >/dev/null; p2=$(pwd); [[ $p1 == /tmp && $p2 == $d ]] && echo ok"),
    ("bi_eval", "cmd='echo $((3+4))'; eval \"$cmd\""),
    ("bi_source", "f=$(mktemp); echo 'SOURCED_VAR=\"hi:$1\"' > \"$f\"; . \"$f\" arg1; echo \"$SOURCED_VAR\"; rm -f \"$f\""),
    ("bi_command_builtin", "echo() { builtin echo \"wrapped:$*\"; }; echo hi; command echo raw"),
    ("bi_umask", "umask 027; umask"),

    # 16. Command Substitution
    ("cmdsub_basic", "echo \"[$(printf 'hi\\n\\n\\n')]\""),
    ("cmdsub_nested", "echo $(echo $(echo deep))"),
    ("cmdsub_backtick", "echo `echo bt_ok`"),
    ("cmdsub_case", "echo $(case x in x) echo case_sub;; esac)"),

    # 17. Globbing
    ("glob_dir", "d=$(mktemp -d); touch \"$d/b.txt\" \"$d/a.txt\" \"$d/.hid\"; (cd \"$d\" && echo *.txt); rm -rf \"$d\""),
    ("glob_nullglob", "d=$(mktemp -d); shopt -s nullglob; set -- \"$d\"/*.nope; echo $#; rm -rf \"$d\""),
    ("glob_dotglob", "d=$(mktemp -d); touch \"$d/.hid\" \"$d/vis\"; shopt -s dotglob; set -- \"$d\"/*; echo $#; rm -rf \"$d\""),
    ("glob_extglob", "shopt -s extglob; [[ foo == @(foo|bar) && baz == !(foo|bar) && aaa == +(a) ]] && echo ok"),

    # 18. set -e (errexit)
    ("errexit_basic", "set -e; echo before; false; echo after"),
    ("errexit_or", "set -e; false || echo recovered; echo after"),
    ("errexit_if", "set -e; if false; then echo no; fi; echo after"),
    ("errexit_negate", "set -e; ! false; echo after"),
    ("errexit_cond_and", "set -e; [[ a == b && c == d ]]; echo BAD"),
    ("errexit_subshell", "set -e; (false; echo BAD) || echo caught; echo ok"),
    ("errexit_fn_or", "set -e; f() { false; echo BAD; }; f || echo caught"),

    # 19. Neon Review #3 Regressions (P0/P1/P2)
    ("r3_break_status", "for x in 1 2; do if [ $x = 1 ]; then false; else break; fi; done; echo $?"),
    ("r3_cond_errexit_neg", "set -e; [[ ! -z hi ]]; echo OK"),
    ("r3_cond_errexit_or", "set -e; [[ 1 -eq 2 || 1 -eq 1 ]]; echo OK"),
    ("r3_deep_recursion", "f() { local n=$1; (( n <= 0 )) && return 0; f $(( n - 1 )); }; f 20; echo ok:$?"),
    ("r3_prefix_read_ifs", "IFS=: read a b <<< 'foo:bar'; echo \"a=$a b=$b\"; echo \"ifs=${IFS-U}\""),
    ("r3_prefix_eval", "FOO=42 eval 'echo $FOO'; echo \"after=$FOO\""),
    ("r3_prefix_eval_posix", "set -o posix; FOO=42 eval 'echo $FOO'; echo \"after=$FOO\""),
    ("r3_prefix_fn_order", "f() { echo \"$X\"; }; X=a; X=\"${X}b\" f; echo \"out=$X\""),
    ("r3_source_return", "f=$(mktemp); printf 'echo 1\\nreturn 7\\necho 2\\n' > \"$f\"; source \"$f\"; echo rc=$?; rm -f \"$f\""),
    ("r3_decl_arr_lit", "declare -a a=(x y z); echo \"${#a[@]}:${a[1]}\""),
    ("r3_local_arr_lit", "f() { local -a a=(p q); echo \"${#a[@]}:${a[1]}\"; }; f"),
    ("r3_arr_cmdsub_elem", "a=($((1 + 2)) $(echo 4 5)); echo \"${#a[@]}:${a[0]}:${a[1]}:${a[2]}\""),
    ("r3_arr_scalar_append", "a=old; a+=(new); echo \"${a[0]}:${a[1]}\""),
    ("r3_rematch_clear", "[[ abc123 =~ ([0-9]+) ]]; [[ xyz =~ ([0-9]+) ]]; echo \"[${BASH_REMATCH[0]}]\""),
    ("r3_assign_cmdsub_rc", "x=$(exit 42); echo $?"),
    ("r3_assign_cmdsub_errexit", "set -e; x=$(false); echo BUG"),
    ("r3_subshell_exit_trap", "( trap 'exit 7' EXIT; exit 0 ); echo $?"),
    ("r3_err_trap", "trap 'echo ERR:$?' ERR; false; true; echo done"),
    ("r3_redir_fail_errexit", "set -e; { echo hi; } >/nonexistent_dir_xyz/file 2>/dev/null; echo BUG"),
    ("r3_async_stdin_null", "f=$(mktemp); printf 'hello\\n' > \"$f\"; exec < \"$f\"; cat & wait $!; read x; echo \"got:$x\"; rm -f \"$f\""),
    ("r3_pipestatus_reset", "false | true; true; echo \"${PIPESTATUS[@]}\""),
    ("r3_cond_v_arr", "a=(x y); declare -A m=([k]=v); [[ -v a[1] && ! -v a[9] && -v m[k] && ! -v m[z] ]] && echo ok"),
    ("r3_cond_regex_dq", "[[ aXb =~ \"a.b\" ]]; echo $?; [[ 'a.b' =~ \"a.b\" ]]; echo $?"),
    ("r3_shebangless_args", "d=$(mktemp -d); f=\"$d/t.sh\"; printf 'echo \"${0##*/}:$1:$2\"\\n' > \"$f\"; chmod +x \"$f\"; \"$f\" hi there; rm -rf \"$d\""),
    ("r3_for_err_no_leak", "set -u; for x in $UNDEF 2>/dev/null; do :; done; set +u; for x in a b; do printf $x; done; echo"),
    ("r3_eval_dashdash", "eval -- 'echo dd_ok'"),
    ("r3_builtin_command", "builtin command echo bc_ok"),

    # 20. Neon Review #4 Regressions (P0/P1/P2)
    ("r4_arr_600_expand", "for ((i=0; i<600; i++)); do a[i]=$i; done; echo \"${#a[@]}:$(printf '%s\\n' \"${a[@]}\" | wc -l)\""),
    ("r4_arr_600_append", "for ((i=0; i<600; i++)); do a[i]=$i; done; a+=(600); echo \"${#a[@]}:${a[600]:-MISS}\""),
    ("r4_extglob_star_strip", "shopt -s extglob; x=foofooabc; y='a(foo)b'; echo \"${x##*(foo)}|${y##*(foo)}\""),
    ("r4_arr_octal_sub", "a[010]=hi; echo \"${a[010]}|${a[8]}|${a[10]:-U}\""),
    ("r4_prefix_plus_eval", "X=foo; X+=bar eval 'echo $X'; echo \"after=$X\""),
    ("r4_prefix_arr_shadow", "a=(1 2); a=scalar eval 'echo $a'; echo \"after=${a[0]}:${a[1]}\""),
    ("r4_prefix_eval_export", "FOO=bar eval '/bin/sh -c \"echo \\$FOO\"'; echo \"after=${FOO-U}\""),
    ("r4_readonly_arr_in_fn", "f() { readonly r=(1 2); }; f; echo \"${r[0]}:${r[1]}\""),
    ("r4_command_posix_no_persist", "set -o posix; X=old; X=new command :; echo \"$X\""),
    ("r4_cond_redir_err_once", "trap 'echo ERR' ERR; [[ 1 == 1 ]] < /nonexistent_xyz_r4 2>/dev/null; true"),
    ("r4_stdout_before_stderr", "{ echo first; cd /nonexistent_xyz_r4; } 2>&1 | head -n 1"),
]


def gen_random_script(rng):
    """Generate a valid, terminating, deterministic Bash script for differential fuzzing."""
    lines = []
    vars_pool = ["a", "b", "c", "x", "y", "s"]
    lines.append("a=3; b=7; c=0; x='foo_bar'; y='12:34::56'; s='hello'")

    n_stmts = rng.randint(4, 12)
    for _ in range(n_stmts):
        kind = rng.choice([
            "arith", "param_exp", "if", "for_list", "for_arith",
            "case", "array", "cond", "pipe", "func", "subshell", "printf"
        ])
        if kind == "arith":
            v = rng.choice(["a", "b", "c"])
            op = rng.choice(["+", "-", "*", "%", "|", "&", "^"])
            rhs = rng.choice(["1", "2", "3", "5", "a", "b", "(a+1)", "(b|1)"])
            if op == "%":
                rhs = rng.choice(["3", "5", "7", "((b&7)+1)"])
            lines.append(f"{v}=$(( {v} {op} {rhs} )); echo A:$a:$b:$c")
        elif kind == "param_exp":
            op = rng.choice([
                '${x#*_}', '${x##*_}', '${x%_*}', '${x%%_*}',
                '${x/o/O}', '${x//o/0}', '${x:1:4}', '${#x}',
                '${s^}', '${s^^}', '${undef:-def}', '${x:+alt}',
            ])
            lines.append(f'echo "P:{op}"')
        elif kind == "if":
            cmp_op = rng.choice(["-lt", "-le", "-gt", "-ge", "-eq", "-ne"])
            lines.append(f"if [[ $a {cmp_op} $b ]]; then c=$((c+1)); else c=$((c+2)); fi; echo I:$c")
        elif kind == "for_list":
            items = " ".join(rng.choice(["p", "q", "r", "1", "2", "'a b'"]) for _ in range(rng.randint(1, 4)))
            lines.append(f"for it in {items}; do printf '%s;' \"$it\"; done; echo")
        elif kind == "for_arith":
            lim = rng.randint(1, 8)
            lines.append(f"for ((k=0; k<{lim}; k++)); do ((c+=k)); done; echo F:$c")
        elif kind == "case":
            subj = rng.choice(["$x", "foo", "bar", "baz", "$a"])
            lines.append(f"case {subj} in foo*) echo C1;; b*) echo C2;; [0-9]*) echo C3;; *) echo C4;; esac")
        elif kind == "array":
            lines.append("arr=(p q r s); arr+=(t); echo \"R:${#arr[@]}:${arr[1]}:${arr[-1]}:${arr[@]:1:2}\"")
        elif kind == "cond":
            lines.append("[[ $x == foo* && $s =~ ^([a-z]+)$ ]] && echo \"RE:${BASH_REMATCH[1]}\" || echo RE:no")
        elif kind == "pipe":
            lines.append("printf '%s\\n' \"$x\" \"$s\" | tr a-z A-Z")
        elif kind == "func":
            lines.append("rf() { local a=$(($1+1)); echo \"FN:$a:$2\"; }; rf $a $b; echo AFTER:$a")
        elif kind == "subshell":
            lines.append("(a=99; echo SUB:$a); echo TOP:$a")
        elif kind == "printf":
            lines.append("printf 'PF:%04d:%-5s\\n' \"$a\" \"$s\"")
    return "\n".join(lines)


def run_shell(exe, script, extra_args=None, timeout=5.0):
    cmd = [exe, "-c", script]
    if extra_args:
        cmd.extend(extra_args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr, False
    except subprocess.TimeoutExpired:
        return -999, "", "TIMEOUT", True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fuzz", type=int, default=400, help="Number of randomized differential scripts")
    ap.add_argument("--seed", type=int, default=20270101, help="PRNG seed for fuzzing")
    args = ap.parse_args()

    if not os.path.exists(DASH_BIN):
        print(f"ERROR: {DASH_BIN} not found", file=sys.stderr)
        return 1

    t0 = time.monotonic()
    cur_pass = 0
    cur_fail = 0
    for name, script in CURATED_TESTS:
        extra = ["mysh", "arg1", "arg2"] if name == "spec_arg0_c" else None
        b_rc, b_out, b_err, b_to = run_shell(BASH_BIN, script, extra)
        d_rc, d_out, d_err, d_to = run_shell(DASH_BIN, script, extra)
        ok = (not d_to) and (b_rc == d_rc) and (b_out == d_out)
        if name == "var_declare_p":
            # Both print `declare -- x="hello"\n`
            ok = (not d_to) and (b_rc == d_rc) and (b_out == d_out)
        if ok:
            cur_pass += 1
        else:
            cur_fail += 1
            print(f"[CURATED FAIL] {name}")
            print(f"  script: {script!r}")
            print(f"  bash (rc={b_rc}, to={b_to}): out={b_out!r} err={b_err!r}")
            print(f"  dash (rc={d_rc}, to={d_to}): out={d_out!r} err={d_err!r}")

    rng = random.Random(args.seed)
    fuzz_pass = 0
    fuzz_fail = 0
    for i in range(args.fuzz):
        script = gen_random_script(rng)
        b_rc, b_out, b_err, b_to = run_shell(BASH_BIN, script)
        d_rc, d_out, d_err, d_to = run_shell(DASH_BIN, script)
        if (not d_to) and (b_rc == d_rc) and (b_out == d_out):
            fuzz_pass += 1
        else:
            fuzz_fail += 1
            if fuzz_fail <= 10:
                print(f"[FUZZ FAIL #{i}]")
                print(f"  script:\n{script}")
                print(f"  bash (rc={b_rc}): out={b_out!r}")
                print(f"  dash (rc={d_rc}, to={d_to}): out={d_out!r} err={d_err!r}")

    dt = time.monotonic() - t0
    print(f"\n=== dash vs GNU Bash 5.3 Differential Report ({dt:.2f}s) ===")
    print(f"  Curated conformance : {cur_pass}/{len(CURATED_TESTS)} passed ({cur_fail} failed)")
    print(f"  Randomized scripts  : {fuzz_pass}/{args.fuzz} passed ({fuzz_fail} failed)")
    return 0 if (cur_fail == 0 and fuzz_fail == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
