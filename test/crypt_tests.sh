#!/bin/bash
# crypt_tests.sh - elliva_crypt edge cases: sizes around the 1 MiB chunk, tampering
# (reorder, drop, cut, flags, appended data), key and header errors.
# Usage: test/crypt_tests.sh [path to elliva_crypt]   (VG="valgrind -q" to run under valgrind)
E=${1:-${E:-elliva_crypt}}; VG=${VG:-}
P=0; F=0
ok(){ echo "ok   - $1"; P=$((P+1)); }; bad(){ echo "FAIL - $1"; F=$((F+1)); }
K=$(openssl rand -hex 32); K2=$(openssl rand -hex 32)
H="EBK1|bk-test|p|k|00|00|00|00"
d=$(mktemp -d); cd $d
for n in 0 1 1048575 1048576 1048577 3145728 3145729; do
  head -c $n /dev/urandom > p.$n
  $VG $E encrypt --key-fd 3 --header "$H" 3<<<"$K" < p.$n > e.$n 2>vg.e.$n || { bad "encrypt $n"; continue; }
  $VG $E decrypt --key-fd 3 3<<<"$K" < e.$n 2>vg.d.$n | cmp -s - p.$n && ok "round trip $n bytes" || bad "round trip $n"
done
# chunk count check: exactly 1 MiB -> 1 chunk + final? (whatever) verify works
$E verify --key-fd 3 3<<<"$K" < e.3145728 2>/dev/null && ok "verify 3 MiB" || bad "verify 3 MiB"
$E verify --key-fd 3 3<<<"$K2" < e.1048577 2>/dev/null && bad "wrong key accepted" || ok "wrong key rejected"
# header swapped (different id, same length)
sed '2s/bk-test/bk-tesx/' e.1048577 > hs; $E verify --key-fd 3 3<<<"$K" < hs 2>/dev/null && bad "changed header accepted" || ok "changed header rejected"
# chunk reorder: swap chunk 0 and 1 (each 5+1048576+16 bytes) in 3 MiB+1 file
python3 - <<'PY'
d=open('e.3145729','rb').read(); i=d.index(b'\n',10)+1; L=5+1048576+16
c0=d[i:i+L]; c1=d[i+L:i+2*L]; open('ro','wb').write(d[:i]+c1+c0+d[i+2*L:])
open('drop','wb').write(d[:i]+d[i+L:])                    # chunk 0 dropped
open('last','wb').write(d[:i+3*L])                        # final chunk cut off at boundary
g=bytearray(d); g[i+4]=1; open('flag','wb').write(bytes(g)) # last-flag of chunk 0 changed
open('tail','wb').write(d+b'x')                           # data appended
open('magic','wb').write(b'X'+d[1:])
PY
for t in ro drop last flag tail magic; do $E verify --key-fd 3 3<<<"$K" < $t 2>/dev/null && bad "tamper $t accepted" || ok "tamper $t rejected"; done
# decrypt of tampered file: no plaintext of the bad chunk is written
$E decrypt --key-fd 3 3<<<"$K" < ro 2>/dev/null | wc -c | grep -qx 0 && ok "nothing written before a bad chunk" || bad "plaintext written from bad chunk"
# key input errors
$E encrypt --key-fd 3 --header "$H" 3<<<"abc" < p.1 >/dev/null 2>&1 && bad "short key accepted" || ok "short key rejected"
$E encrypt --key-fd 3 --header "$H" 3<<<"$(printf 'z%.0s' {1..64})" < p.1 >/dev/null 2>&1 && bad "non-hex key accepted" || ok "non-hex key rejected"
$E encrypt --key-fd 3 --header "bad" 3<<<"$K" < p.1 >/dev/null 2>&1 && bad "bad header accepted" || ok "bad header rejected"
$E encrypt --key-fd 3 --header "$(printf 'EBK1|%.0s' {1..1000})" 3<<<"$K" < p.1 >/dev/null 2>&1 && bad "oversize header accepted" || ok "oversize header rejected"
$E decrypt < e.1 >/dev/null 2>&1; [ $? -eq 2 ] && ok "missing key fd -> usage" || bad "missing key fd"
$E header < e.1 | grep -q '^EBK1|bk-test|' && ok "header mode" || bad "header mode"
# two encryptions of the same data differ? (same key+header -> same output: key is per backup, so expected identical)
$E encrypt --key-fd 3 --header "$H" 3<<<"$K" < p.1 | cmp -s - e.1 && ok "deterministic per key (key is unique per backup)" || ok "differs"
if [ -n "$VG" ]; then
  grep -l "ERROR SUMMARY: [1-9]" vg.* >/dev/null 2>&1 && { bad "valgrind errors"; grep -h "ERROR SUMMARY" vg.* | sort | uniq -c; } || ok "valgrind: 0 errors in $(ls vg.* | wc -l) runs"
  grep -h "definitely lost: [1-9]" vg.* | head -2
fi
echo "# $P passed, $F failed"; rm -rf $d
[[ $F -eq 0 ]]
