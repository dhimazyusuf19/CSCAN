#!/bin/bash
# Runner idempoten: verifikasi patch -> rebuild testbed -> pindai -> skor.
cd /home/josh1/paket_user
m() { c=$(grep -cF "$1" "$2" 2>/dev/null); echo "${c:-0}"; }

echo '== [1] Patch scanner SC =='
[ "$(m '(?<!' sc_scanner_fixed.py)" -ge 2 ] || python3 patch_fn29_sc1.py || exit 1
[ "$(m '_extract_curve_bits' sc_scanner_fixed.py)" -ge 1 ] || python3 patch_fn29_sc1b_v2.py || exit 1
[ "$(m 'def _pqc_code_from_name' sc_scanner_fixed.py)" -ge 1 ] || python3 patch_fn29_sc2.py || exit 1
[ "$(m 'KEYGEN_LOOKAHEAD_PATTERNS' sc_scanner_fixed.py)" -ge 1 ] || python3 patch_fn29_sc3.py || exit 1
[ "$(m 'KEYGEN_LOOKAHEAD_PATTERNS' sc_scanner_fixed.py)" -ge 2 ] || python3 patch_fn29_sc4.py || exit 1
python3 patch_fn29_sc5.py > /tmp/sc5.out 2>&1 && echo '[OK] sc5 baru diterapkan' || echo '[INFO] sc5 sudah ada'
for mk in '_extract_curve_bits' 'def _pqc_code_from_name' 'KEYGEN_LOOKAHEAD_PATTERNS'; do
  [ "$(m "$mk" sc_scanner_fixed.py)" -ge 1 ] || { echo "[FATAL] marker '$mk' hilang"; exit 1; }
done
python3 -m py_compile sc_scanner_fixed.py && echo SC_KOMPILASI_OK || exit 1

echo '== [2] Patch scanner EP =='
[ "$(m 'PFX_PASSWORDS' ep_scanner_FIXED.py)" -ge 1 ] || python3 patch_fn29_ep.py || exit 1
[ "$(m '_pfx_password_candidates' ep_scanner_FIXED.py)" -ge 2 ] || python3 patch_fn29_ep2.py || exit 1
python3 -m py_compile ep_scanner_FIXED.py && echo EP_KOMPILASI_OK || exit 1

echo '== [3] Kamus v2.2.2 =='
python3 -c "import json,sys; sys.exit(0 if json.load(open('cscan_dictionary.json'))['_meta'].get('version')=='2.2.2' else 1)" || python3 fix_dictionary_v222.py || exit 1

echo '== [4] Patch konverter & scorer =='
[ "$(m '_VER_CLS' cscan_to_cbom.py)" -ge 1 ] || python3 patch_cbom_ver.py || exit 1
[ "$(m 'PERUBAHAN EVALUASI' score_against_manifest_v2.py)" -ge 1 ] || python3 patch_scorer_assets.py || exit 1
python3 -m py_compile cscan_to_cbom.py score_against_manifest_v2.py && echo KONV_SKOR_OK || exit 1

echo '== [5] Testbed =='
NEED=0
for f in /opt/cscan-assets/safe/ep/rsa3072.key /etc/ssh/sshd_config /home/josh1/.ssh/id_ed25519 testbed_user/tr/rsa3072.crt; do [ -e "$f" ] || NEED=1; done
grep -q sntrup761 /etc/ssh/sshd_config 2>/dev/null || NEED=1
[ "$NEED" = 1 ] && { echo '[REBUILD] aset EP'; sudo python3 build_ep_assets.py || exit 1; }
sudo chown -R root:wazuh /opt/cscan-assets/safe && 
sudo find /opt/cscan-assets/safe -type d -exec chmod 750 {} \; && 
sudo find /opt/cscan-assets/safe -type f -exec chmod 640 {} \;
[ -f /opt/cscan-corpus/safe/safe_corpus.py ] || { echo '[REBUILD] korpus'; sudo python3 build_corpus_user.py || exit 1; }

echo '== [6] Server TLS =='
for p in 8443 8444 8445; do [ -f /tmp/tls$p.pid ] && kill $(cat /tmp/tls$p.pid) 2>/dev/null; rm -f /tmp/tls$p.pid; done
sleep 1
nohup python3 /home/josh1/paket_user/tls_server_multi.py 8443 /home/josh1/paket_user/testbed_user/tr/rsa3072.crt /home/josh1/paket_user/testbed_user/tr/rsa3072.key > /tmp/tls8443.out 2>&1 & echo $! > /tmp/tls8443.pid
nohup python3 /home/josh1/paket_user/tls_server_multi.py 8444 /home/josh1/paket_user/testbed_user/tr/ec256.crt /home/josh1/paket_user/testbed_user/tr/ec256.key > /tmp/tls8444.out 2>&1 & echo $! > /tmp/tls8444.pid
nohup python3 /home/josh1/paket_user/tls_server_multi.py 8445 /home/josh1/paket_user/testbed_user/tr/ed25519.crt /home/josh1/paket_user/testbed_user/tr/ed25519.key > /tmp/tls8445.out 2>&1 & echo $! > /tmp/tls8445.pid
sleep 2

echo '== [7] Pemindaian =='
mkdir -p /var/ossec/logs/cscan && truncate -s 0 /var/ossec/logs/cscan/endpoint.log /var/ossec/logs/cscan/sourcecode.log /var/ossec/logs/cscan/traffic.log
python3 ep_scanner_FIXED.py --config ep_config.json > /tmp/ep_run.out 2>&1; echo "EP status=$?"
python3 sc_scanner_fixed.py --config sc_config.json > /tmp/sc_run.out 2>&1; echo "SC status=$?"
python3 tr_scanner_active.py --config tr_config.json > /tmp/tr_run.out 2>&1; echo "TR status=$?"
wc -l /var/ossec/logs/cscan/*.log

echo '== [8] CBOM & skor =='
python3 cscan_to_cbom.py -i /var/ossec/logs/cscan/endpoint.log /var/ossec/logs/cscan/sourcecode.log /var/ossec/logs/cscan/traffic.log -o cbom_user.json | tail -2
python3 score_against_manifest_v2.py --manifest MANIFEST_user_sandbox.csv --cbom cbom_user.json --line-tolerance 1
