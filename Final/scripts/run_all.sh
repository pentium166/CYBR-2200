#!/usr/bin/env bash
# Runs procedures P1-P3. Usage: run_all.sh <folder with Unit 42 pcaps> [path to M1 baseline pcapng]
set -euo pipefail
export LC_ALL=C TZ=UTC
HERE="$(cd "$(dirname "$0")/.." && pwd)"; SRC="$1"; BASE="${2:-}"
OUT="run_$(date -u +%Y%m%dT%H%M%SZ)"; mkdir "$OUT" "$OUT/work"
exec > >(tee "$OUT/transcript.txt") 2>&1
say(){ printf '\n=== %s\n' "$*"; }
sha(){ sha256sum "$1" | cut -d' ' -f1; }
t(){ tshark -n -r "$@" 2>/dev/null; }
C2=194.55.224.9
say "Versions"; date -u; uname -sr; tshark -v | head -1; capinfos -v | head -1
say "P1 preserve and verify"
FAIL=0; : > "$OUT/inputs.txt"
while IFS=, read -r label file hash v1 v2 hunt; do
  case "$label" in
    label) continue;; boundary_*) src="$HERE/detection/$file";; *baseline) src="$BASE";; *) src="$SRC/$file";;
  esac
  if [ -z "$src" ] || [ ! -f "$src" ]; then echo "NOT RUN $label (file not supplied)"; continue; fi
  cp "$src" "$OUT/work/$file"; chmod a-w "$OUT/work/$file"
  if [ "$(sha "$OUT/work/$file")" = "$hash" ]; then echo "HASH OK $label $hash"; echo "$label,$file,$v1,$v2,$hunt" >> "$OUT/inputs.txt"
  else echo "HASH MISMATCH $label"; FAIL=1; fi
done < <(tr -d '\r' < "$HERE/detection/expected.csv")
[ $FAIL = 0 ] || { echo "STOP: escalate (P1)"; exit 1; }
P="$OUT/work/Wireshark-tutorial-filter-expressions-1-of-5.pcap"
[ -f "$P" ] || { echo "STOP: target capture missing"; exit 1; }
capinfos -c -a -e -u "$P"
say "P2 packet to log"
echo "frame,time_epoch,tcp_stream,dst,uri,content_length" > "$OUT/posts.csv"
t "$P" -Y "http.request.method==\"POST\" and ip.dst==$C2" -T fields -E separator=, -e frame.number -e frame.time_epoch -e tcp.stream -e ip.dst -e http.request.uri -e http.content_length >> "$OUT/posts.csv"
echo "POST requests: $(($(wc -l < "$OUT/posts.csv")-1))"
echo "Message header words (version+type, little-endian): count"
t "$P" -Y 'http.request.method=="POST"' -T fields -e tcp.reassembled.data -e tcp.payload | awk -F'\t' '{d=($1!=""?$1:$2); i=index(d,"0d0a0d0a"); print substr(d,i+8,8)}' | sort | uniq -c
echo "Response status and body length: count"
t "$P" -Y "http.response and ip.src==$C2" -T fields -e http.response.code -e http.content_length | sort | uniq -c
awk -F, 'NR>2{d=$2-p; if(d>30){n++; s+=d; if(!min||d<min)min=d; if(d>max)max=d} else b++} {p=$2} END{printf "Intervals >30s: %d min=%.3f mean=%.3f max=%.3f ; intervals <=30s: %d\n",n,min,s/n,max,b}' "$OUT/posts.csv"
t "$P" -Y 'udp.port==53' -T fields -E separator=, -E quote=d -e frame.number -e dns.flags.response -e dns.qry.name -e dns.a > "$OUT/dns.csv"
echo "DNS messages: $(t "$P" -Y 'udp.port==53' | wc -l)"
echo "DNS responses: $(t "$P" -Y 'udp.port==53 and dns.flags.response==1' | wc -l)"
echo "DNS responses with an A record: $(t "$P" -Y 'udp.port==53 and dns.flags.response==1 and dns.a' | wc -l)"
echo "DNS answers equal to $C2: $(t "$P" -Y "dns.a==$C2" | wc -l)"
t "$P" -q -z io,phs > "$OUT/protocol_hierarchy.txt"
t "$P" -q -z conv,ip > "$OUT/ip_conversations.txt"; grep "$C2" "$OUT/ip_conversations.txt"
say "P3 detection tests"
echo "label,filter,version,expected,actual,result" > "$OUT/test_results.csv"
while IFS=, read -r label file e1 e2 eh; do
  while IFS='|' read -r name ver filter; do
    case "$name" in \#*|"") continue;; v1) exp=$e1;; v2) exp=$e2;; hunt) exp=$eh;; esac
    t "$OUT/work/$file" -Y "$filter" -T fields -e frame.number > "$OUT/frames_${label}_${name}.txt"
    n=$(wc -l < "$OUT/frames_${label}_${name}.txt"); r=PASS; [ "$n" -eq "$exp" ] || r=FAIL
    echo "$label,$name,$ver,$exp,$n,$r" | tee -a "$OUT/test_results.csv"
  done < <(tr -d '\r' < "$HERE/detection/filters.txt")
done < "$OUT/inputs.txt"
echo "Boundary frames matched:"; for f in v1 v2 hunt; do echo "  $f: $(tr '\n' ' ' < "$OUT/frames_boundary_synthetic_$f.txt")"; done
echo "FAIL rows: $(grep -c ',FAIL$' "$OUT/test_results.csv" || true)"
