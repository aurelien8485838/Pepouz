#!/usr/bin/env bash
# Public inputs of the threat list. A missing one is only missing: the factory decides what that means.
set -u
mkdir -p "$1/afnic"; cd "$1" || exit 1
get() { curl -sSfL --proto '=https' --proto-redir '=https' --retry 3 --max-time 120 --max-filesize 33554432 -A Pepouz-Filter-Lab/1.0 -o "$1" "$2" 2>/dev/null || { rm -f "$1"; return 1; }; }
get psl.dat https://publicsuffix.org/list/public_suffix_list.dat || echo "ABSENT suffixes"
id="$(curl -sSfL --max-time 60 https://tranco-list.eu/top-1m-id)"; [[ "$id" =~ ^[A-Z0-9]{3,16}$ ]] && get tranco.csv "https://tranco-list.eu/download/$id/100000" || echo "ABSENT sites connus"
get hotlist.json https://raw.githubusercontent.com/phishdestroy/destroylist/dist/hotlist.json || echo "ABSENT PhishDestroy"
for i in $(seq 1 60); do d="$(date -u -d "-$i day" +%Y%m%d)"; get "afnic/${d}_CREA_fr.txt" "https://www.afnic.fr/wp-media/ftp/domaineTLD_Afnic/${d}_CREA_fr.txt" || echo "ABSENT Afnic $d"; sleep 1; done
exit 0
