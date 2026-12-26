#!/usr/bin/env bash
# Final qualification on one Android version: disposable emulator, demonstration APK.
# Usage: qualify-android.sh APK API EVIDENCE [SOAK_MINUTES]. One line per fact; a failure never hides the others.
set -euo pipefail
apk="$1"; api="$2"; out="$3"; soak="${4:-0}"; pkg="${PEPOUZ_QUALIFY_PACKAGE:-fr.pepouz.app.experimental}"; mkdir -p "$out"
image="system-images;android-$api;google_apis;x86_64"; api="${api%%.*}"
sdkmanager --list 2>/dev/null | grep -oE 'system-images;android-3[7-9][^|]*google_apis;x86_64' | sort -u | head -8 || true
for attempt in 1 2 3; do sdkmanager emulator platform-tools "$image" > /dev/null && break; test "$attempt" -lt 3; sleep 10; done
sudo chmod 666 /dev/kvm
export ANDROID_USER_HOME="$RUNNER_TEMP/q-user" ANDROID_AVD_HOME="$RUNNER_TEMP/q-user/avd"; mkdir -p "$ANDROID_AVD_HOME"
printf 'no\n' | avdmanager create avd --force --name q --package "$image" --path "$ANDROID_AVD_HOME/q.avd"
cfg="$ANDROID_AVD_HOME/q.avd/config.ini"; sed -i '/^hw.lcd\./d;/^skin\./d;/^hw.ramSize/d' "$cfg"
printf '%s\n' hw.lcd.width=1080 hw.lcd.height=2340 hw.lcd.density=420 skin.name=1080x2340 skin.path=1080x2340 hw.ramSize=3072 >> "$cfg"
export PATH="$ANDROID_HOME/platform-tools:$PATH" ANDROID_SERIAL=emulator-5554
"$ANDROID_HOME/emulator/emulator" -avd q -port 5554 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect > "$RUNNER_TEMP/q.log" 2>&1 &
emu=$!; trap 'adb emu kill || true; kill "$emu" 2>/dev/null || true' EXIT
booted() { for i in $(seq 1 180); do [ "$(timeout 5s adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" = 1 ] && break; sleep 2; done; sleep 20; }
booted; set +e
# One silent device command must never hold the whole qualification (seen on Android 10 after deep sleep).
adb() { timeout 180 "$ANDROID_HOME/platform-tools/adb" "$@"; }
echo "ANDROID api=$(adb shell getprop ro.build.version.sdk | tr -d '\r') release=$(adb shell getprop ro.build.version.release | tr -d '\r')"
adb shell settings put global window_animation_scale 0; adb shell settings put global hide_error_dialogs 1; adb shell svc power stayon true
fact() { if [ "$2" = yes ]; then echo "QUALIFICATION_OK api=$api $1"; else echo "QUALIFICATION_FAILED api=$api $1"; fi; }
no() { if [ "$1" = no ]; then echo yes; else echo no; fi; }
dump() { timeout 25s adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; adb exec-out cat /sdcard/ui.xml > "$RUNNER_TEMP/q.xml" 2>/dev/null; }
sees() { dump; if [ "$(sed 's/\xc2\xa0/ /g' "$RUNNER_TEMP/q.xml" | grep -cF "$1")" -gt 0 ]; then echo yes; else echo no; fi; }
tap() {
  for attempt in 1 2 3 4 5; do dump
    xy="$(python3 - "$RUNNER_TEMP/q.xml" "$1" <<'PY'
import re,sys,xml.etree.ElementTree as E
try: nodes=list(E.parse(sys.argv[1]).iter('node'))
except Exception: nodes=[]
norm=lambda v:v.replace('\u2019',"'").replace('\u00a0',' ').casefold().strip()
for n in [n for n in reversed(nodes) if n.get('clickable')=='true']+nodes:
    if any(v==norm(sys.argv[2]) or v.startswith((norm(sys.argv[2])+'\n',norm(sys.argv[2])+'. ')) for v in (norm(n.get('text')),norm(n.get('content-desc')))):
        a=list(map(int,re.findall(r'\d+',n.get('bounds')))); print((a[0]+a[2])//2,(a[1]+a[3])//2); break
PY
)"
    # shellcheck disable=SC2086
    if [ -n "$xy" ]; then adb shell input tap $xy; return 0; fi
    if [ "$attempt" -gt 2 ]; then adb shell input swipe 540 1700 540 900 300; fi; sleep 2
  done; echo "UI control not found: $1"; return 1; }
shot() { sleep 1; adb exec-out screencap -p > "$out/api$api-$1.png"; }
open() { adb shell am start -W -n "$pkg/fr.pepouz.app.MainActivity" > /dev/null; sleep 4; }
tunnel() { for i in $(seq 1 "${1:-20}"); do if [ "$(adb shell ip addr 2>/dev/null | grep -c '10\.231\.0\.1/')" -gt 0 ]; then echo yes; return; fi; sleep 2; done; echo no; }
# A name is resolved when ping prints an address, whether or not the host answers.
# Read first, then search: a reader that closes the pipe early would turn a success into a failure.
resolves() { local said; said="$(adb shell ping -c1 -W1 "$1" 2>&1 | tr -d '\r')"; if grep -qE '^PING .*\([0-9a-f.:]+\)' <<< "$said"; then echo yes; else echo no; fi; }
retry() { for i in $(seq 1 "$2"); do [ "$(resolves "$1")" = yes ] && { echo yes; return; }; sleep 2; done; echo no; }
pid() { adb shell pidof "$pkg" | tr -d '\r'; }
state() { local p; p="$(pid)"; echo "ETAT $1 pss_kio=$(adb shell dumpsys meminfo "$pkg" | tr -d '\r' | grep -m1 -E 'TOTAL( PSS)?:? ' | grep -oE '[0-9]+' | head -1) descripteurs=$(adb shell run-as "$pkg" ls /proc/"$p"/fd 2>/dev/null | wc -l) fils=$(adb shell run-as "$pkg" ls /proc/"$p"/task 2>/dev/null | wc -l) cpu_tics=$(adb shell cat /proc/"$p"/stat | tr -d '\r' | awk '{print $14+$15}')"; }
crashes() { adb logcat -d -b crash 2>/dev/null | grep -c "$pkg"; }

# Android's own "private DNS": a provider chosen by name takes the place of every other name service, this one included.
strict() { adb shell settings put global private_dns_specifier "$1"; adb shell settings put global private_dns_mode hostname; sleep 25; }
automatic() { adb shell settings put global private_dns_mode opportunistic; adb shell settings delete global private_dns_specifier > /dev/null; sleep 12; }
private_dns() {
  echo "== DNS prive d'Android"
  for provider in dns.google one.one.one.one; do strict "$provider"; ok="$(retry www.gnu.org 5)"; echo "DNS_PRIVE $provider avec-protection normal=$ok publicite=$(resolves googleads.g.doubleclick.net)"; fact "dns-prive-laisse-internet-$provider" "$ok"; done
  open; shot 07-dns-prive; fact dns-prive-signale "$(sees 'Le DNS privé de votre téléphone')"
  automatic; fact dns-prive-retour-tout-seul "$(tunnel 20)"; sleep 8; fact dns-prive-automatique-bloque "$(no "$(resolves googleads.g.doubleclick.net)")"; fact dns-prive-automatique-compatible "$(retry www.gnu.org 8)"
  open; sleep 6; shot 08-dns-prive-retabli
}
finish() {
  command -v montage > /dev/null || { sudo apt-get update -qq; sudo apt-get install -y -qq imagemagick > /dev/null; }
  montage "$out"/*.png -resize 330x -tile 5x -geometry +10+10 -background '#808080' "$RUNNER_TEMP/q.png"; convert "$RUNNER_TEMP/q.png" -quality 84 "$RUNNER_TEMP/q.jpg"
  echo PEPOUZ_SHEET_BEGIN; base64 -w 1000 "$RUNNER_TEMP/q.jpg"; echo PEPOUZ_SHEET_END
  exit 0
}
# What Android itself decides after the process is killed, read from its own log.
killed() {
  echo "== processus tue, observation longue"; adb root > /dev/null 2>&1; sleep 4; adb wait-for-device
  for place in ouverte arriere-plan; do
    open; [ "$place" = ouverte ] || { adb shell input keyevent 3; sleep 15; }
    old="$(pid)"; adb logcat -c; adb shell kill -9 "$old"; from=$SECONDS; back=no
    while [ $((SECONDS-from)) -lt 420 ]; do if [ "$(tunnel 1)" = yes ] && [ "$(pid)" != "$old" ]; then back=yes; break; fi; sleep 3; done
    echo "TUE $place revenue=$back secondes=$((SECONDS-from)) pid=$old->$(pid)"
    adb logcat -d | tr -d '\r' | grep -E "pepouz" | grep -iE "ActivityManager|restart|died|kill|ForegroundService|denied|Vpn" | cut -c1-260 | head -20
    adb shell dumpsys activity services "$pkg" | tr -d '\r' | grep -iE "ServiceRecord|restart|crash|startRequested|isForeground" | head -12
  done
}
adb install "$apk" > /dev/null; fact installation "$(if [ "$(adb shell pm list packages | grep -c "$pkg")" -gt 0 ]; then echo yes; else echo no; fi)"
adb shell ping -c1 -W1 example.com 2>&1 | head -3
# Without this control, every later "blocked" would mean nothing.
if [ "$(retry ad.doubleclick.net 15)" = yes ]; then fact nom-publicitaire-resolu-sans-protection yes; else fact nom-publicitaire-resolu-sans-protection no; echo "INSTRUMENT INVALIDE"; exit 1; fi
if [ "$api" -ge 28 ]; then for provider in dns.google one.one.one.one; do strict "$provider"; echo "DNS_PRIVE $provider sans-protection normal=$(resolves www.gnu.org)"; done; automatic; fi
adb shell appops set "$pkg" ACTIVATE_VPN allow; adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS 2>/dev/null
open; shot 01-bienvenue; tap 'Activer ma protection'; fact protection-demarree "$(tunnel)"; sleep 12; open; shot 02-accueil
fact site-normal-accessible "$(retry example.com 8)"
for ad in ad.doubleclick.net googleads.g.doubleclick.net pagead2.googlesyndication.com; do fact "bloque-$ad" "$(no "$(resolves "$ad")")"; done
for site in www.google.com www.wikipedia.org www.service-public.fr www.ameli.fr www.laposte.fr www.leboncoin.fr; do fact "ouvre-$site" "$(retry "$site" 3)"; done
tap 'Activité'; sleep 2; shot 03-activite; tap 'Réglages'; sleep 1; shot 04-reglages
echo "== blocage renforce"
# Each name is asked once: Android keeps an answer for a while, so a second question would prove nothing.
fact renforce-eteint-au-depart "$(sees 'Désactivé')"; fact renforce-eteint-ouvre "$(retry www.googletagmanager.com 5)"
tap 'Blocage renforcé'; sleep 2; shot 04-renforce-question; fact renforce-explique "$(sees 'Activer le blocage renforcé')"; tap 'Annuler'; sleep 2; fact renforce-annulable "$(no "$(sees 'Certains sites peuvent mal')")"
tap 'Blocage renforcé'; sleep 2; tap 'Activer'; sleep 6; shot 04-renforce-actif; fact renforce-annonce "$(sees 'Certains sites peuvent mal')"
for tag in cdn.tagcommander.com tags.tiqcdn.com; do fact "renforce-bloque-$tag" "$(no "$(resolves "$tag")")"; done; fact renforce-site-normal "$(retry www.gnu.org 5)"
adb root > /dev/null 2>&1; sleep 4; adb wait-for-device
echo "== listes automatiques, depuis le vrai site"
lists="/data/data/$pkg/files/signed-filters-v1"; held() { adb shell "grep -c '$2' $lists/$1-feed.bin 2>/dev/null" | tr -d '\r'; }
for i in $(seq 1 30); do [ "$(held security .)" != "" ] && [ "$(held advertising delegation.v3)" = 1 ] && break; sleep 3; done
fact liste-des-menaces-recue "$(if [ "$(held security .)" != "" ]; then echo yes; else echo no; fi)"; fact liste-anti-pub-automatique-recue "$(if [ "$(held advertising delegation.v3)" = 1 ]; then echo yes; else echo no; fi)"
adb shell kill -9 "$(pid)"; sleep 25; open; sleep 6; fact renforce-garde-apres-redemarrage "$(no "$(resolves cdn.optimizely.com)")"
tap 'Réglages'; sleep 2; tap 'Blocage renforcé'; sleep 6; fact renforce-coupe "$(no "$(sees 'Certains sites peuvent mal')")"; fact renforce-coupe-ouvre "$(retry assets.adobedtm.com 5)"; tap 'Accueil'
state depart
if [ "$api" -ge 28 ]; then private_dns; fi
if [ "${ONLY:-}" = tue ]; then killed; finish; fi
echo "== panne et retour du réseau"
adb shell svc wifi disable; adb shell svc data disable; sleep 8; fact tunnel-conserve-hors-ligne "$(tunnel 3)"; for i in 1 2 3 4 5; do resolves "panne$i.example.org" > /dev/null; done
adb shell svc wifi enable; adb shell svc data enable; from=$SECONDS; back="$(retry www.debian.org 40)"; echo "RETOUR_RESEAU_SECONDES $((SECONDS-from))"; fact retour-du-reseau "$back"; fact bloque-apres-retour "$(no "$(resolves ad.doubleclick.net)")"
echo "== veille profonde"
adb shell svc power stayon false; adb shell input keyevent KEYCODE_SLEEP; adb shell dumpsys battery unplug; adb shell dumpsys deviceidle force-idle; sleep 20
fact tunnel-en-veille-profonde "$(tunnel 2)"; fact bloque-en-veille-profonde "$(no "$(resolves ad.doubleclick.net)")"
adb shell dumpsys deviceidle unforce; adb shell dumpsys battery reset; adb shell input keyevent KEYCODE_WAKEUP; adb shell wm dismiss-keyguard; adb shell svc power stayon true; fact reseau-apres-veille "$(retry www.kernel.org 15)"
echo "== processus tue brutalement"
adb shell input keyevent 3; sleep 2; adb root > /dev/null 2>&1; sleep 4; adb wait-for-device; old="$(pid)"; adb shell kill -9 "$old"; sleep 3; fact processus-vraiment-tue "$(if [ "$old" != "$(pid)" ]; then echo yes; else echo no; fi)"; sleep 2; if [ "$api" -ge 36 ]; then adb shell cmd jobscheduler run -f "$pkg" 16; fi; fact protection-revenue-apres-processus-tue "$(tunnel 45)"; echo "PROCESSUS $old -> $(pid)"
sleep 6; fact bloque-apres-processus-tue "$(no "$(resolves ad.doubleclick.net)")"; fact site-normal-apres-processus-tue "$(retry example.net 10)"
echo "== memoire insuffisante"
for level in RUNNING_CRITICAL COMPLETE; do adb shell am send-trim-memory "$pkg" "$level" 2>&1 | head -1; done; sleep 3; fact protection-apres-manque-de-memoire "$(tunnel 3)"
echo "== fichiers prives abimes"
adb shell am force-stop "$pkg"; sleep 1
inside() { adb shell "cd /data/data/$pkg && $1"; }  # adbd is root on these images, so the production build can be damaged too
files="$(inside "find files shared_prefs -type f" 2>/dev/null | tr -d '\r')"; echo "$files"
for f in $files; do case "$f" in shared_prefs/bp.xml) ;; *) inside "echo abime > '$f'";; esac; done
echo "FICHIERS_ABIMES $(wc -w <<< "$files")"; fact fichiers-vraiment-abimes "$(if [ "$(inside "cat files/*/* 2>/dev/null" | grep -c abime)" -gt 0 ]; then echo yes; else echo no; fi)"
open; fact ouverture-avec-fichiers-abimes "$(if [ -n "$(pid)" ]; then echo yes; else echo no; fi)"; tap 'Activer ma protection' > /dev/null || tap 'Activer' > /dev/null || true; fact protection-avec-fichiers-abimes "$(tunnel 20)"; sleep 10
fact bloque-avec-fichiers-abimes "$(no "$(resolves ad.doubleclick.net)")"; shot 05-fichiers-abimes
adb shell am force-stop "$pkg"; inside "echo abime > shared_prefs/bp.xml"; open; fact ouverture-avec-choix-abimes "$(if [ -n "$(pid)" ]; then echo yes; else echo no; fi)"; shot 06-choix-abimes
tap 'Activer ma protection' > /dev/null || tap 'Activer' > /dev/null || true; sleep 2; fact bloque-avec-choix-abimes "$(sleep 8; no "$(resolves ad.doubleclick.net)")"; fact protection-avec-choix-abimes "$(tunnel 20)"; sleep 8
echo "== horloge et langue"
now="$(adb shell date +%s | tr -dc 0-9)"
if [ "$(adb shell id | grep -c 'uid=0')" -gt 0 ]; then
  adb shell settings put global auto_time 0
  adb shell date -u @"$((now+2*86400))" > /dev/null; sleep 8; open; fact site-normal-dans-2-jours "$(retry example.com 5)"
  # Measured on 2026-12-25 (run of codex/diagnostic-certificats): with a date weeks ahead, Android itself refuses the secure services,
  # because their proof of validity lasts seven days and one certificate thirty. No application may ignore that: a site is then
  # observed, not required. What is required: say that the protection is limited, and come back as soon as the date is right.
  adb shell date -u @"$((now+40*86400))" > /dev/null; sleep 8; open; shot 08-dans-40-jours; echo "CONSTAT site-normal-dans-40-jours=$(retry example.com 5)"
  fact filtres-perimes-annonces "$(if [ "$(sees 'blocage')" = yes ] && [ "$(sees 'vous protège')" = no ]; then echo yes; else echo no; fi)"
  adb shell date -u @"$((now-400*86400))" > /dev/null; sleep 6; open; fact ouverture-date-passee "$(if [ -n "$(pid)" ]; then echo yes; else echo no; fi)"
  adb shell date -u @"$((now+60))" > /dev/null; adb shell settings put global auto_time 1; sleep 75; fact site-normal-apres-date-retablie "$(retry example.com 5)"; fact bloque-apres-date-retablie "$(no "$(resolves ad.doubleclick.net)")"
fi
echo "== page lourde"
# Forty-eight real addresses, then ninety-six, asked at the same moment: none may be given up.
hosts="lemonde.fr lefigaro.fr leparisien.fr ouest-france.fr sudouest.fr ladepeche.fr francetvinfo.fr bfmtv.com 20minutes.fr liberation.fr lesechos.fr latribune.fr lequipe.fr allocine.fr marmiton.org doctolib.fr ameli.fr caf.fr impots.gouv.fr service-public.fr laposte.fr sncf-connect.com ratp.fr meteofrance.com leboncoin.fr cdiscount.com fnac.com darty.com boulanger.com decathlon.fr ikea.com leroymerlin.fr carrefour.fr auchan.fr orange.fr free.fr sfr.fr bouyguestelecom.fr wikipedia.org openstreetmap.org mozilla.org debian.org python.org gnu.org kernel.org apache.org w3.org ietf.org"
burst() { timeout 150 adb shell "for h in $1; do ping -c1 -W1 \$h 2>&1 & done; wait" | tr -d '\r' | grep -E '^PING .*\([0-9a-f.:]+\)' | awk '{print $2}' | sort -u | wc -l; }
first="$(burst "$hosts")"; echo "PAGE_LOURDE obtenues=$first/48"; fact page-lourde-complete "$(if [ "$first" -ge 47 ]; then echo yes; else echo no; fi)"; sleep 5
twice="$(for h in $hosts; do echo "www.$h $h"; done | tr '\n' ' ')"; second="$(burst "$twice")"; echo "PAGE_TRES_LOURDE obtenues=$second/96"; fact page-tres-lourde-complete "$(if [ "$second" -ge 94 ]; then echo yes; else echo no; fi)"
echo "== du Wi-Fi au reseau mobile"
# Measured on 2026-12-25: five to eleven seconds without any address, because the protection never heard of the change.
# Android itself may wait five seconds for a question lost on the way: the best of three tells the protection apart.
best=99999; lost=0; proved=0
for turn in 1 2 3; do
  adb shell svc wifi disable; for i in $(seq 1 40); do adb shell dumpsys connectivity | tr -d '\r' | grep -E 'NetworkAgentInfo' | grep -q 'WIFI' || break; sleep 0.2; done
  from=$(date +%s%3N); got=no; for i in $(seq 1 60); do [ "$(resolves "bascule$RANDOM$RANDOM.github.io")" = yes ] && { got=yes; break; }; sleep 0.2; done; ms=$(( $(date +%s%3N) - from ))
  mobile="$(if adb shell dumpsys connectivity | tr -d '\r' | grep -E 'NetworkAgentInfo' | grep -qE 'CELLULAR|MOBILE'; then echo yes; else echo no; fi)"; echo "BASCULE reseau-mobile=$mobile adresse=$got ms=$ms"
  if [ "$mobile" = yes ]; then proved=$((proved+1)); if [ "$got" = yes ]; then [ "$ms" -lt "$best" ] && best=$ms; else lost=$((lost+1)); fi; fi
  adb shell svc wifi enable; sleep 12
done
if [ "$proved" = 0 ]; then echo "QUALIFICATION_SANS_PREUVE api=$api bascule (aucun reseau mobile dans l emulateur)"; else fact bascule-vers-le-mobile "$(if [ "$lost" = 0 ] && [ "$best" -lt 8000 ]; then echo yes; else echo no; fi)"; fi
retry example.com 30 > /dev/null; fact bloque-apres-bascule "$(no "$(resolves ad.doubleclick.net)")"
echo "== mille requetes simultanees"
timeout 400 adb shell 'for b in $(seq 1 50); do for i in $(seq 1 20); do ping -c1 -W1 c$b-$i.example.com > /dev/null 2>&1 & done; wait; done'
fact site-normal-apres-charge "$(retry www.python.org 10)"; fact bloque-apres-charge "$(no "$(resolves ad.doubleclick.net)")"; state apres-charge
echo "== paquets quelconques envoyes au tunnel"
timeout 300 adb shell 'for i in $(seq 1 400); do head -c $((RANDOM%1400+1)) /dev/urandom | timeout 4 nc -u -w1 10.231.0.2 53 > /dev/null 2>&1 & if [ $((i%40)) = 0 ]; then wait; fi; done; wait; for i in $(seq 1 60); do head -c $((RANDOM%4000+1)) /dev/urandom | timeout 4 nc -w1 10.231.0.2 53 > /dev/null 2>&1 & if [ $((i%12)) = 0 ]; then wait; fi; done; wait'
fact site-normal-apres-paquets-quelconques "$(retry www.mozilla.org 10)"; fact tunnel-apres-paquets-quelconques "$(tunnel 2)"
echo "== touche Menu"
open; adb shell input keyevent 82; sleep 2; front="$(adb shell dumpsys window | tr -d '\r' | grep -m1 mCurrentFocus)"; echo "MENU $front"
fact touche-menu-sans-fenetre-invisible "$(if grep -q AtchDlg <<< "$front"; then echo no; else echo yes; fi)"
echo "== six mille gestes au hasard"
adb shell pm disable-user com.android.chrome > /dev/null 2>&1
# Six series: a system window in front of the application refuses gestures on Android 10, and must not end the whole test.
: > "$RUNNER_TEMP/monkey.txt"; series=0
for seed in 20261223 20261224 20261225 20261226 20261227 20261228; do
  adb shell input keyevent 3; open; timeout 420 adb shell monkey -p "$pkg" --throttle 25 -s $seed --pct-syskeys 0 --pct-anyevent 0 --ignore-timeouts 1000 > "$RUNNER_TEMP/serie.txt" 2>&1 || true
  if grep -q 'Events injected: 1000' "$RUNNER_TEMP/serie.txt"; then series=$((series+1)); fi
  echo "GESTES serie=$seed $(grep -m1 'Events injected' "$RUNNER_TEMP/serie.txt") refus=$(grep -c 'Injection Failed' "$RUNNER_TEMP/serie.txt") devant=$(adb shell dumpsys window | tr -d '\r' | grep -m1 mCurrentFocus | cut -c1-140)"
  cat "$RUNNER_TEMP/serie.txt" >> "$RUNNER_TEMP/monkey.txt"; adb shell pkill -f com.android.commands.monkey || true
done
echo "GESTES_SERIES_COMPLETES $series/6"; fact gestes-au-hasard-sans-plantage "$(if ! grep -qE 'CRASH|ANR|NOT RESPONDING' "$RUNNER_TEMP/monkey.txt"; then echo yes; else echo no; fi)"; fact gestes-au-hasard-menes-au-bout "$(if [ "$series" -ge 3 ]; then echo yes; else echo no; fi)"; grep -m5 -A12 'CRASH' "$RUNNER_TEMP/monkey.txt"
adb shell input keyevent 3; open; state fin; shot 09-fin
adb shell input keyevent 3; sleep 20; adb shell kill -10 "$(pid)"; sleep 5; state fin-en-arriere-plan; adb shell dumpsys meminfo "$pkg" | tr -d '\r' | grep -E "Java Heap:|Native Heap:|Graphics:|Activities:|Views:" | sed 's/^/MEMOIRE /'; open
# Random gestures may have switched anything off. Start again from a known state, or the next facts mean nothing.
adb shell pm clear "$pkg" > /dev/null; adb shell appops set "$pkg" ACTIVATE_VPN allow; adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS 2>/dev/null
open; tap 'Activer ma protection'; fact protection-apres-reinitialisation "$(tunnel 30)"; sleep 10; fact bloque-apres-reinitialisation "$(no "$(resolves ad.doubleclick.net)")"
echo "== redemarrage"
tap 'Accueil' > /dev/null; if [ "$(tunnel 1)" = no ]; then tap 'Activer ma protection' || tap 'Activer' || tap 'Reprendre'; sleep 12; fi
if [ "$(tunnel 5)" = yes ]; then adb logcat -d -b crash > "$out/api$api-plantages.txt"; before="$(crashes)"; adb reboot; sleep 25; adb wait-for-device; booted; adb shell input keyevent KEYCODE_WAKEUP; adb shell wm dismiss-keyguard; fact protection-revenue-apres-redemarrage "$(tunnel 45)"; fact bloque-apres-redemarrage "$(sleep 8; no "$(resolves ad.doubleclick.net)")"; else before="$(crashes)"; echo "REDEMARRAGE non joue : protection arretee par les gestes au hasard"; fi
adb logcat -d -b crash | grep -A25 "$pkg" | head -60; echo "PLANTAGES avant=$before apres=$(crashes)"; fact aucun-plantage "$(if [ "$before" = 0 ] && [ "$(crashes)" = 0 ]; then echo yes; else echo no; fi)"
anr="$(adb logcat -d | grep -c "ANR in $pkg")"; fact aucun-blocage-de-l-ecran "$(if [ "$anr" = 0 ]; then echo yes; else echo no; fi)"

if [ "$soak" -gt 0 ]; then
  echo "== endurance : $soak minutes"; open; tap 'Accueil' > /dev/null; [ "$(tunnel 3)" = yes ] || { tap 'Activer ma protection' || tap 'Activer' || tap 'Reprendre'; sleep 12; }
  first="$(pid)"; adb shell input keyevent 3; adb shell svc power stayon false; adb shell input keyevent KEYCODE_SLEEP; sleep 60
  state repos-debut; sleep 900; state repos-fin-15min
  bad=0; leak=0; total=0; end=$((SECONDS+soak*60)); round=0
  while [ $SECONDS -lt $end ]; do round=$((round+1))
    timeout 200 adb shell "for i in \$(seq 1 60); do ping -c1 -W1 e$round-\$i.example.com > /dev/null 2>&1 & ping -c1 -W1 pagead2.googlesyndication.com > /dev/null 2>&1 & [ \$((i%10)) = 0 ] && wait; done; wait"
    total=$((total+120)); [ "$(retry example.org 3)" = yes ] || bad=$((bad+1)); [ "$(resolves ad.doubleclick.net)" = no ] || leak=$((leak+1))
    if [ $((round%12)) = 0 ]; then adb shell svc wifi disable; adb shell svc data disable; sleep 6; adb shell svc wifi enable; adb shell svc data enable; [ "$(retry example.com 30)" = yes ] || bad=$((bad+1)); fi
    if [ $((round%10)) = 1 ]; then state "tour-$round"; fi; sleep 12
  done
  state endurance-fin; echo "ENDURANCE minutes=$soak tours=$round requetes=$total echecs=$bad fuites=$leak processus=$first->$(pid)"
  fact endurance-sans-echec "$(if [ "$bad" = 0 ] && [ "$leak" = 0 ]; then echo yes; else echo no; fi)"; fact endurance-meme-processus "$(if [ "$first" = "$(pid)" ]; then echo yes; else echo no; fi)"
  fact endurance-sans-plantage "$(if [ "$(crashes)" = 0 ]; then echo yes; else echo no; fi)"
fi
finish
