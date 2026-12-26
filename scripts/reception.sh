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


adb install -r "$apk"; adb shell dumpsys package "$pkg" | grep -m1 versionName
adb shell appops set "$pkg" ACTIVATE_VPN allow; adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS 2>/dev/null
echo "SANS_PEPOUZ tblcontent=$(resolves api.tblcontent.com) notifpush=$(resolves notifpush.com) cmp=$(resolves cmp.quantcast.com) pbstck=$(resolves cdn.pbstck.com) doubleclick=$(resolves ad.doubleclick.net)"
open; tap 'Activer ma protection' > /dev/null; echo "TUNNEL $(tunnel 20)"
for i in $(seq 1 20); do echo "ESSAI $i tblcontent=$(resolves api.tblcontent.com) notifpush=$(resolves notifpush.com) pbstck=$(resolves cdn.pbstck.com) smilewanted=$(resolves prebid.smilewanted.com) doubleclick=$(resolves ad.doubleclick.net) example=$(resolves example.com)"; [ "$(resolves api.tblcontent.com)" = no ] && [ "$(resolves notifpush.com)" = no ] && break; sleep 15; done
for n in cmp.quantcast.com ads.google.com s.click.aliexpress.com buy.tinypass.com h.online-metrix.net tags.tiqcdn.com geolocation.onetrust.com cdn.tagcommander.com example.com www.lemonde.fr www.20minutes.fr gate.first-id.fr www.impots.gouv.fr www.airfrance.fr accounts.google.com; do echo "OUVERT $n $(retry $n 3)"; done
echo "PLANTAGES $(crashes)"
