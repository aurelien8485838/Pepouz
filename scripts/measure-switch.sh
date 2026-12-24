#!/usr/bin/env bash
# Leaving home: from Wi-Fi to the mobile network and back. How long the phone obtains no address, without the protection, then with each build.
# Usage: measure-switch.sh - API BUILD.apk...
set -uo pipefail
api="$2"; mkdir -p "$RUNNER_TEMP"; pkg=fr.pepouz.app; tools="$ANDROID_HOME/build-tools/35.0.0"; image="system-images;android-$api;google_apis;x86_64"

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
timeout 60 adb root > /dev/null; sleep 5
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
keytool -genkeypair -keystore /tmp/t.p12 -storetype PKCS12 -storepass throwaway -alias t -keyalg RSA -keysize 2048 -dname CN=t 2>/dev/null
# Asked inside the phone, a new name every 250 ms: the first answer after the change ends the interruption.
watch='i=0; from=$(date +%s%3N); while [ $i -lt 120 ]; do i=$((i+1)); if ping -c1 -W1 s$1-$i.wikipedia.org 2>&1 | grep -q "^PING\|unknown host s$1-$i.wikipedia.org$" && ping -c1 -W1 $2 2>&1 | grep -q "^PING"; then echo $(( $(date +%s%3N) - from )); exit; fi; sleep 0.25; done; echo jamais'
adb shell "cat > /data/local/tmp/watch.sh" <<< "$watch"
real=(www.debian.org www.python.org www.gnu.org www.kernel.org www.apache.org www.w3.org www.ietf.org www.mozilla.org www.gimp.org www.videolan.org www.blender.org www.inkscape.org www.libreoffice.org www.postgresql.org www.sqlite.org www.nginx.org www.php.net www.perl.org www.ruby-lang.org www.rust-lang.org www.haskell.org www.erlang.org www.lua.org www.gcc.gnu.org)
n=0; ask() { n=$(( (n+1) % ${#real[@]} )); adb shell "sh /data/local/tmp/watch.sh $RANDOM ${real[$n]}" | tr -d '\r'; }
changes() { for turn in 1 2 3; do
  adb shell svc wifi disable; echo "MESURE_BASCULE $build wifi-vers-mobile ms=$(ask)"; sleep 12
  adb shell svc wifi enable; for i in $(seq 1 40); do adb shell dumpsys connectivity | grep -q 'Active default network: .*' && adb shell cmd wifi status 2>/dev/null | grep -q 'is connected to' && break; sleep 1; done; echo "MESURE_BASCULE $build mobile-vers-wifi ms=$(ask)"; sleep 12
done; }
adb shell svc data enable; sleep 5; echo "MESURE_BASCULE reseaux=$(adb shell dumpsys connectivity | grep -c 'NetworkAgentInfo{')"
build=sans; changes
for file in "${@:3}"; do build="$(basename "$file" .apk)"; "$tools/zipalign" -P 16 -f 4 "$file" /tmp/a.apk; "$tools/apksigner" sign --ks /tmp/t.p12 --ks-pass pass:throwaway --out /tmp/app.apk /tmp/a.apk; adb uninstall $pkg > /dev/null 2>&1; adb install -r /tmp/app.apk > /dev/null; adb shell appops set $pkg ACTIVATE_VPN allow; adb shell pm grant $pkg android.permission.POST_NOTIFICATIONS 2>/dev/null; adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 6; tap 'Activer ma protection' > /dev/null || true; sleep 15; echo "MESURE_BASCULE $build tunnel=$(adb shell ip addr | grep -c 'inet 10.231.0.1')"; adb shell input keyevent 3; changes; done
