#!/usr/bin/env bash
# Every page as a screen reader sees it, then the cost of doing nothing.
# Usage: qualify-interface.sh - API BUILD.apk
set -uo pipefail
api="$2"; mkdir -p "$RUNNER_TEMP"; pkg=fr.pepouz.app; tools="$ANDROID_HOME/build-tools/35.0.0"; image="system-images;android-$api;${PEPOUZ_IMAGE:-google_apis};x86_64"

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
"$tools/zipalign" -P 16 -f 4 "$3" /tmp/a.apk; "$tools/apksigner" sign --ks /tmp/t.p12 --ks-pass pass:throwaway --out /tmp/app.apk /tmp/a.apk; adb install -r /tmp/app.apk > /dev/null
adb shell appops set $pkg ACTIVATE_VPN allow; adb shell pm grant $pkg android.permission.POST_NOTIFICATIONS 2>/dev/null; adb shell logcat -G 8M
adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 6; tap 'Activer ma protection' > /dev/null; sleep 25
for turn in 1 2 3; do
  adb logcat -c; adb shell am force-stop $pkg; adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 60
  echo "TRACE == tour $turn"; adb logcat -d -v time | tr -d '\r' | grep -E 'TACHE|JobService|JobScheduler|JobServiceContext' | grep -iE 'TACHE|pepouz' | cut -c1-260 | sed 's/^/TRACE /' | tail -60
  adb shell dumpsys jobscheduler $pkg | tr -d '\r' | sed -n '/Job history/,/^$/p' | tail -14 | sed 's/^/TRACE H /'
  pid="$(adb shell pidof $pkg | tr -d '\r')"; adb shell rm -rf /data/anr; adb shell mkdir -m 775 /data/anr; adb shell chown system:system /data/anr; adb shell kill -3 $pid; sleep 6
  adb shell "cat /data/anr/* 2>/dev/null" | tr -d '\r' | grep -A16 -E '^"(pool|bp-|Thread)' | cut -c1-150 | sed 's/^/TRACE T /' | head -150
done
