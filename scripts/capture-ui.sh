#!/usr/bin/env bash
# Visual review only: disposable emulator, demonstration APK, no qualification verdict.
set -euo pipefail
apk="$1"; out="$2"; mkdir -p "$out"
pkg=fr.bloquepub.app.experimental
for attempt in 1 2 3; do
  sdkmanager 'emulator' 'platform-tools' 'system-images;android-35;google_apis;x86_64' > /dev/null && break
  test "$attempt" -lt 3; sleep 10
done
sudo chmod 666 /dev/kvm
export ANDROID_USER_HOME="$RUNNER_TEMP/pepouz-ui-user" ANDROID_AVD_HOME="$RUNNER_TEMP/pepouz-ui-user/avd"
mkdir -p "$ANDROID_AVD_HOME"
printf 'no\n' | avdmanager create avd --force --name pepouz-ui --package 'system-images;android-35;google_apis;x86_64' --path "$ANDROID_AVD_HOME/pepouz-ui.avd"
export PATH="$ANDROID_HOME/platform-tools:$PATH" ANDROID_SERIAL=emulator-5554
"$ANDROID_HOME/emulator/emulator" -avd pepouz-ui -port 5554 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect > "$RUNNER_TEMP/ui-emulator.log" 2>&1 &
emu=$!
trap 'adb emu kill || true; kill "$emu" 2>/dev/null || true' EXIT
for attempt in $(seq 1 150); do
  [ "$(timeout 5s adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" = 1 ] && break
  kill -0 "$emu"; sleep 2
done
sleep 20
adb shell wm size 1080x2340; adb shell wm density 420
adb shell settings put global window_animation_scale 0
adb shell cmd locale set-app-locales "$pkg" --locales fr-FR || true
adb install "$apk"
adb shell appops set "$pkg" ACTIVATE_VPN allow
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS
shot() { sleep 2; adb exec-out screencap -p > "$out/$1.png"; test -s "$out/$1.png"; }
# Tap a visible control by its text or accessibility label, scrolling if needed.
tap() {
  for attempt in $(seq 1 8); do
    timeout 20s adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1 || true
    adb exec-out cat /sdcard/ui.xml > "$RUNNER_TEMP/ui.xml" || true
    xy="$(python3 - "$RUNNER_TEMP/ui.xml" "$1" <<'PY'
import re,sys,xml.etree.ElementTree as E
try: nodes=list(E.parse(sys.argv[1]).iter('node'))
except E.ParseError: nodes=[]
norm=lambda v:v.replace('\u2019',"'").replace('\u00a0',' ').casefold().strip()
for n in reversed(nodes):
    if n.get('clickable')=='true' and norm(sys.argv[2]) in (norm(n.get('text')),norm(n.get('content-desc'))):
        a=list(map(int,re.findall(r'\d+',n.get('bounds')))); print((a[0]+a[2])//2,(a[1]+a[3])//2); break
PY
)"
    # shellcheck disable=SC2086
    if [ -n "$xy" ]; then adb shell input tap $xy; return 0; fi
    if [ "$attempt" -gt 2 ]; then adb shell input swipe 540 1700 540 900 300; fi
    sleep 2
  done
  echo "UI control not found: $1" >&2; return 1
}
adb shell am start -W -n "$pkg/fr.bloquepub.app.MainActivity"
sleep 5; shot 1-bienvenue
tap 'Activer ma protection !'; sleep 15; shot 2-accueil
tap 'Activité'; shot 3-activite
tap 'Réglages'; shot 4-reglages
for i in 1 2 3; do adb shell input swipe 540 1700 540 500 900; sleep 1; done; shot 5-reglages-bas
for i in 1 2 3; do adb shell input swipe 540 500 540 1700 900; sleep 1; done
tap 'Options de protection'; for i in 1 2; do adb shell input swipe 540 1700 540 900 900; sleep 1; done; shot 6-protection
adb shell cmd uimode night yes; sleep 4
tap 'Accueil'; shot 7-accueil-sombre
tap 'Réglages'; shot 8-reglages-sombre
if ! command -v montage > /dev/null; then sudo apt-get update -qq; sudo apt-get install -y -qq imagemagick > /dev/null; fi
montage "$out"/*.png -resize 480x -tile 4x -geometry +12+12 -background '#808080' "$out/pepouz-ecrans.png"
# Public demonstration screens only; lets a reviewer read the sheet from the job log.
convert "$out/pepouz-ecrans.png" -quality 80 "$RUNNER_TEMP/sheet.jpg"
echo PEPOUZ_SHEET_BEGIN; base64 -w 1000 "$RUNNER_TEMP/sheet.jpg"; echo PEPOUZ_SHEET_END
