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
cfg="$ANDROID_AVD_HOME/pepouz-ui.avd/config.ini"
sed -i '/^hw.lcd\./d;/^skin\./d' "$cfg"
printf '%s\n' hw.lcd.width=1080 hw.lcd.height=2340 hw.lcd.density=420 skin.name=1080x2340 skin.path=1080x2340 hw.ramSize=3072 >> "$cfg"
export PATH="$ANDROID_HOME/platform-tools:$PATH" ANDROID_SERIAL=emulator-5554
"$ANDROID_HOME/emulator/emulator" -avd pepouz-ui -port 5554 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect > "$RUNNER_TEMP/ui-emulator.log" 2>&1 &
emu=$!
trap 'adb emu kill || true; kill "$emu" 2>/dev/null || true' EXIT
for attempt in $(seq 1 150); do
  [ "$(timeout 5s adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" = 1 ] && break
  kill -0 "$emu"; sleep 2
done
sleep 20
adb shell wm size; adb shell wm density
adb shell settings put global window_animation_scale 0
adb install "$apk"
adb shell appops set "$pkg" ACTIVATE_VPN allow
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS
shot() { sleep 2; adb exec-out screencap -p > "$out/$1.png"; test -s "$out/$1.png"; }
# Scroll the page and record its first visible labels, so a stuck page cannot pass unnoticed.
labels() { timeout 20s adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1 || true
  adb exec-out cat /sdcard/ui.xml | grep -o 'text="[^"]\+"' | md5sum; }
scroll() {
  before="$(labels)"
  for i in 1 2 3 4; do adb shell input swipe 540 "$1" 540 "$2" 600; sleep 1; done
  after="$(labels)"
  if [ "$before" != "$after" ]; then echo "SCROLL_OK $1 $2"; return 0; fi
  echo "SCROLL_STUCK_BY_SWIPE $1 $2"
  adb shell dumpsys activity top | grep -E 'ScrollView|LinearLayout' | head -12 || true
  key=PAGE_DOWN; if [ "$1" -lt "$2" ]; then key=PAGE_UP; fi
  adb shell input keyevent "$key" "$key" "$key" "$key"; sleep 1
  if [ "$before" != "$(labels)" ]; then echo "SCROLL_OK_BY_KEY"; else echo "SCROLL_STUCK_BY_KEY"; fi
}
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
for n in [n for n in reversed(nodes) if n.get('clickable')=='true']+nodes:
    if norm(sys.argv[2]) in (norm(n.get('text')),norm(n.get('content-desc'))):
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
tap 'Activité'; tap 'Accueil'; shot 2b-accueil-retour
tap 'Activité'; shot 3-activite
tap 'Réglages'; shot 4-reglages
scroll 1700 500; shot 5-reglages-bas
scroll 500 1700
tap 'Options de protection'; scroll 1700 1200; shot 6-protection
tap 'Accueil'; tap 'Mettre en pause'; tap '5 minutes'; tap 'Mettre en pause'; sleep 6; shot 7-pause
tap "Réactiver la protection" || tap 'Réactiver la protection'; sleep 12
adb shell cmd uimode night yes; sleep 4
tap 'Accueil'; shot 8-accueil-sombre
tap 'Activité'; shot 9-activite-sombre
tap 'Réglages'; shot 91-reglages-sombre
if ! command -v montage > /dev/null; then sudo apt-get update -qq; sudo apt-get install -y -qq imagemagick > /dev/null; fi
montage "$out"/*.png -resize 480x -tile 4x -geometry +12+12 -background '#808080' "$out/pepouz-ecrans.png"
# Public demonstration screens only; lets a reviewer read the sheet from the job log.
convert "$out/pepouz-ecrans.png" -quality 80 "$RUNNER_TEMP/sheet.jpg"
echo PEPOUZ_SHEET_BEGIN; base64 -w 1000 "$RUNNER_TEMP/sheet.jpg"; echo PEPOUZ_SHEET_END
