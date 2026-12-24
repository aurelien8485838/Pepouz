#!/usr/bin/env bash
# Repeated requests, activity at rest, and the real screen reader. Same phone, two versions, no pass or fail here: measures.
set -uo pipefail
pkg=fr.pepouz.app; tools="$ANDROID_HOME/build-tools/35.0.0"; api="${1:-33}"
image="system-images;android-$api;google_apis;x86_64"; sudo chmod 666 /dev/kvm; yes | sdkmanager "$image" emulator platform-tools > /dev/null 2>&1
echo no | avdmanager create avd -n r -k "$image" -d pixel_6 > /dev/null 2>&1
"$ANDROID_HOME/emulator/emulator" -avd r -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect -memory 4096 > /tmp/emu.log 2>&1 &
timeout 600 adb wait-for-device; for i in $(seq 1 200); do [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break; sleep 3; done; sleep 25; adb root > /dev/null; sleep 4; adb wait-for-device
echo "LECTEUR $(adb shell pm list packages | grep -iE 'talkback|marvin|accessib' | tr '\n' ' ')"; echo "NAVIGATEUR $(adb shell pm list packages | grep -iE 'chrome|webview' | tr '\n' ' ')"
adb shell settings put global window_animation_scale 0
keytool -genkeypair -keystore /tmp/t.p12 -storetype PKCS12 -storepass throwaway -alias t -keyalg RSA -keysize 2048 -dname CN=t 2>/dev/null
touch_at() { adb shell input tap $((w*$1/1000)) $((h*$2/1000)); }
read -r w h <<< "$(adb shell wm size | tr -d '\r' | grep -oE '[0-9]+x[0-9]+' | tail -1 | tr x ' ')"
blocks() { adb shell input keyevent 3; adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 3; adb shell uiautomator dump /sdcard/u.xml > /dev/null 2>&1; adb exec-out cat /sdcard/u.xml | python3 -c "
import sys,re
s=sys.stdin.read();t=re.findall(r'text=\"([^\"]*)\"',s);i=[k for k,x in enumerate(t) if x.startswith('blocage')];print(t[i[0]-1] if i else '?')"; }
switches() { adb shell "for t in /proc/$1/task/*/status; do grep -h ctxt \$t; done" 2>/dev/null | awk '/^voluntary/{a+=$2}/^nonvol/{b+=$2}END{print a+0}'; }
tics() { adb shell cat /proc/$1/stat | tr -d '\r' | awk '{print $14+$15}'; }
for v in 0.9.1 0.9.2; do
  "$tools/zipalign" -P 16 -f 4 "$RUNNER_TEMP/$v.apk" /tmp/a.apk; "$tools/apksigner" sign --ks /tmp/t.p12 --ks-pass pass:throwaway --out "/tmp/$v.apk" /tmp/a.apk
  adb uninstall $pkg > /dev/null 2>&1; adb install "/tmp/$v.apk" > /dev/null; adb shell appops set $pkg ACTIVATE_VPN allow; adb shell pm grant $pkg android.permission.POST_NOTIFICATIONS
  adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 6; touch_at 500 865; sleep 20
  a="$(blocks)"; adb shell 'for i in $(seq 1 100); do ping -c1 -W1 ad.doubleclick.net > /dev/null 2>&1; done'; sleep 3; b="$(blocks)"; echo "MESURE $v cent-demandes-identiques compteur=$a->$b"
  for site in https://www.lemonde.fr https://www.lefigaro.fr https://www.20minutes.fr https://www.jeuxvideo.com; do
    adb shell am start -a android.intent.action.VIEW -d "$site" > /dev/null 2>&1; sleep 40; adb shell input swipe 500 1700 500 500 400; sleep 10; done
  adb exec-out screencap -p > "/tmp/site-$v.png"; c="$(blocks)"; echo "MESURE $v quatre-sites compteur=$b->$c"
  adb shell am force-stop com.android.chrome; adb shell am force-stop org.chromium.webview_shell; adb shell input keyevent 3; sleep 3; adb shell input keyevent KEYCODE_SLEEP; sleep 60
  p="$(adb shell pidof $pkg | tr -d '\r')"; s0=$(switches $p); t0=$(tics $p); sleep 900; echo "MESURE $v repos-quinze-minutes reveils=$(( $(switches $p) - s0 )) processeur_centiemes=$(( $(tics $p) - t0 )) processus=$p->$(adb shell pidof $pkg | tr -d '\r')"
  adb shell input keyevent KEYCODE_WAKEUP; adb shell wm dismiss-keyguard; sleep 2
done
tb="$(adb shell pm list packages | tr -d '\r' | grep -oE 'com.google.android.marvin.talkback' | head -1)"
if [ -n "$tb" ]; then
  adb shell settings put secure enabled_accessibility_services $tb/com.google.android.marvin.talkback.TalkBackService; adb shell settings put secure accessibility_enabled 1; sleep 12
  adb exec-out screencap -p > /tmp/tb0.png; adb shell input keyevent 4; sleep 3; adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 6; adb exec-out screencap -p > /tmp/tb1.png
  adb logcat -c; for i in $(seq 1 14); do adb shell input swipe 300 1200 800 1200 120; sleep 3; [ $i = 3 ] && adb exec-out screencap -p > /tmp/tb2.png; done; adb exec-out screencap -p > /tmp/tb3.png
  adb logcat -d | grep -iE "talkback|SpeechController|Speaking|Feedback" | tail -60 | cut -c1-220 | sed 's/^/TB /'
fi
sudo apt-get install -y -qq imagemagick > /dev/null 2>&1; montage /tmp/site-*.png /tmp/tb*.png -resize 300x -tile 6x -geometry +8+8 /tmp/m.jpg; echo PEPOUZ_SHEET_BEGIN; base64 -w 1000 /tmp/m.jpg; echo PEPOUZ_SHEET_END; adb emu kill; exit 0
