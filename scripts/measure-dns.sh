#!/usr/bin/env bash
# What the protection costs for each name: time, connections opened, processor. Same phone, same minute, with and without it.
set -uo pipefail
api="$2"; pkg=fr.pepouz.app; tools="$ANDROID_HOME/build-tools/35.0.0"; image="system-images;android-$api;google_apis;x86_64"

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
keytool -genkeypair -keystore /tmp/t.p12 -storetype PKCS12 -storepass throwaway -alias t -keyalg RSA -keysize 2048 -dname CN=t 2>/dev/null
"$tools/zipalign" -P 16 -f 4 "$1" /tmp/a.apk; "$tools/apksigner" sign --ks /tmp/t.p12 --ks-pass pass:throwaway --out /tmp/app.apk /tmp/a.apk; adb install /tmp/app.apk > /dev/null
adb shell appops set $pkg ACTIVATE_VPN allow; adb shell pm grant $pkg android.permission.POST_NOTIFICATIONS 2>/dev/null
opens() { adb shell cat /proc/net/snmp | tr -d '\r' | awk '/^Tcp:/{if(n++)print $6}'; }
cpu() { local p; p="$(adb shell pidof $pkg | tr -d '\r')"; [ -n "$p" ] && adb shell cat /proc/$p/stat | awk '{print $14+$15}' || echo 0; }
run() { # label, command run inside the phone
  local o c a b; o=$(opens); c=$(cpu); a=$(adb shell 'cat /proc/uptime' | cut -d' ' -f1); timeout 300 adb shell "$2" > /dev/null 2>&1; b=$(adb shell 'cat /proc/uptime' | cut -d' ' -f1)
  echo "MESURE_DNS api=$api $1 secondes=$(echo "$b - $a" | bc) connexions=$(( $(opens) - o )) processeur=$(( $(cpu) - c ))"; }
new() { echo "for i in \$(seq 1 $2); do ping -c1 -W1 $1\$i-$RANDOM.example.com; done"; }
series() {
  run "$1 cent-noms-nouveaux" "$(new a 100)"; run "$1 cent-noms-nouveaux-bis" "$(new b 100)"
  adb shell ping -c1 -W1 www.wikipedia.org > /dev/null; run "$1 cent-fois-le-meme" 'for i in $(seq 1 100); do ping -c1 -W1 www.wikipedia.org; done'
  run "$1 vingt-ensemble-x5" "for b in 1 2 3 4 5; do for i in \$(seq 1 20); do ping -c1 -W1 p\$b-\$i-$RANDOM.example.com & done; wait; done"
  run "$1 cent-bloques" 'for i in $(seq 1 100); do ping -c1 -W1 pagead2.googlesyndication.com; done'; }
series sans
adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 6; read -r w h <<< "$(adb shell wm size | tr -d '\r' | grep -oE '[0-9]+x[0-9]+' | tr x ' ')"; adb shell input tap $((w/2)) $((h*865/1000)); sleep 20
echo "MESURE_DNS tunnel=$(adb shell ip addr | grep -c 10.231.0.1)"; adb shell input keyevent 3; sleep 5
series avec; sleep 60; run "avec apres-une-minute" "$(new c 20)"; sleep 330; run "avec apres-cinq-minutes" "$(new d 20)"
