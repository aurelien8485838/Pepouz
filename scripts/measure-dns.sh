#!/usr/bin/env bash
# What the protection costs for each name: time, connections opened, processor. Same phone, same minute, with and without it.
set -uo pipefail
api="$2"; pkg=fr.pepouz.app; tools="$ANDROID_HOME/build-tools/35.0.0"; image="system-images;android-$api;google_apis;x86_64"
yes | sdkmanager "$image" emulator platform-tools > /dev/null 2>&1; echo no | avdmanager create avd -n d -k "$image" -d pixel_6 > /dev/null 2>&1
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm.rules > /dev/null; sudo udevadm control --reload-rules; sudo udevadm trigger --name-match=kvm; sleep 2
"$ANDROID_HOME/emulator/emulator" -avd d -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect > /tmp/emu.txt 2>&1 &
timeout 300 adb wait-for-device; for i in $(seq 1 100); do [ "$(timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break; sleep 3; done; sleep 25; timeout 60 adb root > /dev/null; sleep 4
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
adb emu kill
