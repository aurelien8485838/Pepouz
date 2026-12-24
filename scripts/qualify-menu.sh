#!/usr/bin/env bash
# The Menu key, before and after: does the page still answer to a finger?
set -uo pipefail
api=29; pkg=fr.pepouz.app; tools="$ANDROID_HOME/build-tools/35.0.0"
image="system-images;android-29;google_apis;x86_64"; yes | sdkmanager "$image" emulator platform-tools > /dev/null 2>&1
echo no | avdmanager create avd -n m -k "$image" -d pixel_6 > /dev/null 2>&1
sudo chmod 666 /dev/kvm 2>/dev/null
"$ANDROID_HOME/emulator/emulator" -avd m -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect > /dev/null 2>&1 &
adb wait-for-device; until [ "$(adb shell getprop sys.boot_completed | tr -d '\r')" = 1 ]; do sleep 3; done; sleep 20
keytool -genkeypair -keystore /tmp/t.p12 -storetype PKCS12 -storepass throwaway -alias t -keyalg RSA -keysize 2048 -dname CN=t 2>/dev/null
sees() { adb shell uiautomator dump /sdcard/u.xml > /dev/null 2>&1; adb exec-out cat /sdcard/u.xml | grep -c "$1"; }
for v in 0.9.0 0.9.1; do
  "$tools/zipalign" -P 16 -f 4 "$RUNNER_TEMP/$v.apk" /tmp/a.apk; "$tools/apksigner" sign --ks /tmp/t.p12 --ks-pass pass:throwaway --out "/tmp/$v.apk" /tmp/a.apk
  adb uninstall $pkg > /dev/null 2>&1; adb install "/tmp/$v.apk" > /dev/null; adb shell appops set $pkg ACTIVATE_VPN allow
  adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 6
  read -r w h <<< "$(adb shell wm size | tr -d '\r' | grep -oE '[0-9]+x[0-9]+' | tr x ' ')"
  adb shell input tap $((w/2)) $((h*865/1000)); sleep 15; adb shell input tap $((w/2)) $((h*965/1000)); sleep 3; echo "MENU $v avant touche: activite=$(sees "Depuis l")"
  adb shell input tap $((w/6)) $((h*965/1000)); sleep 2
  adb shell input keyevent 82; sleep 2; echo "MENU $v fenetre $(adb shell dumpsys window | tr -d '\r' | grep -m1 mCurrentFocus)"
  adb shell input tap $((w/2)) $((h*965/1000)); sleep 7; adb exec-out screencap -p > /tmp/$v.png
  echo "MENU $v apres touche: $(adb shell dumpsys window | tr -d '\r' | grep -m1 mCurrentFocus)"
  adb shell monkey -p $pkg --throttle 25 -s 5 --pct-syskeys 0 --pct-anyevent 0 --ignore-timeouts 300 2>&1 | grep -E "injected|Failed" | sort | uniq -c | sed "s/^/MENU $v gestes /"
done
sudo apt-get install -y -qq imagemagick > /dev/null 2>&1; montage /tmp/0.9.0.png /tmp/0.9.1.png -resize 300x -geometry +10+10 /tmp/m.jpg; echo PEPOUZ_SHEET_BEGIN; base64 -w 1000 /tmp/m.jpg; echo PEPOUZ_SHEET_END; adb emu kill
