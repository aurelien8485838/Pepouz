#!/usr/bin/env bash
# Home on every kind of screen: whole, never scrolling, never sideways.
# Usage: qualify-screens.sh API BUILD.apk
set -uo pipefail
api="$1"; pkg=fr.pepouz.app; tools="$ANDROID_HOME/build-tools/35.0.0"; image="system-images;android-$api;google_apis;x86_64"; mkdir -p "$RUNNER_TEMP/vues"
for attempt in 1 2 3; do sdkmanager emulator platform-tools "$image" > /dev/null && break; test "$attempt" -lt 3; sleep 10; done
sudo chmod 666 /dev/kvm
export ANDROID_USER_HOME="$RUNNER_TEMP/s-user" ANDROID_AVD_HOME="$RUNNER_TEMP/s-user/avd"; mkdir -p "$ANDROID_AVD_HOME"
printf 'no\n' | avdmanager create avd --force --name s --package "$image" --path "$ANDROID_AVD_HOME/s.avd"
cfg="$ANDROID_AVD_HOME/s.avd/config.ini"; sed -i '/^hw.lcd\./d;/^skin\./d;/^hw.ramSize/d' "$cfg"
printf '%s\n' hw.lcd.width=1080 hw.lcd.height=2340 hw.lcd.density=420 skin.name=1080x2340 skin.path=1080x2340 hw.ramSize=3072 >> "$cfg"
export PATH="$ANDROID_HOME/platform-tools:$PATH" ANDROID_SERIAL=emulator-5554
"$ANDROID_HOME/emulator/emulator" -avd s -port 5554 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect > "$RUNNER_TEMP/s.log" 2>&1 &
emu=$!; trap 'adb emu kill || true; kill "$emu" 2>/dev/null || true' EXIT
for i in $(seq 1 180); do [ "$(timeout 5s adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" = 1 ] && break; sleep 2; done; sleep 20
set +e; adb() { timeout 120 "$ANDROID_HOME/platform-tools/adb" "$@"; }
adb shell settings put global window_animation_scale 0; adb shell settings put global hide_error_dialogs 1; adb shell svc power stayon true
keytool -genkeypair -keystore /tmp/s.p12 -storetype PKCS12 -storepass throwaway -alias t -keyalg RSA -keysize 2048 -validity 2 -dname 'CN=Disposable runtime check' 2>/dev/null
"$tools/zipalign" -P 16 -f 4 "$2" /tmp/s-a.apk; "$tools/apksigner" sign --ks /tmp/s.p12 --ks-pass pass:throwaway --out /tmp/s.apk /tmp/s-a.apk; adb install -r /tmp/s.apk > /dev/null
adb shell appops set $pkg ACTIVATE_VPN allow; adb shell pm grant $pkg android.permission.POST_NOTIFICATIONS 2>/dev/null
dump() { timeout 25s adb shell uiautomator dump /sdcard/s.xml > /dev/null 2>&1; adb exec-out cat /sdcard/s.xml > "$RUNNER_TEMP/s.xml" 2>/dev/null; }
tap() { for attempt in 1 2 3 4; do dump; xy="$(python3 - "$RUNNER_TEMP/s.xml" "$1" <<'PY'
import re,sys,xml.etree.ElementTree as E
try:
    for n in E.parse(sys.argv[1]).iter('node'):
        said=((n.get('text') or '')+'|'+(n.get('content-desc') or '')).replace('\xa0',' ')
        if sys.argv[2] in said and n.get('bounds'):
            a,b,c,d=map(int,re.findall(r'-?\d+',n.get('bounds')));print((a+c)//2,(b+d)//2);break
except Exception: pass
PY
)"; [ -n "$xy" ] && { adb shell input tap $xy; return 0; }; sleep 2; done; echo "INTROUVABLE $1"; return 1; }
cat > /tmp/home.py <<'PY'
import re,sys,xml.etree.ElementTree as E
f,name,density=sys.argv[1],sys.argv[2],float(sys.argv[3])/160
try: root=E.parse(f).getroot()
except Exception as x: print('ECRAN_ILLISIBLE',name);sys.exit(2)
box=lambda n:tuple(map(int,re.findall(r'-?\d+',n.get('bounds'))))
nodes=[n for n in root.iter('node') if n.get('package')=='fr.pepouz.app']
page=[n for n in nodes if (n.get('resource-id') or '').endswith('ui_scroll')]
welcome=not page
if welcome:page=[n for n in nodes if (n.get('class') or '').endswith('ScrollView')]
bad=[]
if len(page)!=1:print('ECRAN_ABSENT',name,len(nodes),[n.get('text') for n in root.iter('node') if n.get('text')][:4]);sys.exit(2)
page=page[0];l,t,r,b=box(page)
# A large screen may turn with the hand; the application must stay a portrait window on it.
root_box=[box(n) for n in nodes if n.get('bounds')];W=max(x[2] for x in root_box)-min(x[0] for x in root_box);H=max(x[3] for x in root_box)-min(x[1] for x in root_box)
if W>=H:bad.append('paysage')
if page.get('scrollable')=='true':bad.append('defile')
words=[n for n in page.iter('node') if n.get('text')]
for n in words:
    x=box(n)
    if x[3]>b-1 or x[1]<t or x[2]>r or x[3]-x[1]<10*density:bad.append('coupe '+n.get('text')[:30]+str(x)+str((l,t,r,b)))
if len(words)<2:bad.append('mots absents')
buttons=[n for n in nodes if n.get('clickable')=='true' and (welcome or n not in list(page.iter('node')))]
low=[n for n in buttons if (box(n)[3]-box(n)[1])/density<47]
if len(buttons)<(1 if welcome else 4) or low:bad.append('boutons %d dont petits %s'%(len(buttons),[n.get('text') for n in low]))
face=box(words[1])[1]-box(words[0])[3] if len(words)>1 else 0
print('ECRAN_'+('FAUX' if bad else 'BON'),name,'ecran-tourne',root.get('rotation'),'fenetre %dx%d'%(W,H),'page',round((b-t)/density),'dp visage',round(face/density),'dp texte-bas',round((b-box(words[-1])[3])/density) if words else '-',bad)
sys.exit(1 if bad else 0)
PY
fails=0; seen=0
screens="480x800@240 540x960@240 720x1280@320 720x1280@360 720x1480@320 720x1600@320 1080x1920@420 1080x1920@480 1080x2160@480 1080x2340@420 1080x2400@400 1080x2400@540 1440x3200@560 1080x2640@420 1768x2208@420 1200x2000@240 1600x2560@320"
round() { # state
  for font in 1.0 $([ "$1" = actif ] && echo 1.3) 2.0; do adb shell settings put system font_scale $font
    for s in $screens; do dpi="${s#*@}"; adb shell wm size "${s%@*}"; adb shell wm density "$dpi"; sleep 3
      adb shell am start -n $pkg/.MainActivity > /dev/null 2>&1; sleep 3; code=2
      for again in 1 2 3; do dump; python3 /tmp/home.py "$RUNNER_TEMP/s.xml" "$1 $s texte=$font" "$dpi" > /tmp/home.txt; code=$?; [ $code = 0 ] && break; sleep 3; done
      cat /tmp/home.txt; seen=$((seen+1)); [ $code = 0 ] || fails=$((fails+1))
      case "$s" in 480x800@240|720x1280@360|1080x1920@480|1080x2340@420|1768x2208@420) adb exec-out screencap -p > "$RUNNER_TEMP/vues/$1-$font-$s.png";; esac
    done; done
  adb shell settings put system font_scale 1.0; adb shell wm size reset; adb shell wm density reset; sleep 4; }
fact() { if [ "$2" = yes ]; then echo "ECRANS_OK $1"; else echo "ECRANS_FAILED $1"; fi; }
adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 5
round bienvenue
tap 'Activer ma protection'; sleep 25; round actif
adb shell svc wifi disable; adb shell svc data disable; sleep 45; round panne; adb shell svc wifi enable; adb shell svc data enable; sleep 25
tap 'Mettre en pause'; sleep 2; tap '1 heure' || tap 'heure'; sleep 5; round pause
fact "accueil-entier-sans-defilement $((seen-fails))/$seen" "$([ "$fails" = 0 ] && echo yes || echo no)"
echo "== telephone couche sur le cote"
turned=no
adb shell settings put system accelerometer_rotation 0
for s in 1080x2340@420 720x1280@320 1768x2208@420 1600x2560@320; do adb shell wm size "${s%@*}"; adb shell wm density "${s#*@}"; sleep 3
  for r in 1 2 3; do adb shell settings put system user_rotation $r; sleep 1; adb shell am start -n $pkg/.MainActivity > /dev/null 2>&1; sleep 4; dump
    python3 /tmp/home.py "$RUNNER_TEMP/s.xml" "couche-$r $s" "${s#*@}" || { if [ "$api$s" = 291768x2208@420 ]; then echo "ECRANS_LIMITE Android 10 ignore le verrou portrait sur un pliable ouvert"; else turned=yes; fi; }; adb exec-out screencap -p > "$RUNNER_TEMP/vues/zcouche-$r-$s.png"; adb shell input keyevent 3; sleep 1; done; adb shell settings put system user_rotation 0; done
fact portrait-uniquement "$([ "$turned" = no ] && echo yes || echo no)"
fact application-vivante "$([ -n "$(adb shell pidof $pkg)" ] && echo yes || echo no)"; adb logcat -d | grep -c 'FATAL EXCEPTION' | sed 's/^/PLANTAGES /'
cd "$RUNNER_TEMP/vues" && ls | wc -l && montage -label '%t' -geometry 220x460+6+6 -tile 15x *.png -quality 60 /tmp/vues.jpg 2>/dev/null || { sudo apt-get install -y imagemagick > /dev/null 2>&1; montage -label '%t' -geometry 220x460+6+6 -tile 15x *.png -quality 60 /tmp/vues.jpg; }
echo DEBUT_VUES; base64 -w 4000 /tmp/vues.jpg; echo FIN_VUES
