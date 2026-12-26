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
fact() { if [ "$2" = yes ]; then echo "INTERFACE_OK $1"; else echo "INTERFACE_FAILED $1"; fi; }
cat > /tmp/audit.py <<'PY'
import re,sys,xml.etree.ElementTree as E
page,density=sys.argv[2],float(sys.argv[3])/160
try: root=E.parse(sys.argv[1]).getroot()
except Exception: print('PAGE',page,'illisible'); sys.exit(1)
nodes=[n for n in root.iter('node') if n.get('package')=='fr.pepouz.app']
box=lambda n:list(map(int,re.findall(r'\d+',n.get('bounds'))))
W=max((box(n)[2] for n in nodes),default=0);H=max((box(n)[3] for n in nodes),default=0)
edges=[(box(n)[1],box(n)[3]) for n in nodes if n.get('scrollable')=='true' or 'ScrollView' in (n.get('class') or '')]+[(0,H)]
def words(n): return ' '.join(filter(None,[n.get('text'),n.get('content-desc')]+[words(c) for c in n])).strip()
bad=0;seen=0
for n in nodes:
    if n.get('clickable')!='true' and n.get('checkable')!='true': continue
    a,b,c,d=box(n)
    if c<=a or d<=b or (c-a)>=W*0.98 and (d-b)>=H*0.5: continue   # hidden, or the veil behind a sheet
    seen+=1;said=words(n)
    if not said: bad+=1;print('SANS_NOM',page,n.get('class'),n.get('bounds'))
    # A row cut by the edge of the scrolling area is measured when it is whole.
    if any(abs(b-t)<=2 or abs(d-u)<=2 for t,u in edges): continue
    if (c-a)/density<47.5 or (d-b)/density<47.5: bad+=1;print('TROP_PETIT',page,repr(said[:50]),round((c-a)/density),'x',round((d-b)/density),'dp')
print('PAGE',page,'actions',seen,'defauts',bad);sys.exit(1 if bad else 0)
PY
fails=0; look() { sleep 1; dump; dpi="$(adb shell wm density | tr -d '\r' | grep -oE '[0-9]+' | tail -1)"; python3 /tmp/audit.py "$RUNNER_TEMP/q.xml" "$1" "$dpi" || fails=$((fails+1)); }
down() { adb shell input swipe 540 1700 540 500 350; sleep 1; }
"$tools/zipalign" -P 16 -f 4 "$3" /tmp/a.apk; "$tools/apksigner" sign --ks /tmp/t.p12 --ks-pass pass:throwaway --out /tmp/app.apk /tmp/a.apk; adb install -r /tmp/app.apk > /dev/null
open() { adb shell am force-stop $pkg; adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 5; }
adb shell appops set $pkg ACTIVATE_VPN allow; adb shell pm grant $pkg android.permission.POST_NOTIFICATIONS 2>/dev/null
open; look bienvenue; tap 'Activer ma protection' > /dev/null || true; sleep 15; look accueil
tour() { # suffix
  open; look "accueil$1"; tap 'Mettre en pause' > /dev/null && { look "pause$1"; tap 'Annuler' > /dev/null; }
  tap 'Activité' > /dev/null && look "activite$1"
  for page in 'Exceptions' 'Sécurité du téléphone' "Comment fonctionne Pépouz'" 'Aide et contact' "Soutenir Pépouz'" 'À propos'; do
    adb shell input keyevent 3; adb shell am start -n $pkg/.MainActivity > /dev/null; sleep 1; tap 'Réglages' > /dev/null; sleep 1; look "reglages$1"
    if tap "$page" > /dev/null || { adb shell input swipe 540 600 540 1800 300; tap "$page" > /dev/null; }; then look "$page$1"; down; look "$page$1-bas"; down; look "$page$1-fin"; adb shell input keyevent 4; else fails=$((fails+1)); echo "PAGE $page$1 introuvable"; sed 's/\xc2\xa0/ /g' "$RUNNER_TEMP/q.xml" | grep -oE 'text="[^"]{2,60}"' | head -20; fi
  done; }
tour ""; adb shell settings put system font_scale 2.0; sleep 3; tour "-texte-double"; adb shell settings put system font_scale 1.0; sleep 2
fact accessibilite-chaque-action-nommee-et-assez-grande "$([ "$fails" = 0 ] && echo yes || echo no)"
echo "LECTEUR $(adb shell pm list packages | tr -d '\r' | grep -iE 'talkback|accessibility' | tr '\n' ' ')"
reader="$(adb shell pm list packages | tr -d '\r' | sed -n 's/^package://p' | grep -m1 -x 'com.google.android.marvin.talkback')"
if [ -n "$reader" ]; then
  adb shell settings put secure enabled_accessibility_services "$reader/com.google.android.marvin.talkback.TalkBackService"; adb shell settings put secure accessibility_enabled 1; sleep 12
  adb logcat -c; open; mkdir -p "$RUNNER_TEMP/reader"; adb exec-out screencap -p > "$RUNNER_TEMP/reader/0.png"
  # TalkBack's own keyboard: Alt and right arrow go to the next element.
  for i in $(seq 1 9); do adb shell input keycombination 57 22; sleep 2; adb exec-out screencap -p > "$RUNNER_TEMP/reader/$i.png"; done
  adb logcat -d | tr -d '\r' | grep -iE 'talkback' | grep -iE 'speak|utter|text=' | cut -c1-260 | tail -40 | sed 's/^/LU /'
  adb shell dumpsys accessibility | tr -d '\r' | grep -iE 'touchExploration|Enabled services|Bound services' | cut -c1-200 | head -6; fact lecteur-application-vivante "$([ -n "$(adb shell pidof $pkg)" ] && echo yes || echo no)"
  adb shell settings delete secure enabled_accessibility_services > /dev/null; adb shell settings put secure accessibility_enabled 0; sleep 3
else echo "INTERFACE_SANS_PREUVE lecteur d ecran absent de cette image"; fi
echo "== taches terminees apres un demarrage"
# Seen on Android 15: a job replaced while the protection starts never said that it had ended.
for turn in 1 2 3; do adb shell am force-stop $pkg; adb shell am start -W -n $pkg/.MainActivity > /dev/null; sleep 45; echo "REPOS_TACHES_ACTIVES tour=$turn $(adb shell dumpsys jobscheduler | tr -d '\r' | sed -n '/Active jobs:/,/^$/p' | grep -c 'fr.pepouz.app/.RefreshJob')"; done | tee /tmp/actives.txt
fact taches-de-fond-terminees "$(grep -q 'tour=3' /tmp/actives.txt && ! grep -qE 'tour=[123] [1-9]' /tmp/actives.txt && echo yes || echo no)"
echo "== au repos, ecran eteint"
open; adb shell input keyevent 3; adb shell svc power stayon false; adb shell dumpsys battery unplug; pid="$(adb shell pidof $pkg | tr -d '\r')"
state() { adb shell "cat /proc/$pid/stat | cut -d' ' -f14,15; ls /proc/$pid/task | wc -l; grep -E 'VmRSS' /proc/$pid/status; grep -h ctxt /proc/$pid/task/*/status | awk '{n+=\$2} END {print \"reveils\",n}'" | tr -d '\r' | tr '\n' ' '; }
adb shell input keyevent 223; sleep 60; adb shell dumpsys batterystats --reset > /dev/null; echo "REPOS debut $(state)"; sleep 900; echo "REPOS fin-15-min $(state)"
uid="$(adb shell dumpsys package $pkg | tr -d '\r' | grep -m1 -oE '(userId|appId)=[0-9]+' | cut -d= -f2)"; adb shell dumpsys batterystats $pkg | tr -d '\r' | grep -iE "u0a$((uid-10000))|wake lock|Total cpu|Mobile network|Wi-Fi network|Foreground services" | head -14 | sed 's/^/REPOS_ANDROID /'
adb shell dumpsys meminfo $pkg | tr -d '\r' | grep -E 'TOTAL PSS|TOTAL:|Java Heap|Native Heap:' | head -4 | sed 's/^/REPOS_MEMOIRE /'
echo "== taches de mise a jour : duree reelle"
jobs() { adb shell dumpsys jobscheduler $pkg | tr -d '\r' | grep -E "(START|STOP)[^:]*: .*RefreshJob" | tail -"$2" | sed "s/^ */REPOS_TACHE $1 /"; }
job() { adb shell cmd jobscheduler run -f $pkg "$1" > /dev/null; }
jobs pendant-la-veille 12
for id in 11 12; do job $id; sleep 25; done; jobs reseau-present 4
adb shell cmd connectivity airplane-mode enable 2>/dev/null || { adb shell svc wifi disable; adb shell svc data disable; }; sleep 5
for id in 11 12; do job $id; sleep 75; done; jobs sans-reseau 6
adb shell cmd connectivity airplane-mode disable 2>/dev/null; adb shell svc wifi enable; adb shell svc data enable
now="$(adb shell pidof $pkg | tr -d '\r')"; echo "REPOS_PROCESSUS avant=$pid apres=$now"
[ "$now" = "$pid" ] || adb logcat -d -b events,crash,system 2>/dev/null | tr -d '\r' | grep -E "am_(kill|proc_died|proc_start|crash|anr|low_memory).*$pkg|FATAL|lowmemorykiller" | tail -20 | sed 's/^/REPOS_FIN_DE_PROCESSUS /'
adb shell dumpsys battery reset; adb shell input keyevent 224; fact repos-meme-processus "$([ "$(adb shell pidof $pkg | tr -d '\r')" = "$pid" ] && echo yes || echo no)"
