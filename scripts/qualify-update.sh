#!/usr/bin/env bash
# Whole update path on a disposable emulator: production build, throwaway signer, stand-in release host.
# Nothing leaves this machine: the names of GitHub point to it, for the emulator only.
# Usage: qualify-update.sh UNSIGNED_APK VERSION EVIDENCE [NEXT_UNSIGNED_APK NEXT_VERSION NEXT_CODE]
# Without a real next version, a disposable copy of the first one is given another number.
set -euo pipefail
apk="$1"; version="$2"; out="$3"; api=33; pkg=fr.pepouz.app; next="${5:-0.9.9}"; next_code="${6:-999}"; mkdir -p "$out"
tools="$ANDROID_HOME/build-tools/35.0.0"; work="$(mktemp -d)"
for who in ours other; do keytool -genkeypair -keystore "$work/$who.p12" -storetype PKCS12 -storepass throwaway -alias t -keyalg RSA -keysize 2048 -validity 2 -dname "CN=Disposable $who" 2>/dev/null; done
sign() { "$tools/zipalign" -P 16 -f 4 "$2" "$work/aligned.apk"; "$tools/apksigner" sign --ks "$work/$1.p12" --ks-pass pass:throwaway --out "$3" "$work/aligned.apk"; }
sign ours "$apk" "$work/current.apk"
if [ -n "${4:-}" ]; then cp "$4" "$work/next-unsigned.apk"; else python3 scripts/rename-apk-version.py "$apk" "$work/next-unsigned.apk" "$version" "$next" 999; fi
sign ours "$work/next-unsigned.apk" "$work/next.apk"; sign other "$work/next-unsigned.apk" "$work/foreign.apk"
"$tools/aapt2" dump badging "$work/next.apk" | head -1
sha() { sha256sum "$1" | cut -d' ' -f1; }

# One certificate authority, known to the emulator only.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$work/ca.key" -out "$work/ca.crt" -subj "/CN=Disposable rehearsal authority" -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$work/h.key" -out "$work/h.csr" -subj "/CN=api.github.com" 2>/dev/null
printf 'subjectAltName=DNS:api.github.com,DNS:github.com,DNS:release-assets.githubusercontent.com,DNS:pepouz-listes.pages.dev\n' > "$work/ext"
openssl x509 -req -in "$work/h.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/ext" -out "$work/h.crt" 2>/dev/null
echo '{"status":404}' > "$work/state"
# Some runner images already serve port 443: without our stand-in host, every update check below would fail for no reason.
for service in nginx apache2; do sudo systemctl stop "$service" 2>/dev/null || true; done
sudo ss -ltnp 'sport = :443' || true
sudo python3 scripts/fake-release-host.py "$work/state" "$work/h.crt" "$work/h.key" > "$out/requests.txt" 2>&1 &
sudo apt-get update -qq; sudo apt-get install -y -qq dnsmasq-base imagemagick > /dev/null
up="$(resolvectl dns 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+){3}' | head -1)"
sudo dnsmasq --no-daemon --no-resolv --no-hosts --listen-address=127.0.0.1 --bind-interfaces --server="${up:-1.1.1.1}" \
  --address=/security.cloudflare-dns.com/1.1.1.2 --address=/livebox.home/192.168.1.1 --address=/imprimante/192.168.1.40 --address=/api.github.com/10.0.2.2 --address=/github.com/10.0.2.2 --address=/release-assets.githubusercontent.com/10.0.2.2 --address=/pepouz-listes.pages.dev/10.0.2.2 > "$out/dns.txt" 2>&1 &
sleep 2
pgrep -f fake-release-host.py > /dev/null || { cat "$out/requests.txt"; echo "UPDATE_ENVIRONMENT port 443 unavailable"; exit 1; }

image="system-images;android-$api;google_apis;x86_64"
for attempt in 1 2 3; do sdkmanager emulator platform-tools "$image" > /dev/null && break; test "$attempt" -lt 3; sleep 10; done
sudo chmod 666 /dev/kvm
export ANDROID_USER_HOME="$RUNNER_TEMP/u-user" ANDROID_AVD_HOME="$RUNNER_TEMP/u-user/avd"; mkdir -p "$ANDROID_AVD_HOME"
printf 'no\n' | avdmanager create avd --force --name u --package "$image" --path "$ANDROID_AVD_HOME/u.avd"
cfg="$ANDROID_AVD_HOME/u.avd/config.ini"; sed -i '/^hw.lcd\./d;/^skin\./d;/^hw.ramSize/d' "$cfg"
printf '%s\n' hw.lcd.width=1080 hw.lcd.height=2340 hw.lcd.density=420 skin.name=1080x2340 skin.path=1080x2340 hw.ramSize=3072 >> "$cfg"
export PATH="$ANDROID_HOME/platform-tools:$PATH" ANDROID_SERIAL=emulator-5554
"$ANDROID_HOME/emulator/emulator" -avd u -port 5554 -dns-server 127.0.0.1 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect > "$RUNNER_TEMP/u.log" 2>&1 &
trap 'adb emu kill || true; sudo pkill -f fake-release-host.py || true; sudo pkill dnsmasq || true; rm -rf "$work"' EXIT
for i in $(seq 1 180); do [ "$(timeout 5s adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" = 1 ] && break; sleep 2; done; sleep 20
set +e
adb() { timeout 180 "$ANDROID_HOME/platform-tools/adb" "$@"; }
adb root > /dev/null; sleep 4; adb wait-for-device
hash="$(openssl x509 -subject_hash_old -noout -in "$work/ca.crt")"; adb push "$work/ca.crt" "/data/local/tmp/$hash.0" > /dev/null
adb shell "mkdir -p /data/local/tmp/ca && cp /system/etc/security/cacerts/* /data/local/tmp/ca/ && mount -t tmpfs tmpfs /system/etc/security/cacerts && cp /data/local/tmp/ca/* /data/local/tmp/$hash.0 /system/etc/security/cacerts/ && chown root:root /system/etc/security/cacerts/* && chmod 644 /system/etc/security/cacerts/* && chcon u:object_r:system_file:s0 /system/etc/security/cacerts/*"
adb shell settings put global window_animation_scale 0; adb shell settings put global hide_error_dialogs 1; adb shell svc power stayon true
fact() { if [ "$2" = yes ]; then echo "UPDATE_OK $1"; else echo "UPDATE_FAILED $1"; fi; }
same() { if [ "$1" = "$2" ]; then echo yes; else echo no; fi; }
dump() { timeout 25s adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; adb exec-out cat /sdcard/ui.xml 2>/dev/null | sed 's/\xc2\xa0/ /g' > "$RUNNER_TEMP/u.xml"; }
sees() { dump; if [ "$(grep -cF "$1" "$RUNNER_TEMP/u.xml")" -gt 0 ]; then echo yes; else echo no; fi; }
await() { for i in $(seq 1 "${2:-20}"); do [ "$(sees "$1")" = yes ] && { echo yes; return; }; sleep 2; done; echo no; }
tap() {
  for attempt in 1 2 3 4 5 6; do dump
    xy="$(python3 - "$RUNNER_TEMP/u.xml" "$1" <<'PY'
import re,sys,xml.etree.ElementTree as E
try: nodes=list(E.parse(sys.argv[1]).iter('node'))
except Exception: nodes=[]
norm=lambda v:v.replace('\u2019',"'").casefold().strip()
for n in [n for n in reversed(nodes) if n.get('clickable')=='true']+nodes:
    if any(v==norm(sys.argv[2]) or v.startswith((norm(sys.argv[2])+'\n',norm(sys.argv[2])+'. ',norm(sys.argv[2])+', ')) for v in (norm(n.get('text')),norm(n.get('content-desc')))):
        a=list(map(int,re.findall(r'\d+',n.get('bounds')))); print((a[0]+a[2])//2,(a[1]+a[3])//2); break
PY
)"
    # shellcheck disable=SC2086
    if [ -n "$xy" ]; then adb shell input tap $xy; return 0; fi
    if [ "$attempt" -gt 2 ]; then adb shell input swipe 540 1700 540 1000 300; fi; sleep 2
  done; echo "UI control not found: $1"; return 1; }
n=0; shot() { n=$((n+1)); sleep 1; adb exec-out screencap -p > "$out/$(printf %02d $n)-$1.png"; }
open() { adb shell am start -W -n "$pkg/.MainActivity" > /dev/null; sleep 4; }
tunnel() { for i in $(seq 1 "${1:-20}"); do if [ "$(adb shell ip addr 2>/dev/null | grep -c '10\.231\.0\.1/')" -gt 0 ]; then echo yes; return; fi; sleep 2; done; echo no; }
code() { adb shell dumpsys package "$pkg" | tr -d '\r' | grep -m1 -oE 'versionCode=[0-9]+' | cut -d= -f2; }
stored() { adb shell "ls /data/data/$pkg/files/update.apk 2>/dev/null" | grep -c update.apk; }
asks() { grep -c "REQUETE $1" "$out/requests.txt"; }
resolves() { local said; said="$(adb shell ping -c1 -W1 "$1" 2>&1 | tr -d '\r')"; if grep -qE '^PING .*\([0-9a-f.:]+\)' <<< "$said"; then echo yes; else echo no; fi; }
retry() { for i in $(seq 1 "$2"); do [ "$(resolves "$1")" = yes ] && { echo yes; return; }; sleep 2; done; echo no; }
no() { if [ "$1" = no ]; then echo yes; else echo no; fi; }
# The first group is in both lists, the second only in the new one: it must open before and stay closed after.
names() {
  fact "$1-site-ouvert" "$(retry www.wikipedia.org 8)"
  for ad in googleads.g.doubleclick.net pagead2.googlesyndication.com; do fact "$1-bloque-$ad" "$(no "$(resolves "$ad")")"; done
  [ -n "$rotation" ] || return 0
  for ad in www.teads.tv www.taboola.com www.smartadserver.com; do echo "NOUVEAU_NOM $1 $ad ouvert=$(resolves "$ad")"; [ "$2" = avant ] || fact "$1-bloque-$ad" "$(no "$(resolves "$ad")")"; done
}
rotation="${4:-}"
# The backup is a public service: seen silent twice from these machines. When it does not answer the machine itself, the facts that need it prove nothing.
backup() { local size; size="$(printf 'AAABAAABAAAAAAAAA3d3dwl3aWtpcGVkaWEDb3JnAAABAAE=' | base64 -d | curl -s -m 10 -H 'Content-Type: application/dns-message' -H 'Accept: application/dns-message' --data-binary @- -o /dev/null -w '%{http_code}/%{size_download}/%{time_total}' https://doh.cleanbrowsing.org/doh/security-filter/)"; echo "SECOURS_PUBLIC $size"; case "$size" in 200/[1-9][0-9]*) silent=no;; *) silent=yes;; esac; }
through() { backup; if [ "$2" = no ] && [ "$silent" = yes ]; then echo "UPDATE_SANS_PREUVE $1 (secours public muet)"; else fact "$1" "$2"; fi; }
# The first DNS service is cut inside the emulator. Twelve names never asked before must still open, and quickly.
outage() {
  adb shell iptables -I OUTPUT -d 1.1.1.2 -j DROP; from=$(date +%s%3N); opened=0
  for name in $2; do if [ "$(resolves "$name")" = yes ]; then opened=$((opened+1)); fi; done
  spent=$(( $(date +%s%3N) - from )); echo "PANNE $1 ouverts=$opened/12 duree_ms=$spent"
  adb shell iptables -D OUTPUT -d 1.1.1.2 -j DROP
}
home() { for name in livebox.home imprimante; do echo "RESEAU_LOCAL $1 $name=$(resolves "$name")"; done; }
search() { tap 'Réglages'; sleep 2; tap 'Mises à jour'; }

# The build under the former identifier is another application for Android. The new one must take over cleanly.
if [ -n "${PEPOUZ_FORMER_APK:-}" ]; then
  sign ours "$PEPOUZ_FORMER_APK" "$work/former.apk"; former="$("$tools/aapt2" dump badging "$work/former.apk" | sed -n "s/^package: name='\([^']*\)'.*/\1/p")"
  adb install "$work/former.apk" > /dev/null; adb shell appops set "$former" ACTIVATE_VPN allow; adb shell pm grant "$former" android.permission.POST_NOTIFICATIONS
  new="$pkg"; pkg="$former"; adb shell am start -W -n "$former/$former.MainActivity" > /dev/null; sleep 4; tap 'Activer ma protection'; fact ancienne-application-active "$(tunnel)"; sleep 5; pkg="$new"
fi
owner() { adb shell dumpsys connectivity | tr -d '\r' | grep -oE 'VPN:[a-z.]+' | tail -1 | cut -d: -f2; }
# The automatic threat list, from a stand-in host, with the disposable key built into this candidate only.
if [ -n "${THREATS_KEY:-}" ]; then
  mkdir -p "$work/menaces"
  serve() { # generation, private key, names: a second, independent writing of the signed format
    local g="$1" k="$2" m="$work/m"; shift 2; printf '%s\n' "$@" | LC_ALL=C sort > "$work/b"
    printf 'pepouze.security-feed.v1\npepouz-menaces\n%s\n%s\n%s\n%s\n' "$g" "$(( ($(date +%s) + 6*86400) * 1000 ))" "$(stat -c %s "$work/b")" "$(sha256sum "$work/b" | cut -d' ' -f1)" > "$m"
    openssl dgst -sha256 -sign "$k" "$m" | od -An -v -tx1 | tr -d ' \n' >> "$m"; echo >> "$m"; mv "$work/b" "$work/menaces/menaces.txt"; mv "$m" "$work/menaces/menaces-manifeste.txt"; }
  given() { grep -c 'pepouz-listes.pages.dev/menaces-manifeste' "$out/requests.txt"; }
  again() { local n; n="$(given)"; open; tap 'Réglages'; sleep 2; tap 'Mises à jour'; for i in $(seq 1 20); do [ "$(given)" -gt "$n" ] && break; sleep 2; done; fact "$1-demandee" "$(if [ "$(given)" -gt "$n" ]; then echo yes; else echo no; fi)"; sleep 8; }
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$work/foreign.pem" 2>/dev/null
  serve 1 "$THREATS_KEY" debian.org
  adb install "$work/current.apk" > /dev/null; adb shell appops set "$pkg" ACTIVATE_VPN allow; adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS
  fact menace-ouverte-sans-protection "$(resolves www.debian.org)"
  open; tap 'Activer ma protection'; fact protection-demarree "$(tunnel)"; for i in $(seq 1 45); do [ "$(given)" -gt 0 ] && break; sleep 2; done; sleep 10
  fact liste-recue-toute-seule "$(if [ "$(given)" -gt 0 ]; then echo yes; else echo no; fi)"; fact menace-bloquee "$(no "$(resolves packages.debian.org)")"; fact site-normal-ouvert "$(resolves www.gnu.org)"; fact publicite-bloquee "$(no "$(resolves googleads.g.doubleclick.net)")"
  open; tap 'Accueil'; fact accueil-rassurant "$(await 'Tout fonctionne' 10)"; shot menaces-accueil
  serve 2 "$THREATS_KEY" debian.org google.com; again liste-dangereuse; fact liste-dangereuse-refusee "$(resolves drive.google.com)"; fact ancienne-liste-gardee "$(no "$(resolves wiki.debian.org)")"; shot menaces-refus
  serve 3 "$work/foreign.pem" gnu.org; again cle-etrangere; fact cle-etrangere-refusee "$(resolves ftp.gnu.org)"; fact ancienne-liste-toujours-gardee "$(no "$(resolves lists.debian.org)")"
  serve 4 "$THREATS_KEY" kernel.org; again liste-suivante; fact nom-retire-rouvert "$(resolves bugs.debian.org)"; fact nouveau-nom-bloque "$(no "$(resolves git.kernel.org)")"
  adb root > /dev/null; sleep 3; adb wait-for-device; adb shell kill -9 "$(adb shell pidof "$pkg" | tr -d '\r')"; sleep 25; open; sleep 5; fact liste-gardee-apres-arret "$(no "$(resolves lore.kernel.org)")"
  tap 'Réglages'; sleep 2; tap 'Menaces'; sleep 6; fact menaces-coupees-par-l-utilisateur "$(resolves docs.kernel.org)"; tap 'Menaces'; sleep 8; fact menaces-remises "$(no "$(resolves patchwork.kernel.org)")"
  rm "$work/menaces/"*; again hote-absent; fact hote-absent-protection-intacte "$(no "$(resolves www.kernel.org)")"; tap 'Accueil'; fact accueil-reste-rassurant "$(await 'Tout fonctionne' 10)"; shot menaces-hote-absent
  fact aucun-plantage "$(same "$(adb logcat -d -b crash | grep -c "$pkg")" 0)"; sort "$out/requests.txt" | uniq -c
  montage "$out"/*.png -resize 330x -tile 5x -geometry +10+10 -background '#808080' "$RUNNER_TEMP/u.png"; convert "$RUNNER_TEMP/u.png" -quality 84 "$RUNNER_TEMP/u.jpg"
  echo PEPOUZ_SHEET_BEGIN; base64 -w 1000 "$RUNNER_TEMP/u.jpg"; echo PEPOUZ_SHEET_END; exit 0
fi
adb install "$work/current.apk" > /dev/null; before="$(code)"; echo "VERSION avant=$before"
adb shell appops set "$pkg" ACTIVATE_VPN allow; adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS
open; tap 'Activer ma protection'; fact protection-demarree "$(tunnel)"; sleep 10
if [ -n "${former:-}" ]; then
  echo "VPN $(owner)"; adb shell am start -W -n "$former/$former.MainActivity" > /dev/null; sleep 5; shot ancienne-remplacee
  adb uninstall "$former" > /dev/null; sleep 5; fact protection-apres-retrait-de-l-ancienne "$(tunnel 5)"; fact ancienne-retiree "$(same "$(adb shell pm list packages | tr -d '\r' | grep -cx "package:$former")" 0)"
fi
names version-actuelle avant
home version-actuelle; outage version-actuelle "www.lemonde.fr www.lefigaro.fr www.ouest-france.fr www.sudouest.fr www.ladepeche.fr www.midilibre.fr www.service-public.fr www.education.gouv.fr www.inserm.fr www.cnrs.fr www.inrae.fr www.ademe.fr"; sleep 35
open; tap 'Réglages'; sleep 2; tap 'Animations et vibrations'; sleep 2; fact choix-pose-avant "$(sees 'Désactivées')"; shot reglages
echo "== aucune publication"; search; fact aucune-publication-dite "$(await 'Aucune version publiée' 25)"; shot aucune
[ "$(asks api.github.com)" -gt 0 ] || { echo "INSTRUMENT INVALIDE : le faux serveur n'a rien reçu"; adb logcat -d | grep -iE "pepouz|cert" | tail -20; }
offer() { printf '{"version":"%s","apk":"%s","digest":"%s"}' "$1" "$2" "$3" > "$work/state.new"; mv "$work/state.new" "$work/state"; }
echo "== version plus ancienne"; offer 0.8.9 "$work/next.apk" "$(sha "$work/next.apk")"; tap 'Mises à jour'
fact ancienne-version-ignoree "$(await 'À jour' 25)"; shot ancienne; fact rien-telecharge "$(same "$(asks release-assets)" 0)"
echo "== empreinte fausse"; offer "$next" "$work/next.apk" "$(printf '0%.0s' $(seq 64))"; tap 'Mises à jour'
fact empreinte-fausse-refusee "$(await 'La recherche a échoué' 40)"; shot empreinte; fact empreinte-rien-garde "$(same "$(stored)" 0)"
echo "== signature etrangere"; offer "$next" "$work/foreign.apk" "$(sha "$work/foreign.apk")"; got="$(asks release-assets)"; tap 'Mises à jour'
for i in $(seq 1 20); do [ "$(asks release-assets)" -gt "$got" ] && break; sleep 2; done; sleep 6
fact signature-etrangere-telechargee "$(if [ "$(asks release-assets)" -gt "$got" ]; then echo yes; else echo no; fi)"
fact signature-etrangere-refusee "$(await 'La recherche a échoué' 20)"; shot etrangere; fact signature-rien-garde "$(same "$(stored)" 0)"
echo "== vraie mise a jour"; offer "$next" "$work/next.apk" "$(sha "$work/next.apk")"; tap 'Mises à jour'
fact nouvelle-version-prete "$(await 'Nouvelle version prête' 40)"; shot prete
fact notification-presente "$(if [ "$(adb shell dumpsys notification --noredact | grep -c 'Nouvelle version prête')" -gt 0 ]; then echo yes; else echo no; fi)"
tap 'Mises à jour'; sleep 3; shot autorisation; fact autorisation-expliquee "$(sees 'Une autorisation à donner')"
tap 'Plus tard'; adb shell appops set "$pkg" REQUEST_INSTALL_PACKAGES allow; sleep 1
tap 'Mises à jour'; sleep 3; shot confirmation; tap 'Installer'; sleep 5; shot android
tap 'Update' || tap 'Install'; for i in $(seq 1 40); do [ "$(code)" = "$next_code" ] && break; sleep 2; done
after="$(code)"; echo "VERSION apres=$after"; fact version-installee "$(same "$after" "$next_code")"
fact protection-revenue-sans-ouvrir "$(tunnel 40)"; shot apres
sleep 8; names apres-mise-a-jour apres
home apres-mise-a-jour; for name in livebox.home imprimante; do fact "reseau-local-$name" "$(resolves "$name")"; done
fact nom-local-inconnu-refuse "$(no "$(resolves inconnu.home)")"
outage apres-mise-a-jour "www.lesechos.fr www.leparisien.fr www.letelegramme.fr www.lavoixdunord.fr www.dna.fr www.nicematin.com www.ameli.fr www.caf.fr www.meteofrance.fr www.ign.fr www.brgm.fr www.cea.fr"
through panne-tous-les-noms-ouverts "$(same "$opened" 12)"; fact panne-reste-rapide "$(if [ "$spent" -lt 25000 ]; then echo yes; else echo no; fi)"
sleep 32; names apres-la-panne apres
# Android's own button first, then the icon: both must really show the application.
front() { adb shell dumpsys window | tr -d '\r' | grep -m1 mCurrentFocus | grep -c "$pkg/"; }
tap 'Open'; sleep 6; fact bouton-ouvrir-ouvre "$(same "$(front)" 1)"; shot bouton-ouvrir
fact quoi-de-neuf-absent "$(no "$(sees 'Quoi de neuf')")"
adb shell input keyevent 3; sleep 2; adb shell monkey -p "$pkg" -c android.intent.category.LAUNCHER 1 > /dev/null 2>&1; sleep 5; fact icone-ouvre "$(same "$(front)" 1)"
tap 'Réglages'; sleep 2; shot reglages-apres; fact ecran-des-reglages-vu "$(sees 'Exceptions')"; fact reglages-conserves "$(sees 'Désactivées')"
# A long outage: only the backup service is left, and it recognises far fewer threats. The interface must say so, then take it back.
shows() { adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; if adb exec-out cat /sdcard/ui.xml | grep -qF "$1"; then echo yes; else echo no; fi; }
adb shell iptables -I OUTPUT -d 1.1.1.2 -j DROP; adb shell iptables -I OUTPUT -d 1.0.0.2 -j DROP; open; tap "Accueil"; from=$SECONDS; weak=no
for i in $(seq 1 24); do resolves "s$i-$RANDOM.wikipedia.org" > /dev/null; weak="$(shows "moins bien bloqu")"; [ "$weak" = yes ] && break; sleep 5; done
echo "SECOURS_ANNONCE $weak secondes=$((SECONDS-from))"; through secours-annonce-sur-l-accueil "$weak"; shot secours-accueil; tap "Réglages"; sleep 2; through secours-annonce-dans-les-reglages "$(shows "Moins bien bloqu")"; shot secours-reglages; tap "Accueil"
adb shell iptables -D OUTPUT -d 1.1.1.2 -j DROP; adb shell iptables -D OUTPUT -d 1.0.0.2 -j DROP; back=no
for i in $(seq 1 20); do resolves "r$i-$RANDOM.wikipedia.org" > /dev/null; back="$(shows "Tout fonctionne")"; [ "$back" = yes ] && break; sleep 4; done; fact secours-retire-des-le-retour "$back"
sleep 15; fact ancien-fichier-nettoye "$(same "$(stored)" 0)"
if [ -n "$rotation" ]; then
  # The public host still serves the list of the previous key: it must be refused without losing the new one.
  tap 'Accueil'; sleep 2; shot accueil-apres; tap 'Réglages'; sleep 2; tap 'Mises à jour'; sleep 25; shot recherche-hote-precedent; adb logcat -d | grep -ci 'fr.pepouz.app.*RefreshJob'; fact recherche-faite "$(sees 'vérifié aujourd')"; names hote-encore-ancien apres
  adb reboot; sleep 25; adb wait-for-device; for i in $(seq 1 90); do [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break; sleep 2; done
  adb shell input keyevent KEYCODE_WAKEUP; adb shell wm dismiss-keyguard; fact protection-revenue-apres-redemarrage "$(tunnel 45)"; sleep 10; names apres-redemarrage apres
fi
fact aucun-plantage "$(same "$(adb logcat -d -b crash | grep -c "$pkg")" 0)"
sort "$out/requests.txt" | uniq -c
montage "$out"/*.png -resize 330x -tile 5x -geometry +10+10 -background '#808080' "$RUNNER_TEMP/u.png"; convert "$RUNNER_TEMP/u.png" -quality 84 "$RUNNER_TEMP/u.jpg"
echo PEPOUZ_SHEET_BEGIN; base64 -w 1000 "$RUNNER_TEMP/u.jpg"; echo PEPOUZ_SHEET_END
