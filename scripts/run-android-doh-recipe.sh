#!/usr/bin/env bash
set -euo pipefail
mkdir -p evidence
artifact_commit="$(git rev-parse HEAD)"
if [ "${PEPOUZ_REPLAY_CI294:-0}" = 1 ]; then
  artifact_commit=8222fc85e51ca3259708f81e8da0f76d970a7093
  git merge-base --is-ancestor "$artifact_commit" HEAD
  # Only recipe orchestration and documentation may differ; all build inputs must match.
  git diff --exit-code "$artifact_commit" HEAD -- . ':!.github/workflows/android.yml' ':!.github/workflows/android-replay.yml' ':!scripts/run-android-doh-recipe.sh' ':!docs/codex/ETAT.md'
fi
printf 'artifact=%s\nrecipe=%s\n' "$artifact_commit" "$(git rev-parse HEAD)" > evidence/recipe-provenance.txt
# SDK downloads can fail transiently (including a truncated archive).
# Retry only environment preparation; never retry or suppress recipe assertions.
sdk_ready=0
for sdk_attempt in 1 2 3; do
  if sdkmanager 'emulator' 'platform-tools' 'system-images;android-35;google_apis;x86_64'; then
    sdk_ready=1
    break
  fi
  echo "SDK preparation failed (attempt $sdk_attempt/3)" >&2
  if [ "$sdk_attempt" -lt 3 ]; then sleep "$((sdk_attempt * 10))"; fi
done
if [ "$sdk_ready" != 1 ]; then
  echo "::error::SDK preparation failed; Android recipe not executed"
  exit 1
fi
test -e /dev/kvm
sudo chmod 666 /dev/kvm
# Force both SDK tools to use the same explicit AVD directory.
export ANDROID_USER_HOME="$RUNNER_TEMP/pepouz-android-user"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"
printf 'no\n' | avdmanager create avd --force --name pepouz-recipe --package 'system-images;android-35;google_apis;x86_64' --path "$ANDROID_AVD_HOME/pepouz-recipe.avd"
test -s "$ANDROID_AVD_HOME/pepouz-recipe.avd/config.ini"
test -s "$ANDROID_AVD_HOME/pepouz-recipe.ini"
"$ANDROID_HOME/emulator/emulator" -list-avds | grep -Fx pepouz-recipe
export PATH="$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools:$PATH"
"$ANDROID_HOME/emulator/emulator" -accel-check
adb start-server
# Explicit bootstrap DNS for this disposable emulator only; application DoH unchanged.
getent ahostsv4 security.cloudflare-dns.com > evidence/host-bootstrap.txt
getent ahostsv4 doh.cleanbrowsing.org >> evidence/host-bootstrap.txt
"$ANDROID_HOME/emulator/emulator" -avd pepouz-recipe -port 5554 -no-window -no-audio -no-snapshot -no-boot-anim -dns-server 1.1.1.1,8.8.8.8 -gpu swiftshader_indirect > evidence/emulator.log 2>&1 &
emu_pid=$!
tls_pid=
trap 'status=$?; if [ -n "${official_seed:-}" ]; then rm -rf -- "$official_seed"; fi; if [ -n "$tls_pid" ]; then kill "$tls_pid" 2>/dev/null || true; fi; tail -100 evidence/emulator.log || true; adb devices -l || true; adb -s emulator-5554 emu kill || true; kill "$emu_pid" 2>/dev/null || true; exit "$status"' EXIT
export ANDROID_SERIAL=emulator-5554
for attempt in $(seq 1 120); do
  if ! kill -0 "$emu_pid" 2>/dev/null; then
    echo "::error::Emulator process exited before boot"
    exit 1
  fi
  if [ "$(timeout 5s adb get-state 2>/dev/null || true)" = device ] &&
     [ "$(timeout 5s adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" = 1 ]; then
    break
  fi
  sleep 2
done
test "$(timeout 5s adb shell getprop sys.boot_completed | tr -d '\r')" = 1
# sys.boot_completed can precede publication of the telephony service.
# CI556 stopped here with "cmd: Can't find service: phone" (exit 20).
# Wait for the framework services and retry only guest setup, not test verdicts.
framework_ready=0
for attempt in $(seq 1 30); do
  if timeout 8s adb shell svc wifi enable > evidence/framework-ready.txt 2>&1 &&
     timeout 8s adb shell svc data enable >> evidence/framework-ready.txt 2>&1 &&
     timeout 8s adb shell input keyevent 82 >> evidence/framework-ready.txt 2>&1; then
    framework_ready=1
    break
  fi
  sleep 2
done
cat evidence/framework-ready.txt
if [ "$framework_ready" != 1 ]; then
  echo "::error::Guest framework services unavailable; Android recipe not executed"
  exit 1
fi
# Boot complete does not imply network ready. Wait for actual guest resolution.
# ICMP may be blocked; a parsed IPv4 address in ping output proves lookup only.
ready=0
for attempt in $(seq 1 30); do
  if [ "$attempt" = 15 ]; then
    # One bounded recovery on the CI emulator, never on a physical device.
    adb shell svc wifi disable
    sleep 2
    adb shell svc wifi enable
    adb shell svc data enable
  fi
  : > evidence/guest-bootstrap.txt
  for host in security.cloudflare-dns.com doh.cleanbrowsing.org; do
    timeout 6s adb shell ping -c 1 -W 1 "$host" >> evidence/guest-bootstrap.txt 2>&1 || true
  done
  # Match the same hostnames used for lookup; no separate stale regex.
  if awk '$1=="PING" && $2=="security.cloudflare-dns.com" && $3 ~ /^\([0-9.]+\)$/ {a=1}
          $1=="PING" && $2=="doh.cleanbrowsing.org" && $3 ~ /^\([0-9.]+\)$/ {b=1}
          END {exit !(a&&b)}' evidence/guest-bootstrap.txt; then
    ready=1
    break
  fi
  sleep 2
done
cat evidence/guest-bootstrap.txt
adb shell dumpsys connectivity > evidence/connectivity.txt
adb shell ip route > evidence/routes.txt
if [ "$ready" != 1 ]; then
  echo "::error::Guest DNS bootstrap unavailable; application qualification not executed"
  exit 1
fi
app=$(find recipe -name Pepouze-test.apk -type f)
testapk=$(find recipe -name app-debug-androidTest.apk -type f)
test -n "$app" && test -n "$testapk"
(cd "$(dirname "$app")" && sha256sum -c Pepouze-test.apk.sha256)
# Bind both binaries to the exact checkout before installing either.
recipe_root="$(dirname "$app")"
test "$testapk" = "$recipe_root/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
(cd "$recipe_root" && sha256sum --strict -c Pepouze-probe.apk.sha256)
test "$(cat "$recipe_root/Pepouze-recipe-commit.txt")" = "$artifact_commit"
printf '%s\n' 'PEPOUZ_RECIPE_ARTIFACT_INTEGRITY_PASS' > evidence/artifact-integrity.txt
pkg=fr.bloquepub.app.experimental
  vpn_id() {
    adb shell dumpsys connectivity | awk '/NetworkAgentInfo\{network\{[0-9]+\}.*VPN CONNECTED.*10\.231\.0\.2/ {split($0,a,"network{"); split(a[2],b,"}"); print b[1]}'
  }
# Qualify preview first, on the pristine emulator, before injecting any recipe data.
  # Fresh installation of the exact user artifact; no injected corpus or trust.
  (cd phone-preview && sha256sum --strict -c Pepouze-phone-preview.apk.sha256)
  test "$(cat phone-preview/Pepouze-recipe-commit.txt)" = "$artifact_commit"
  # Exercise the representative synthetic corpus in the disposable emulator.
  # The separate four-rule preview is retained unchanged for phone handoff.
  if [ -n "${PEPOUZ_LOCAL_REAL_APK:-}" ]; then
    # Same disposable runner as compilation; never download or upload this APK.
    preview_apk="$PEPOUZ_LOCAL_REAL_APK"
    python3 - "$preview_apk" <<'PY'
import hashlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    body=z.read("assets/signed-advertising-domains.txt")
    assert hashlib.sha256(body).hexdigest()=="69466bc4793ea31ef8a97feec1ec74564d30a4dd78f1c6ec86794a243114eda1"
    assert len(body.splitlines())==6541
    assert hashlib.sha256(z.read("assets/ADS-ATTRIBUTION.txt")).hexdigest()=="46d6408668a2af79659a16b55b83b68bf5cd0d8aebfdb532a7d84539eea1e301"
PY
    echo "Qualifying local real 6540-rule APK" | tee evidence/preview-variant.txt
  elif [ "${PEPOUZ_REPLAY_CI294:-0}" = 1 ]; then
    preview_apk=phone-preview/Pepouze-phone-preview.apk
    echo "Qualifying historical four-rule APK" | tee evidence/preview-variant.txt
  else
    # Current qualification must never silently downgrade to four rules.
    (cd phone-preview && sha256sum --strict -c Pepouze-scale-recipe.apk.sha256)
    preview_apk=phone-preview/Pepouze-scale-recipe.apk
    python3 - "$preview_apk" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    lines=z.read("assets/signed-advertising-domains.txt").decode("ascii").splitlines()
    assert lines[0]=="pepouz:ads:scope:v1"
    assert len(lines)==6541 and len(set(lines[1:]))==6540
    assert sum(x.startswith("e:scale-") and x.endswith(".invalid") for x in lines[1:])==6536
PY
    echo "Qualifying synthetic 6540-rule APK" | tee evidence/preview-variant.txt
  fi
  adb install "$preview_apk"
  adb install -t "$testapk"
  adb shell svc wifi enable
  adb shell svc data enable
  adb shell input keyevent KEYCODE_WAKEUP
  adb shell input keyevent 82
  adb logcat -c
  adb shell am start -W -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  consent_clicked=0
  anr_recovered=0
  consent_retry=0
  for attempt in $(seq 1 30); do
    if [ -n "$(vpn_id)" ]; then break; fi
    # Some emulator images can obscure the dialog after cold start.
    # Retry the ordinary consent activity once; never grant VPN by shell policy.
    if [ "$attempt" = 12 ] && [ "$consent_clicked" = 0 ]; then
      adb shell input keyevent KEYCODE_WAKEUP
      adb shell input keyevent 82
      timeout 15s adb shell am start -W -n "$pkg/fr.bloquepub.app.VpnRecipeActivity" >> evidence/preview-consent-dump.log 2>&1 || true
    fi
    # A tap is not evidence that the activity received the consent result.
    # Retry normal preparation once if the original callback never arrives.
    # VpnService.prepare still decides whether consent is needed; no shell grant.
    if [ "$attempt" -ge 18 ] && [ "$consent_clicked" -gt 0 ] && [ "$consent_retry" = 0 ]; then
      adb logcat -d -s PepouzVpnLifecycle:I > evidence/preview-consent-retry.txt
      if ! grep -Eq 'RECIPE_CONSENT_RESULT|RECIPE_START_REQUESTED|RECIPE_START_FAILED' evidence/preview-consent-retry.txt; then
        consent_retry=1
        echo "Retrying ordinary VPN preparation after missing consent callback"
        timeout 15s adb shell am start -W -n "$pkg/fr.bloquepub.app.VpnRecipeActivity" >> evidence/preview-consent-dump.log 2>&1 || true
      fi
    fi
    if [ "$consent_clicked" -lt 3 ]; then
      adb shell rm -f /sdcard/pepouz-preview-consent.xml
      if timeout 15s adb shell uiautomator dump /sdcard/pepouz-preview-consent.xml >> evidence/preview-consent-dump.log 2>&1 &&
         timeout 10s adb exec-out cat /sdcard/pepouz-preview-consent.xml > evidence/preview-consent.xml; then
        # Recover only a genuine system ANR on this disposable CI emulator.
        # Never use the ANR control as consent; re-open the normal VPN dialog.
        if [ "$anr_recovered" = 0 ] && grep -q 'resource-id="android:id/aerr_close"' evidence/preview-consent.xml; then
          anr_coords=$(python3 -c 'import sys,re,xml.etree.ElementTree as E
try:
 for n in E.parse(sys.argv[1]).iter("node"):
  if n.get("package")=="android" and n.get("resource-id")=="android:id/aerr_close" and n.get("enabled")=="true" and n.get("clickable")=="true":
   a,b,c,d=map(int,re.findall(r"[0-9]+",n.get("bounds",""))); print((a+c)//2,(b+d)//2); break
except (ValueError,E.ParseError): pass' evidence/preview-consent.xml)
          if [ -n "$anr_coords" ]; then
            anr_recovered=1
            echo "Recovering system ANR once on disposable emulator"
            adb shell input tap $anr_coords
            sleep 5
            adb shell am force-stop "$pkg"
            timeout 15s adb shell am start -W -n "$pkg/fr.bloquepub.app.VpnRecipeActivity" >> evidence/preview-consent-dump.log 2>&1 || true
            continue
          fi
        fi
        coords=$(python3 -c 'import sys,re,xml.etree.ElementTree as E
try:
 for n in E.parse(sys.argv[1]).iter("node"):
  if n.get("package")=="com.android.vpndialogs" and n.get("resource-id") in ("android:id/button1","com.android.vpndialogs:id/button1") and n.get("enabled")=="true" and n.get("clickable")=="true":
   a,b,c,d=map(int,re.findall(r"[0-9]+",n.get("bounds",""))); print((a+c)//2,(b+d)//2); break
except (ValueError,E.ParseError): pass' evidence/preview-consent.xml)
        if [ -n "$coords" ]; then
          adb shell input tap $coords
          consent_clicked=$((consent_clicked + 1))
          echo "Preview VPN consent clicked on disposable emulator (attempt $consent_clicked)"
          sleep 2
        fi
      fi
    fi
    sleep 2
  done
  adb shell dumpsys connectivity > evidence/preview-connectivity.txt
  adb shell ip addr > evidence/preview-interfaces.txt
  adb logcat -d -s ActivityTaskManager:I AndroidRuntime:E Vpn:I VpnManagerService:I PepouzVpnLifecycle:I > evidence/preview-startup-log.txt
  adb shell dumpsys activity activities > evidence/preview-activities.txt
  adb shell dumpsys activity services "$pkg" > evidence/preview-services.txt
  if [ -z "$(vpn_id)" ]; then
    # Print bounded diagnostics before the local real-corpus workspace is removed.
    # Only UI dump status and VPN dialog button attributes; never corpus bytes.
    tail -30 evidence/preview-consent-dump.log 2>/dev/null || true
    python3 -c 'import sys,xml.etree.ElementTree as E
try:
 for n in E.parse(sys.argv[1]).iter("node"):
  if n.get("package") in ("com.android.vpndialogs","com.android.systemui","fr.bloquepub.app.experimental","android"):
   print({k:n.get(k) for k in ("package","resource-id","class","enabled","clickable","bounds")})
except (OSError,E.ParseError): print("No parseable VPN consent hierarchy")' evidence/preview-consent.xml
    # Record only foreground component and lifecycle markers, not full UI text.
    grep -E 'mResumedActivity|topResumedActivity' evidence/preview-activities.txt | head -8 || true
    grep -E 'PepouzVpnLifecycle|AndroidRuntime|ConfirmDialog' evidence/preview-startup-log.txt | tail -25 || true
    echo "::error::Preview VPN not established (consent_clicked=$consent_clicked)"
    exit 1
  fi
  adb shell am force-stop "$pkg.test"
  adb logcat -c
  adb shell am start -W -a live-ads -n "$pkg.test/fr.bloquepub.app.VpnProbeActivity"
  for attempt in $(seq 1 90); do
    adb logcat -d -s PepouzVpnProbe:I > evidence/phone-preview-packets.txt
    if grep -Eq 'PEPOUZ_VPN_PACKETS_(PASS|FAIL)' evidence/phone-preview-packets.txt; then break; fi
    sleep 2
  done
  cat evidence/phone-preview-packets.txt
  grep -F PEPOUZ_VPN_PACKETS_PASS evidence/phone-preview-packets.txt
  if grep -Fq PEPOUZ_VPN_PACKETS_FAIL evidence/phone-preview-packets.txt; then exit 1; fi
  for domain in googleads.g.doubleclick.net securepubads.g.doubleclick.net pagead2.googlesyndication.com ad.doubleclick.net; do
    test "$(grep -F " $domain" evidence/phone-preview-packets.txt | grep -c "PepouzVpnProbe: PASS ")" -eq 4
  done
  adb shell am start -W -a stop -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  for attempt in $(seq 1 30); do
    if [ -z "$(vpn_id)" ]; then break; fi
    sleep 2
  done
  test -z "$(vpn_id)"
  if [ -n "${PEPOUZ_LOCAL_REAL_APK:-}" ]; then
    adb uninstall "$pkg.test"
    adb uninstall "$pkg"
    echo PEPOUZ_REAL_CORPUS_LOCAL_ANDROID_PASS | tee evidence/real-corpus-android.txt
    exit 0
  fi
  echo PEPOUZ_PHONE_PREVIEW_PASS | tee evidence/phone-preview.txt
  if [ "${PEPOUZ_REPLAY_CI294:-0}" != 1 ]; then
    echo PEPOUZ_SCALE_ANDROID_PASS | tee evidence/scale-android.txt
  fi
# Remove only the two disposable CI packages before running the technical recipe.
adb uninstall "$pkg.test"
adb uninstall "$pkg"
adb install "$app"
adb install -t "$testapk"
# Real lifecycle check on the disposable technical APK, before any VPN consent.
# Historical replay uses an older instrumented binary without the UI-only mode.
if [ "${PEPOUZ_REPLAY_CI294:-0}" != 1 ]; then
  timeout 45s adb shell am instrument -w -e ui-only true "$pkg.test/fr.bloquepub.app.DohDeviceRecipe" | tee evidence/lazy-ui.txt
  grep -F 'PEPOUZ_LAZY_UI_ANDROID_PASS' evidence/lazy-ui.txt
  if grep -Fq 'PEPOUZ_LAZY_UI_ANDROID_FAIL' evidence/lazy-ui.txt; then exit 1; fi
  adb shell am force-stop "$pkg"
  adb shell am force-stop "$pkg.test"
fi
# A freshly booted guest can resolve from shell before ConnectivityService
# assigns a default network to ordinary application UIDs.
adb shell svc wifi enable
adb shell svc data enable
adb shell input keyevent 82
network_ready=0
for attempt in $(seq 1 45); do
  timeout 10s adb shell dumpsys connectivity > evidence/connectivity-after-install.txt
  if grep -Eq 'Active default network: [0-9]+' evidence/connectivity-after-install.txt; then
    network_ready=1
    break
  fi
  sleep 2
done
if [ "$network_ready" != 1 ]; then
  echo "::error::Android ConnectivityService has no active default network"
  exit 1
fi
# Allow network callbacks to propagate to the installed application.
sleep 5
# Run in a normal foreground application UID, not instrumentation.
pkg=fr.bloquepub.app.experimental
# Historical public G1 or G2 manifest, current identical body from reviewed HTTPS successor.
# Never transfer the corpus as a GitHub artifact or change installed Rules.
if [[ "${PEPOUZ_OFFICIAL_ADS_RENEWAL:-0}" = 1 || "${PEPOUZ_OFFICIAL_ADS_RENEWAL:-0}" = 2 ]]; then
  test "${PEPOUZ_REPLAY_CI294:-0}" != 1
  official_seed=$(mktemp -d "$RUNNER_TEMP/pepouz-official-g1.XXXXXX")
  seed="$official_seed"
  python3 - "$seed" "$PEPOUZ_OFFICIAL_ADS_RENEWAL" <<'PY'
import hashlib, importlib.util, pathlib, shutil, subprocess, sys, time
root=pathlib.Path(sys.argv[1])
generation=int(sys.argv[2])
assert generation in (1,2)
key=pathlib.Path("docs/codex/anchors/ads-public.pem")
manifest=pathlib.Path(f"docs/codex/anchors/ads-g{generation}-qualification-manifest.txt")
pins={"signed-advertising-public.der":"416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10",
      "signed-advertising-manifest.txt":"1b6f38e196295dc7ba4f0150537165790e18103c4d0f2298cc9c8f0cc13ee234",
      "signed-advertising-domains.txt":"89884d23414c56418ebc2701b2503fa3875d808ccd68aa72831a456c57c7fb3c"}
if generation==2:
    pins["signed-advertising-manifest.txt"]="555608541e15e1a386f3edb828596c9d06fef73a9d4be0a4d6260b802486ab49"
key_pin="e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36"
if hashlib.sha256(key.read_bytes()).hexdigest()!=key_pin:
    raise ValueError("unexpected public anchor")
shutil.copyfile(manifest,root/"signed-advertising-manifest.txt")
subprocess.run(["openssl","pkey","-pubin","-in",str(key),"-outform","DER","-out",str(root/"signed-advertising-public.der")],check=True)
spec=importlib.util.spec_from_file_location("host",pathlib.Path("scripts/probe-security-host.py").resolve())
host=importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
(root/"signed-advertising-domains.txt").write_bytes(host.fetch("https://pepouze-filters.pages.dev/signed-advertising-domains.txt",4194304))
for name,pin in pins.items():
    if hashlib.sha256((root/name).read_bytes()).hexdigest()!=pin:
        raise ValueError("historical seed identity mismatch: "+name)
seq,expiry,size=host.verifier.verify(root/"signed-advertising-manifest.txt",root/"signed-advertising-domains.txt",key,"adaway",generation-1,time.time_ns()//1000000,key_pin,"advertising")
if seq!=generation or size!=151444:
    raise ValueError("unexpected historical generation")
print(f"PEPOUZ_OFFICIAL_G{generation}_SEED_VERIFIED")
PY
  adb shell run-as "$pkg" mkdir -p files
  python3 scripts/run-official-ads-renewal.py --from-generation "$PEPOUZ_OFFICIAL_ADS_RENEWAL" --seed "$seed" --serial "$ANDROID_SERIAL" --report evidence/official-ads-renewal.txt --consent-network
  rm -rf -- "$seed"
  official_seed=
  cat evidence/official-ads-renewal.txt
  grep -Fx PEPOUZ_OFFICIAL_ADS_RENEWAL_PASS evidence/official-ads-renewal.txt
  adb shell am force-stop "$pkg"
fi
# Opt-in official campaign: mutable external generation must not become a
# permanent dependency of ordinary Android CI or historical replay.
if [ "${PEPOUZ_OFFICIAL_ADS_FRESH:-0}" = 1 ]; then
  test "${PEPOUZ_REPLAY_CI294:-0}" != 1
  official_key=docs/codex/anchors/ads-public.pem
  printf '%s  %s\n' e4fe85b88fa2e4d75b579e9e3d87801cf03af79aec1ca9491f36b3c0e305dd36 "$official_key" | sha256sum -c -
  official_der=$(mktemp "$RUNNER_TEMP/pepouz-official-public.XXXXXX")
  openssl pkey -pubin -in "$official_key" -outform DER -out "$official_der"
  printf '%s  %s\n' 416af051202d96d7da8be16de5dd25597696297ebfd20a0d0640aa5fedef7c10 "$official_der" | sha256sum -c -
  adb shell run-as "$pkg" rm -f files/official-ads-fresh.txt files/official-ads-fresh.tmp
  adb shell -T "run-as $pkg sh -c 'cat > files/official-fresh-public.der'" < "$official_der"
  rm -f "$official_der"
  adb shell am start -W -n "$pkg/fr.bloquepub.app.DohRecipeActivity" --ez official_ads_fresh true
  for attempt in $(seq 1 60); do
    if adb shell run-as "$pkg" test -s files/official-ads-fresh.txt; then
      adb exec-out run-as "$pkg" cat files/official-ads-fresh.txt > evidence/official-ads-fresh.txt
      break
    fi
    sleep 2
  done
  adb shell run-as "$pkg" rm -f files/official-fresh-public.der
  test -s evidence/official-ads-fresh.txt
  cat evidence/official-ads-fresh.txt
  grep -Fx PEPOUZ_OFFICIAL_ADS_FRESH_PASS evidence/official-ads-fresh.txt
  if grep -Fq RECIPE_ERROR evidence/official-ads-fresh.txt; then exit 1; fi
  adb shell am force-stop "$pkg"
fi

# The signed next manifest was built with the same ephemeral signing key as the APK seed.
# It is not in the APK. Serve it over real TLS on the disposable runner only.
tls_dir=$(mktemp -d "$RUNNER_TEMP/pepouz-recipe-tls.XXXXXX")
manifest=$(find recipe -name recipe-ads-next-manifest.txt -type f)
test -s "$manifest"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem" > /dev/null 2>&1
python3 scripts/serve-j3-recipe-manifest.py "$manifest" "$tls_dir/cert.pem" "$tls_dir/key.pem" > evidence/recipe-tls-server.txt 2>&1 &
tls_pid=$!
curl --noproxy '*' --cacert "$tls_dir/cert.pem" --retry 5 --retry-connrefused --connect-timeout 2 --max-time 5 --fail --silent https://127.0.0.1:18443/manifest > "$tls_dir/check"
cmp "$manifest" "$tls_dir/check"
adb reverse tcp:18443 tcp:18443
adb shell -T "run-as $pkg sh -c 'mkdir -p files; cat > files/recipe-ads-tls.pem'" < "$tls_dir/cert.pem"
# Acquire the real corpus inside this runner. Do not upload corpus or keys.
live_dir=$(mktemp -d "$RUNNER_TEMP/pepouz-live-ads.XXXXXX")
psl="$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")/lib/security/public_suffix_list.dat"
pin=$(sha256sum "$psl" | cut -d' ' -f1)
python3 scripts/acquire-j3-adaway.py --allow-network --psl "$psl" --psl-sha256 "$pin" --output "$live_dir/candidate" > evidence/live-ads-acquisition.json
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$live_dir/private.pem" >/dev/null 2>&1
openssl pkey -in "$live_dir/private.pem" -pubout -out "$live_dir/public.pem"
body_pin=$(sha256sum "$live_dir/candidate/candidate.txt" | cut -d' ' -f1)
key_pin=$(sha256sum "$live_dir/public.pem" | cut -d' ' -f1)
python3 scripts/prepare-ads-distribution.py --feed "$live_dir/candidate/candidate.txt" --private-key "$live_dir/private.pem" --public-key "$live_dir/public.pem" --psl "$psl" --psl-sha256 "$pin" --body-sha256 "$body_pin" --public-key-sha256 "$key_pin" --source j3-live-recipe --sequence 1 --floor 0 --expires-ms "$(( $(date +%s) * 1000 + 3600000 ))" --output "$live_dir/signed"
rm -f "$live_dir/private.pem"
adb shell run-as "$pkg" mkdir -p files/live-ads-input
for file in signed-advertising-public.der signed-advertising-manifest.txt signed-advertising-domains.txt; do
  adb shell -T "run-as $pkg sh -c 'cat > files/live-ads-input/$file'" < "$live_dir/signed/$file"
done
rm -rf "$live_dir"
adb logcat -c
adb shell am start -W -a qualify-live-ads -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
for attempt in $(seq 1 30); do
  adb logcat -d -s PepouzVpnLifecycle:I > evidence/live-ads-signed-android.txt
  if grep -Eq 'LIVE_ADS_SIGNED_ANDROID_(PASS|FAIL)' evidence/live-ads-signed-android.txt; then break; fi
  sleep 1
done
cat evidence/live-ads-signed-android.txt
expected_rules=$(python3 -c 'import json; print(json.load(open("evidence/live-ads-acquisition.json"))["conversion"]["candidate_domains"])')
grep -F "LIVE_ADS_SIGNED_ANDROID_PASS rules=$expected_rules" evidence/live-ads-signed-android.txt
if grep -Fq LIVE_ADS_SIGNED_ANDROID_FAIL evidence/live-ads-signed-android.txt; then exit 1; fi
adb shell am force-stop "$pkg"
adb shell run-as "$pkg" rm -f files/doh-recipe.txt files/doh-recipe.tmp
adb shell am start -W -n "$pkg/fr.bloquepub.app.DohRecipeActivity"
for attempt in $(seq 1 90); do
  if adb shell run-as "$pkg" test -s files/doh-recipe.txt; then
    adb exec-out run-as "$pkg" cat files/doh-recipe.txt > evidence/doh.txt
    break
  fi
  sleep 2
done
test -s evidence/doh.txt
cat evidence/doh.txt
grep -Fx 'PEPOUZ_DOH_RECIPE_PASS' evidence/doh.txt
# Candidate must report an explicit verdict; never treat an inconclusive alternative as admitted.
# The selected Cloudflare/CleanBrowsing pair is required by PEPOUZ_DOH_RECIPE_PASS.
# Non-selected alternatives are not delivery dependencies.

# Full VPN lifecycle: ordinary Android consent, no privileged grant.
if grep -Fxq 'PEPOUZ_VPN_FACTORY_PASS' evidence/doh.txt; then
  adb shell am start -W -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  for attempt in $(seq 1 30); do
    adb shell uiautomator dump /sdcard/pepouz-consent.xml >/dev/null 2>&1 || true
    adb exec-out cat /sdcard/pepouz-consent.xml > evidence/vpn-consent.xml || true
    coords=$(python3 -c 'import sys,re,xml.etree.ElementTree as E
try:
 for n in E.parse(sys.argv[1]).iter("node"):
  if n.get("resource-id") in ("android:id/button1","com.android.vpndialogs:id/button1") and n.get("clickable")=="true":
   a,b,c,d=map(int,re.findall(r"\d+",n.get("bounds",""))); print((a+c)//2,(b+d)//2); break
except (ValueError,E.ParseError): pass' evidence/vpn-consent.xml)
    if [ -n "$coords" ]; then
      if grep -q 'com.android.vpndialogs' evidence/vpn-consent.xml; then
        adb shell input tap $coords
        break
      fi
    fi
    adb shell dumpsys connectivity > evidence/vpn-connectivity.txt
    if grep -F '10.231.0.2' evidence/vpn-connectivity.txt >/dev/null; then break; fi
    sleep 2
  done
  for attempt in $(seq 1 30); do
    adb shell dumpsys connectivity > evidence/vpn-connectivity.txt
    if grep -F '10.231.0.2' evidence/vpn-connectivity.txt >/dev/null; then break; fi
    sleep 2
  done
  grep -F '10.231.0.2' evidence/vpn-connectivity.txt
  adb shell ip addr > evidence/vpn-interfaces.txt
  grep -F '10.231.0.1' evidence/vpn-interfaces.txt
  # Independent test APK UID, not instrumentation or shell: real DNS sockets.
  adb logcat -c
  adb shell am start -W -n "$pkg.test/fr.bloquepub.app.VpnProbeActivity"
  for attempt in $(seq 1 90); do
    adb logcat -d -s PepouzVpnProbe:I > evidence/vpn-packets.txt
    if grep -Eq 'PEPOUZ_VPN_PACKETS_(PASS|FAIL)' evidence/vpn-packets.txt; then break; fi
    sleep 2
  done
  cat evidence/vpn-packets.txt
  grep -F 'PEPOUZ_VPN_PACKETS_PASS' evidence/vpn-packets.txt
  test "$(grep -c 'PASS .* googleads.g.doubleclick.net' evidence/vpn-packets.txt)" -eq 4
  test "$(grep -c 'PASS .* pepouz-recipe-ads.invalid' evidence/vpn-packets.txt)" -eq 4
  if grep -Fq 'PEPOUZ_VPN_PACKETS_FAIL' evidence/vpn-packets.txt; then exit 1; fi
  # Verify the same OS VPN network remains established across both mode changes.

  original_vpn=$(vpn_id)
  test -n "$original_vpn"
  for mode in standard protected; do
    adb logcat -c
    adb shell am start -W -a "$mode" -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
    expected=false
    if [ "$mode" = protected ]; then expected=true; fi
    for attempt in $(seq 1 20); do
      adb logcat -d -s PepouzVpnLifecycle:I > "evidence/mode-$mode-choice.txt"
      if grep -Fq "MODE_REQUEST enabled=$expected" "evidence/mode-$mode-choice.txt"; then break; fi
      sleep 1
    done
    grep -F "MODE_REQUEST enabled=$expected" "evidence/mode-$mode-choice.txt"
    # Resolver watchdog publishes within five seconds under normal conditions.
    sleep 6
    test "$(vpn_id)" = "$original_vpn"
    adb shell am force-stop "$pkg.test"
    adb logcat -c
    adb shell am start -W -a "$mode" -n "$pkg.test/fr.bloquepub.app.VpnProbeActivity"
    for attempt in $(seq 1 90); do
      adb logcat -d -s PepouzVpnProbe:I > "evidence/mode-$mode-packets.txt"
      if grep -Eq 'PEPOUZ_VPN_PACKETS_(PASS|FAIL)' "evidence/mode-$mode-packets.txt"; then break; fi
      sleep 2
    done
    cat "evidence/mode-$mode-packets.txt"
    grep -F 'PEPOUZ_VPN_PACKETS_PASS' "evidence/mode-$mode-packets.txt"
    if grep -Fq 'PEPOUZ_VPN_PACKETS_FAIL' "evidence/mode-$mode-packets.txt"; then exit 1; fi
    test "$(vpn_id)" = "$original_vpn"
    # The physical H4 runner must work against the existing target without
    # depending on synthetic advertising fixtures. Reuse this mode transition.
    nonce=$(openssl rand -hex 16)
    adb shell am force-stop "$pkg.test"
    adb shell am start -W -a "h4-$mode" --es h4_nonce "$nonce" -n "$pkg.test/fr.bloquepub.app.VpnProbeActivity"
    for attempt in $(seq 1 90); do
      adb logcat -d -v brief -s PepouzVpnProbe:I > "evidence/h4-$mode.txt"
      if grep -Eq "H4 $nonce h4-$mode (COMPLETE|FAIL)" "evidence/h4-$mode.txt"; then break; fi
      sleep 2
    done
    python3 - "evidence/h4-$mode.txt" "$nonce" "h4-$mode" <<'PY'
import importlib.util, pathlib, sys
spec=importlib.util.spec_from_file_location("h4","scripts/run-j3-h4-physical.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
rows=mod.verdict(pathlib.Path(sys.argv[1]).read_text(),sys.argv[2],sys.argv[3])
if rows is None or len(rows)!=8: raise SystemExit("H4 independent probe incomplete")
print("PEPOUZ_H4_INDEPENDENT_PROBE_PASS",sys.argv[3],len(rows))
PY
    test "$(vpn_id)" = "$original_vpn"
  done
  echo PEPOUZ_VPN_TRANSITIONS_PASS | tee evidence/vpn-transitions.txt
  for phase in before-renew renewed rejected; do
    if [ "$phase" != before-renew ]; then
      action=renew-ads; marker=ADS_RENEW_PASS
      if [ "$phase" = rejected ]; then action=reject-ads; marker=ADS_REJECT_PASS; fi
      adb logcat -c
      adb shell am start -W -a "$action" -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
      for attempt in $(seq 1 30); do
        adb logcat -d -s PepouzVpnLifecycle:I > "evidence/ads-$phase-action.txt"
        if grep -Eq 'ADS_(RENEW_PASS|REJECT_PASS|RECIPE_FAIL)' "evidence/ads-$phase-action.txt"; then break; fi
        sleep 1
      done
      cat "evidence/ads-$phase-action.txt"
      grep -F "$marker" "evidence/ads-$phase-action.txt"
      if [ "$phase" = renewed ]; then
        grep -F ADS_TLS_SIGNED_ENVELOPE_RECEIVED "evidence/ads-$phase-action.txt"
      fi
      if [ "$phase" = rejected ]; then
        grep -F ADS_REMOTE_ENVELOPE_RECEIVED "evidence/ads-$phase-action.txt"
        grep -F ADS_SIGNATURE_REJECTED "evidence/ads-$phase-action.txt"
      fi
      if grep -Fq ADS_RECIPE_FAIL "evidence/ads-$phase-action.txt"; then exit 1; fi
    fi
    mode="$phase"; if [ "$phase" = rejected ]; then mode=renewed; fi
    adb shell am force-stop "$pkg.test"
    adb logcat -c
    adb shell am start -W -a "$mode" -n "$pkg.test/fr.bloquepub.app.VpnProbeActivity"
    for attempt in $(seq 1 90); do
      adb logcat -d -s PepouzVpnProbe:I > "evidence/ads-$phase-packets.txt"
      if grep -Eq 'PEPOUZ_VPN_PACKETS_(PASS|FAIL)' "evidence/ads-$phase-packets.txt"; then break; fi
      sleep 2
    done
    cat "evidence/ads-$phase-packets.txt"
    grep -F PEPOUZ_VPN_PACKETS_PASS "evidence/ads-$phase-packets.txt"
    test "$(grep -c 'PASS .* example.net' "evidence/ads-$phase-packets.txt")" -eq 4
    test "$(vpn_id)" = "$original_vpn"
  done
  echo PEPOUZ_ADS_RENEWAL_PASS | tee evidence/ads-renewal.txt
  adb shell am start -W -a stop -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  adb logcat -d -s PepouzVpnLifecycle:I > evidence/vpn-stop-request.txt
  cat evidence/vpn-stop-request.txt
  grep -F 'STOP_REQUEST delivered=true' evidence/vpn-stop-request.txt
  for attempt in $(seq 1 30); do
    adb shell ip addr > evidence/vpn-stopped-interfaces.txt
    if ! grep -Fq '10.231.0.1' evidence/vpn-stopped-interfaces.txt; then break; fi
    sleep 2
  done
  if grep -Fq '10.231.0.1' evidence/vpn-stopped-interfaces.txt; then
    adb shell dumpsys activity services "$pkg" > evidence/vpn-stop-services.txt
    adb shell dumpsys connectivity > evidence/vpn-stop-connectivity.txt
    cat evidence/vpn-stop-services.txt
    grep -E 'VPN CONNECTED|10.231.0.2|VPN:fr.bloquepub' evidence/vpn-stop-connectivity.txt || true
    cat evidence/vpn-stopped-interfaces.txt
    echo "::error::VPN interface remains after stop"; exit 1
  fi
  echo PEPOUZ_VPN_LIFECYCLE_PASS | tee evidence/vpn-lifecycle.txt
  # Recreate the application process and VPN, retaining only persisted authenticated state.
  adb shell am force-stop "$pkg"
  adb shell am force-stop "$pkg.test"
  adb logcat -c
  adb shell am start -W -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  for attempt in $(seq 1 30); do
    if [ -n "$(vpn_id)" ]; then break; fi
    sleep 2
  done
  test -n "$(vpn_id)"
  adb shell am start -W -a renewed -n "$pkg.test/fr.bloquepub.app.VpnProbeActivity"
  for attempt in $(seq 1 90); do
    adb logcat -d -s PepouzVpnProbe:I > evidence/ads-restart-packets.txt
    if grep -Eq 'PEPOUZ_VPN_PACKETS_(PASS|FAIL)' evidence/ads-restart-packets.txt; then break; fi
    sleep 2
  done
  cat evidence/ads-restart-packets.txt
  grep -F PEPOUZ_VPN_PACKETS_PASS evidence/ads-restart-packets.txt
  test "$(grep -c 'PASS .* example.net' evidence/ads-restart-packets.txt)" -eq 4
  adb shell am start -W -a stop -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  for attempt in $(seq 1 30); do
    adb shell ip addr > evidence/ads-restart-stopped.txt
    if ! grep -Fq '10.231.0.1' evidence/ads-restart-stopped.txt; then break; fi
    sleep 2
  done
  if grep -Fq '10.231.0.1' evidence/ads-restart-stopped.txt; then exit 1; fi
  echo PEPOUZ_ADS_RESTART_PASS | tee evidence/ads-restart.txt
  # Cold start the actual VPN with the independently signed live corpus, not the synthetic seed.
  adb shell am force-stop "$pkg"
  adb shell am force-stop "$pkg.test"
  adb shell run-as "$pkg" touch files/live-ads-input/vpn-recipe-enabled
  adb logcat -c
  adb shell am start -W -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  for attempt in $(seq 1 30); do
    if [ -n "$(vpn_id)" ]; then break; fi
    sleep 2
  done
  test -n "$(vpn_id)"
  adb shell am start -W -a live-ads -n "$pkg.test/fr.bloquepub.app.VpnProbeActivity"
  for attempt in $(seq 1 90); do
    adb logcat -d -s PepouzVpnProbe:I > evidence/live-ads-vpn-packets.txt
    if grep -Eq 'PEPOUZ_VPN_PACKETS_(PASS|FAIL)' evidence/live-ads-vpn-packets.txt; then break; fi
    sleep 2
  done
  cat evidence/live-ads-vpn-packets.txt
  grep -F PEPOUZ_VPN_PACKETS_PASS evidence/live-ads-vpn-packets.txt
  for domain in googleads.g.doubleclick.net securepubads.g.doubleclick.net pagead2.googlesyndication.com ad.doubleclick.net; do
    test "$(grep -F " $domain" evidence/live-ads-vpn-packets.txt | grep -c "PepouzVpnProbe: PASS ")" -eq 4
  done
  adb shell am start -W -a stop -n "$pkg/fr.bloquepub.app.VpnRecipeActivity"
  for attempt in $(seq 1 30); do
    if [ -z "$(vpn_id)" ]; then break; fi
    sleep 2
  done
  test -z "$(vpn_id)"
  adb shell am force-stop "$pkg"
  adb shell run-as "$pkg" rm -rf files/live-ads-input files/live-ads-vpn-store
  echo PEPOUZ_LIVE_ADS_VPN_PASS | tee evidence/live-ads-vpn.txt

fi
