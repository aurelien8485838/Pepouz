#!/usr/bin/env python3
"""Static check of the approved Visage brand (V3); not an Android build."""
import hashlib, json, re, struct, sys, xml.etree.ElementTree as ET
from pathlib import Path

# All checks below use explicit assertions; optimized Python would silently disable them.
if not __debug__:
    raise SystemExit("Branding verification requires Python without -O.")

root = Path(__file__).resolve().parents[1]
res = root / 'app/src/main/res'
charter = root / 'docs/branding/V3-VISAGE'
ns = '{http://schemas.android.com/apk/res/android}'
KINDS = 'drawable|mipmap|color|string|style|xml|anim|font|raw|plurals'

# Resources: valid, unique at each qualifier, and every reference resolves.
resources, seen, used = set(), {}, set()
for p in sorted(res.rglob('*')):
    if not p.is_file(): continue
    folder = p.parent.name; kind = folder.split('-')[0]
    if p.suffix == '.png':
        data = p.read_bytes()
        assert data[:8] == b'\x89PNG\r\n\x1a\n' and data[12:16] == b'IHDR', p
        assert min(struct.unpack('>II', data[16:24])) > 0, p
    if kind == 'values':
        keys = [(n.get('type') if n.tag == 'item' else n.tag, n.get('name')) for n in ET.parse(p).getroot() if n.get('name')]
    else:
        if p.suffix == '.xml': ET.parse(p)
        keys = [(kind, p.stem)]
    for key in keys:
        assert (folder, key) not in seen, (key, p, seen.get((folder, key)))
        seen[folder, key] = p; resources.add(key)
sources = [root/'app/src/main/AndroidManifest.xml', root/'app/build.gradle', *res.rglob('*.xml'), *root.glob('app/src/*/java/**/*.java')]
for p in sources:
    text = p.read_text()
    for kind, name in re.findall(r'(?<!android:)@('+KINDS+r')/([\w.]+)', text) + re.findall(r'(?<!android\.)\bR\.('+KINDS+r')\.(\w+)', text):
        assert (kind, name) in resources, (p, kind, name); used.add((kind, name))
# No retired text, image or colour can stay behind in the application.
unused = {k for k in resources if k[0] in ('string','drawable','color') and k not in used} - {('color','pepouze_onprimarycontainer')}
assert not unused, unused

# One clear appearance, whatever the setting of the phone.
assert not [p for p in res.iterdir() if 'night' in p.name]
base27 = (res/'values-v27/styles.xml').read_text()
assert 'android:forceDarkAllowed" tools:targetApi="q">false<' in base27
old = ET.parse(res/'values/styles.xml').getroot(); new = ET.parse(res/'values-v27/styles.xml').getroot()
nav = lambda tree: tree.find(".//item[@name='android:windowLightNavigationBar']")
assert nav(old) is None and nav(new).text == 'true'  # API 26 cannot request dark navigation icons

# Identity.
app = ET.parse(root/'app/src/main/AndroidManifest.xml').getroot().find('application')
assert app.get(ns+'icon') == '@mipmap/ic_launcher' and app.get(ns+'roundIcon') == '@mipmap/ic_launcher_round' and app.get(ns+'label') == '${appLabel}'
strings = {x.get('name'): x.text for x in ET.parse(res/'values/strings.xml').getroot()}
assert strings['app_name'] == "Pépouz’" and strings['brand_slogan'] == 'Naviguez l’esprit tranquille.'

# Palette equals the approved charter, with readable pairs.
tokens = json.loads((charter/'tokens.json').read_text())
palette = {c.get('name').removeprefix('pepouze_'): c.text for c in ET.parse(res/'values/pepouze_colors.xml').getroot()}
assert tokens['colors'] == {'light': palette}
visage = {c.get('name'): c.text for c in ET.parse(res/'values/visage_colors.xml').getroot()}
for state, (bg, ink, ring) in tokens['visage']['light'].items():
    assert (visage[f'visage_{state}_bg'], visage[f'visage_{state}_ink'], visage[f'visage_{state}_ring']) == (bg, ink, ring), state
assert {k: visage['visage_'+k] for k in ('ok','review')} == tokens['words']
assert visage['visage_paused_left'] == tokens['pause_left'] and visage['visage_day'] == tokens['week_day']
def lum(color):
    rgb = [int(color[i:i+2], 16)/255 for i in (1, 3, 5)]
    return sum(c*w for c, w in zip([v/12.92 if v <= .04045 else ((v+.055)/1.055)**2.4 for v in rgb], [.2126, .7152, .0722]))
def contrast(a, b):
    low, high = sorted((lum(a), lum(b))); return (high+.05)/(low+.05)
pairs = [(palette[a], palette[b]) for a, b in (('onprimary','primary'),('onprimarycontainer','primarycontainer'),('onsurface','surface'),('onsurfacevariant','surface'),('error','surface'))]
pairs += [(v[1], v[0]) for v in tokens['visage']['light'].values()] + [(c, palette['surface']) for c in tokens['words'].values()]
for ink, bg in pairs: assert contrast(ink, bg) >= 4.5, (ink, bg)
assert contrast(palette['outline'], palette['surface']) >= 3
assert contrast(visage['visage_paused_left'], visage['visage_paused_bg']) >= 3 and contrast(visage['visage_paused_left'], visage['visage_paused_ring']) >= 3

# Icon, status-bar symbols and launch screen: byte-exact approved files.
locked = json.loads((charter/'ressources-verrouillees.json').read_text())
for rel, digest in locked.items(): assert hashlib.sha256((root/rel).read_bytes()).hexdigest() == digest, rel
for folder in ('mipmap-anydpi','mipmap-anydpi-v33'):
    for name in ('ic_launcher','ic_launcher_round'):
        node = ET.parse(res/folder/(name+'.xml')).getroot(); assert node.tag == 'adaptive-icon'
        assert node.find('foreground').get(ns+'drawable') == '@drawable/pepouz_launcher_foreground'
        assert node.find('background').get(ns+'drawable') == '@color/pepouze_primary'
        if folder.endswith('v33'): assert node.find('monochrome').get(ns+'drawable') == '@drawable/pepouz_launcher_monochrome'
for density in ('mdpi','hdpi','xhdpi','xxhdpi','xxxhdpi'):
    for name in ('ic_launcher','ic_launcher_round'): assert (res/('mipmap-'+density)/(name+'.png')).is_file()
glyphs = set()
for name in ('notify_active','notify_warning','notify_error','notify_pause','notify_progress','notify_unknown','notify_stopped','notification'):
    paths = list(ET.parse(res/'drawable'/f'ic_pepouze_{name}.xml').getroot().iter('path'))
    assert len(paths) == 1 and paths[0].get(ns+'fillColor') == '#FFFFFFFF' and paths[0].get(ns+'fillType') == 'evenOdd', name
    glyphs.add(paths[0].get(ns+'pathData'))
assert len(glyphs) == 8
# The previous identity stays archived, unchanged, outside the application.
legacy = root/'docs/branding/V2.8/legacy-android-res'
for rel, digest in json.loads((legacy/'SHA256.json').read_text()).items(): assert hashlib.sha256((legacy/rel).read_bytes()).hexdigest() == digest, rel
print(f'Branding V3 Visage OK: {len(resources)} resources, {len(locked)} locked files, one appearance, {len(pairs)} readable pairs, 8 distinct status symbols.')
