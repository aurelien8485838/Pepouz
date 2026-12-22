#!/usr/bin/env python3
"""Static check of the integrated Pépouz' brand; not an Android build."""
from pathlib import Path
import re, struct, xml.etree.ElementTree as ET

# All checks below use explicit assertions; optimized Python would silently disable them.
if not __debug__:
    raise SystemExit("Branding verification requires Python without -O.")

root = Path(__file__).resolve().parents[1]
res = root / 'app/src/main/res'
resources = set()
ns = '{http://schemas.android.com/apk/res/android}'
xmls = list(res.rglob('*.xml'))
for p in xmls:
    tree = ET.parse(p).getroot()
    kind = p.parent.name.split('-')[0]
    if kind == 'values':
        names = [(x.tag, x.get('name')) for x in tree if x.get('name')]
        if len(set(names)) != len(names):
            raise AssertionError(f'Duplicate resource in {p}')
        resources.update(names)
    else:
        resources.add((kind, p.stem))
for p in res.rglob('*.png'):
    data = p.read_bytes()
    assert data[:8] == b'\x89PNG\r\n\x1a\n' and data[12:16] == b'IHDR', p
    w, h = struct.unpack('>II', data[16:24])
    assert w > 0 and h > 0, p
    resources.add((p.parent.name.split('-')[0], p.stem))
manifest = root / 'app/src/main/AndroidManifest.xml'
app = ET.parse(manifest).getroot().find('application')
assert app.get(ns+'icon') == '@mipmap/ic_launcher'
assert app.get(ns+'roundIcon') == '@mipmap/ic_launcher_round'
assert app.get(ns+'label') == '${appLabel}'
strings = {x.get('name'): x.text for x in ET.parse(res/'values/strings.xml').getroot()}
assert strings['app_name'] == "Pépouz\\'"
assert strings['brand_slogan'] == 'Naviguez l’esprit tranquille.'
for name in ['ic_launcher','ic_launcher_round']:
    for folder in ['mipmap-anydpi','mipmap-anydpi-v33']:
        node=ET.parse(res/folder/(name+'.xml')).getroot()
        assert node.tag == 'adaptive-icon'
        assert node.find('background') is not None and node.find('foreground') is not None
        if folder.endswith('v33'): assert node.find('monochrome') is not None
    for density in ['mdpi','hdpi','xhdpi','xxhdpi','xxxhdpi']:
        assert (res/('mipmap-'+density)/(name+'.png')).is_file()
for p in [manifest,*xmls,root/'app/build.gradle',*root.glob('app/src/main/java/**/*.java')]:
    for kind,name in re.findall(r'(?<!android:)@(drawable|mipmap|color|string|style|xml)/([\w.]+)',p.read_text()):
        assert (kind,name) in resources, (p,kind,name)
    for kind,name in re.findall(r'(?<!android\.)\bR\.(drawable|mipmap|color|string|style|xml)\.([\w]+)',p.read_text()):
        assert (kind,name) in resources, (p,kind,name)

# API 26 cannot request dark navigation icons; API 27+ themes can.
for folder in ['values','values-night']:
    old=ET.parse(res/folder/'styles.xml').getroot()
    new=ET.parse(res/(folder+'-v27')/'styles.xml').getroot()
    def nav(tree):
        return tree.find(".//item[@name='android:windowLightNavigationBar']")
    assert nav(old) is None
    assert nav(new).text == ('true' if folder=='values' else 'false')
    assert old.find(".//item[@name='android:navigationBarColor']").text == ('@color/pepouze_primary' if folder=='values' else '@color/pepouze_background')

def lum(color):
    rgb=[int(color[i:i+2],16)/255 for i in (1,3,5)]
    return sum(c*w for c,w in zip([v/12.92 if v<=.04045 else ((v+.055)/1.055)**2.4 for v in rgb],[.2126,.7152,.0722]))
for folder in ['values','values-night']:
    palette={c.get('name').removeprefix('pepouze_'):c.text for c in ET.parse(res/folder/'pepouze_colors.xml').getroot()}
    for fg,bg in [('onprimary','primary'),('onprimarycontainer','primarycontainer'),('onsurface','surface'),('onsurfacevariant','surface'),('onsurface','background'),('onsurfacevariant','background')]:
        a,b=sorted((lum(palette[fg]),lum(palette[bg])))
        ratio=(b+.05)/(a+.05)
        assert ratio>=4.5, (folder,fg,bg,ratio)
        print(f'{folder}: {fg}/{bg} {ratio:.2f}:1')
print(f'Branding static check OK: {len(xmls)} XML files; {len(list(res.rglob("*.png")))} PNG headers; names, resources, icons, contrast.')

# V2.8 is the PO-approved asset source. Historical checks above remain active.
import hashlib, json
locked=json.loads((root/'docs/branding/V2.8/ressources-verrouillees.json').read_text())
installed={k.removeprefix('overlay/'):v for k,v in locked.items() if k.startswith('overlay/')}
assert len(installed)==29
# The owner explicitly approved a smile on the original initialization mascot.
# Keep the V2.8 pins immutable and prove that only that one path has changed.
smile_rel='app/src/main/res/drawable/pepouz_initializing.xml'
neutral=b'M51 72 H77'
smile=b'M51 69 Q64 83 77 69'
palette_pins=json.loads((root/'docs/branding/V3-VISAGE/palette-sha256.json').read_text())
assert set(palette_pins)=={'app/src/main/res/values/pepouze_colors.xml','app/src/main/res/values-night/pepouze_colors.xml'}
for rel,expected in installed.items():
    expected=palette_pins.get(rel,expected)
    data=(root/rel).read_bytes()
    if rel==smile_rel:
        assert data.count(smile)==1 and neutral not in data, rel
        paths=[p for p in ET.fromstring(data).iter('path') if p.get(ns+'name')=='mouth']
        assert len(paths)==1 and paths[0].get(ns+'pathData')==smile.decode(), rel
        data=data.replace(smile,neutral)
    assert hashlib.sha256(data).hexdigest()==expected, rel
old_preview=(root/'docs/branding/V2.8/preview/svg/initializing.svg').read_bytes()
new_preview=(root/'docs/branding/V2.9/preview/svg/initializing.svg').read_bytes()
assert hashlib.sha256(old_preview).hexdigest()==locked['preview/svg/initializing.svg']
assert new_preview==old_preview.replace(neutral,smile)
for folder in ('drawable','drawable-night'):
    logo=ET.parse(res/folder/'pepouz_brand_logo.xml').getroot()
    for mark in ('accent','apostrophe'):
        paths=[p for p in logo.iter('path') if p.get(ns+'name')==mark]
        assert len(paths)==1 and paths[0].get(ns+'strokeColor')=='#14B8A6', (folder,mark)
for name,color in {'active':'#14B8A6','warning':'#F59E0B','error':'#DC2626','disabled':'#64748B','initializing':'#2563EB','unknown':'#64748B'}.items():
    vector=ET.parse(res/'drawable'/('pepouz_'+name+'.xml')).getroot()
    assert vector.tag=='vector'
    assert any(p.get(ns+'strokeColor')==color for p in vector.iter('path')),name
for folder in ('mipmap-anydpi','mipmap-anydpi-v33'):
    for name in ('ic_launcher','ic_launcher_round'):
        node=ET.parse(res/folder/(name+'.xml')).getroot()
        assert node.find('foreground').get(ns+'drawable')=='@drawable/pepouz_launcher_foreground'
        assert node.find('background').get(ns+'drawable')=='@color/pepouz_navy'
        if folder.endswith('v33'):
            assert node.find('monochrome').get(ns+'drawable')=='@drawable/pepouz_launcher_monochrome'
# Detect duplicate definitions at the same resource qualifier, including values files.
seen={}
for p in sorted(res.rglob('*')):
    if not p.is_file(): continue
    folder=p.parent.name;kind=folder.split('-')[0]
    if kind=='values':
        keys=[(folder,n.get('type') if n.tag=='item' else n.tag,n.get('name')) for n in ET.parse(p).getroot() if n.get('name')]
    else: keys=[(folder,kind,p.stem)]
    for k in keys:
        assert k not in seen,(k,p,seen.get(k))
        seen[k]=p
print(f'Branding V2.8 + approved startup smile: {len(installed)} locked files, six expressions, two logotypes, launcher and resource uniqueness OK.')

# Prevent retired graphical identities from entering the Android resource tree again.
legacy=root/'docs/branding/V2.8/legacy-android-res'
legacy_hashes=json.loads((legacy/'SHA256.json').read_text())
assert len(legacy_hashes)==13
assert sum(Path(rel).parent.name.startswith("drawable") for rel in legacy_hashes)==11
legacy_names={Path(rel).stem for rel in legacy_hashes}
for rel,digest in legacy_hashes.items():
    assert hashlib.sha256((legacy/rel).read_bytes()).hexdigest()==digest,rel
for p in res.rglob('*'):
    if p.is_file() and p.parent.name.startswith('drawable'):
        assert p.stem not in legacy_names,p
for p in (root/'app/src/main').rglob('*'):
    if p.is_file() and p.suffix in ('.xml','.java'):
        text=p.read_text()
        for name in legacy_names:
            assert not re.search(r'(?:@drawable/|R\.drawable\.)'+re.escape(name)+r'\b',text),(p,name)
# Documented tokens must match the locked installed palettes exactly.
tokens=json.loads((root/'docs/branding/V3-VISAGE/tokens.json').read_text())['colors']
for folder,mode in [('values','light'),('values-night','dark')]:
    installed_palette={c.get('name').removeprefix('pepouze_'):c.text for c in ET.parse(res/folder/'pepouze_colors.xml').getroot()}
    assert tokens[mode]==installed_palette,(folder,mode)
for folder in ('values','values-night'):
    legacy_colors={x.get('name'):x.text for x in ET.parse(legacy/folder/'pepouze_status_colors.xml').getroot()}
    active_colors={x.get('name'):x.text for x in ET.parse(res/folder/'pepouze_status_colors.xml').getroot()}
    assert set(legacy_colors)=={'pepouze_status_'+n for n in ('warning_ink','warning_fill','info_ink','info_fill','error_fill')}
    assert active_colors=={'pepouze_status_info_ink':legacy_colors['pepouze_status_info_ink']}
print('Branding isolation: 11 historical graphical files and 2 original color sets archived; no active legacy drawable reference, active initialization ink unchanged, documented palette matches.')
