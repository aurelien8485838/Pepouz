#!/usr/bin/env python3
import importlib.util
import pathlib
import struct
import subprocess
import tempfile
import unittest
import zipfile

ROOT=pathlib.Path(__file__).parent

def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/(name+'.py'))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

elf=load('check-elf-alignment');apk=load('check-tcp-apk');symbols=load('check-native-symbols')

class Checks(unittest.TestCase):
    def symbol_table(self, names):
        return '\n'.join(f'{i}: 00001000 4 FUNC GLOBAL DEFAULT 12 {name}' for i, name in enumerate(sorted(names)))
    def test_signed_assets_checkout_bytes(self):
        root=ROOT.parent
        names=('experimental-domains.txt','experimental-manifest.txt','experimental-public.der')
        paths=['app/src/main/assets/'+name for name in names]
        # Isolated repository: exercise Git conversion, not the current user's index.
        with tempfile.TemporaryDirectory() as d:
            repo=pathlib.Path(d)
            subprocess.run(['git','init','-q',d],check=True)
            subprocess.run(['git','-C',d,'config','core.autocrlf','true'],check=True)
            (repo/'.gitattributes').write_bytes((root/'.gitattributes').read_bytes())
            for path in paths:
                dest=repo/path;dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes((root/path).read_bytes())
            subprocess.run(['git','-C',d,'add','.gitattributes',*paths],check=True)
            for path in paths:
                expected=(root/path).read_bytes()
                self.assertEqual(subprocess.check_output(['git','-C',d,'show',':'+path]),expected)
                (repo/path).unlink()
            subprocess.run(['git','-C',d,'checkout-index','--',*paths],check=True)
            for path in paths:
                self.assertEqual((repo/path).read_bytes(),(root/path).read_bytes())

    def test_apk_evidence_and_qualification_suites(self):
        workflow=(ROOT.parent/'.github/workflows/android.yml').read_text()
        build=workflow.split('      - name: Assemble unified debug and release APKs',1)[1].split('      - uses: actions/upload-artifact',1)[0]
        for name in ('test-validate-j1.py','test-review-j1-acquisition.py','test-review-h4-probe.py','test-review-h5-evaluation.py'):
            self.assertIn('python3 scripts/'+name,build)
        self.assertEqual(build.count('bash scripts/test-experimental-feed.sh'),1)
        for name in ('apk-signature.txt','apk-alignment.txt','apk-commit.txt','apk-size-bytes.txt','apk-sha256.txt'):
            self.assertIn('app/build/reports/security/'+name,build)
        self.assertIn('verify --verbose --print-certs',build)
        self.assertIn('set -euo pipefail',build)

    def test_development_report_marker_matches_renamed_export(self):
        workflow=(ROOT.parent/'.github/workflows/android.yml').read_text()
        source=(ROOT.parent/'app/src/main/java/fr/bloquepub/app/TestCenterActivity.java').read_text()
        self.assertIn('PEPOUZ TEST REPORT v2',source)
        self.assertIn('for marker in (b"PEPOUZ TEST REPORT v2"',workflow)
        self.assertIn('assert b"PEPOUZE TEST REPORT v2" not in release',workflow)
        self.assertIn('assert marker not in release',workflow)

    def test_j2_recipe_gates(self):
        workflow=(ROOT.parent/'.github/workflows/android.yml').read_text()
        build=workflow.split('      - name: Assemble unified debug and release APKs',1)[1].split('      - uses: actions/upload-artifact',1)[0]
        for name in ('test-review-host-campaign.py','test-check-checksum-benchmark.py','test-private-filter-tls.py','test-verify-filter-bundle.py'):
            self.assertEqual(build.count('python3 scripts/'+name+'\n'),1)
        self.assertIn('codex/jalon-2-recette',workflow.split('env:',1)[0])
        self.assertIn('if: ${{ false }}',workflow.split('  release:',1)[1])

    def test_recipe_branches_reach_android_build(self):
        import re
        workflow=(ROOT.parent/'.github/workflows/android.yml').read_text()
        trigger=re.search(r'^    branches: \[([^\n]+)\]$',workflow,re.M)
        self.assertIsNotNone(trigger)
        branches={b.strip() for b in trigger.group(1).split(',')}
        condition=workflow.split('  android-build:\n',1)[1].split('    needs:',1)[0].strip()
        self.assertTrue(condition.startswith('if: '))
        clauses=condition[4:].split(' || ')
        allowed=set()
        for clause in clauses:
            match=re.fullmatch(r"github\.ref == 'refs/heads/([^']+)'",clause)
            self.assertIsNotNone(match,clause)
            allowed.add(match.group(1))
        self.assertEqual(len(clauses),len(allowed))
        self.assertEqual(branches,allowed)
        self.assertIn('codex/jalon-2-recette',allowed)

    def test_recipe_artifact_requires_security_checks(self):
        workflow=(ROOT.parent/'.github/workflows/android.yml').read_text()
        build=workflow.split('  android-build:\n',1)[1].split('  maven-checksum-candidate:',1)[0]
        self.assertIn('    needs: [android-native, dependency-audit, license-evidence]\n',build)
        upload=build.index('name: Pepouze-test-experimental-dns')
        for gate in ('python3 scripts/check-maven-pins.py', 'python3 scripts/audit-maven.py'):
            self.assertLess(build.index(gate),upload)
        artifact=build[:upload].rsplit('      - ',1)[1]
        self.assertNotIn('if:',artifact)
        self.assertNotIn('continue-on-error:',build)

    def test_windows_recipe_debug_only(self):
        script=(ROOT/'build-windows.ps1').read_text()
        guard=script.index('if ($env:BP_KEYSTORE -or $env:BP_STORE_PASSWORD -or $env:BP_KEY_PASSWORD)')
        build=script.index('& gradle --no-daemon')
        self.assertLess(guard,build)
        self.assertIn('throw',script[guard:script.index('if (!(Get-Command java.exe')])
        self.assertIn("'-PpepouzExperimental=true'",script[build:])
        self.assertIn('--dependency-verification strict',script[build:])
        self.assertIn(':app:lintDebug :app:assembleDebug',script[build:])
        self.assertNotIn(':app:assembleRelease',script)
        self.assertNotIn('Copy-Item',script)

    def test_windows_recipe_apk_checks(self):
        script=(ROOT/'build-windows.ps1').read_text()
        checks=('if ($size -le 0 -or $size -ge 5242880)',
                '& $python.Source scripts/check-tcp-apk.py $apk',
                '& $zipalign -c -P 16 -v 4 $apk',
                '& $apksigner verify --verbose --print-certs $apk',
                'Get-FileHash -LiteralPath $apk -Algorithm SHA256')
        offsets=[script.index(c) for c in checks]
        self.assertEqual(offsets,sorted(offsets))
        for start,end in zip(offsets[1:4],offsets[2:5]):
            self.assertIn('if ($LASTEXITCODE -ne 0) { throw',script[start:end])

    def test_native_symbols_exact(self):
        self.assertEqual(symbols.verify(self.symbol_table(symbols.EXPECTED)), 11)
    def test_native_symbols_prototype(self):
        with self.assertRaisesRegex(ValueError, 'extra='):
            symbols.verify(self.symbol_table(symbols.EXPECTED | {'Java_fr_bloquepub_experimental_NativeTcp_start'}))
    def test_native_symbols_missing(self):
        with self.assertRaisesRegex(ValueError, 'missing='):
            symbols.verify(self.symbol_table(symbols.EXPECTED - {symbols.PREFIX + 'stop'}))
    def test_native_symbols_undefined(self):
        with self.assertRaises(ValueError):
            symbols.verify(self.symbol_table(symbols.EXPECTED).replace('DEFAULT 12', 'DEFAULT UND'))
    def test_alignment(self):
        self.assertEqual(elf.verify(' LOAD 0x004000 0x008000 0x008000 0x100 0x100 R E 0x4000'),1)
    def test_small_alignment(self):
        with self.assertRaises(ValueError):elf.verify('LOAD 0x0 0x0 0x0 0x10 0x10 R 0x1000')
    def test_incongruent(self):
        with self.assertRaises(ValueError):elf.verify('LOAD 0x1000 0x0 0x0 0x10 0x10 R 0x4000')
    def test_alignment_power_of_two(self):
        with self.assertRaises(ValueError):
            elf.verify('LOAD 0x0 0x0 0x0 0x10 0x10 R 0x6000')
    def test_alignment_declared_boundary(self):
        self.assertEqual(elf.verify('LOAD 0x4000 0xc000 0xc000 0x10 0x20 R 0x8000'),1)
        with self.assertRaises(ValueError):
            elf.verify('LOAD 0x4000 0x8000 0x8000 0x10 0x20 R 0x8000')
    def test_load_sizes(self):
        for sizes in ('0x20 0x10', '-0x1 0x10'):
            with self.subTest(sizes=sizes), self.assertRaises(ValueError):
                elf.verify(f'LOAD 0x0 0x0 0x0 {sizes} R 0x4000')
    def test_tab_separated_load_is_checked(self):
        with self.assertRaises(ValueError):
            elf.verify('LOAD 0x0 0x0 0x0 0x10 0x10 R 0x4000\nLOAD\t0x0 0x0 0x0 0x10 0x10 R 0x1000')
    def test_malformed_load_row(self):
        with self.assertRaisesRegex(ValueError,'Malformed'):
            elf.verify('LOAD 0x0 0x0 0x4000')
    def test_no_load(self):
        with self.assertRaises(ValueError):elf.verify('DYNAMIC foo')
    def make_apk(self,p,abis):
        with zipfile.ZipFile(p,'w') as z:
            z.writestr('AndroidManifest.xml',b'manifest fixture')
            z.writestr('classes.dex',b'dex\n')
            for abi,(cls,machine) in abis.items():
                b=bytearray(64);b[:4]=b'\x7fELF';b[4]=cls;b[5]=1;struct.pack_into('<H',b,18,machine)
                z.writestr(f'lib/{abi}/libbloquepub_tcp_spike.so',b)
    def test_apk_native_free(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,{});apk.check(p,True)
    def test_apk_four_abis(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,apk.ABIS);apk.check(p)
            with self.assertRaises(ValueError):apk.check(p,True)
    def test_apk_missing_abi(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,{'x86':apk.ABIS['x86']})
            with self.assertRaises(ValueError):apk.check(p)
    def test_apk_wrong_arch(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';abis=dict(apk.ABIS);abis['arm64-v8a']=(2,62);self.make_apk(p,abis)
            with self.assertRaises(ValueError):apk.check(p)

    def test_missing_or_empty_core_entries(self):
        for entry in ('AndroidManifest.xml', 'classes.dex'):
            for empty in (False, True):
                with self.subTest(entry=entry, empty=empty), tempfile.TemporaryDirectory() as d:
                    p=pathlib.Path(d)/'app.apk'
                    with zipfile.ZipFile(p,'w') as z:
                        other='classes.dex' if entry=='AndroidManifest.xml' else 'AndroidManifest.xml'
                        z.writestr(other,b'fixture')
                        if empty:z.writestr(entry,b'')
                    with self.assertRaisesRegex(ValueError,'Missing or empty'):apk.check(p,True)

    def test_truncated_elf64(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,apk.ABIS)
            with zipfile.ZipFile(p) as z:
                entries={n:z.read(n) for n in z.namelist()}
            target='lib/arm64-v8a/libbloquepub_tcp_spike.so'
            entries[target]=entries[target][:52]
            with zipfile.ZipFile(p,'w') as z:
                for name,data in entries.items():z.writestr(name,data)
            with self.assertRaisesRegex(ValueError,'ELF architecture mismatch'):apk.check(p)

    def test_apk_expansion_budget(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,{})
            with zipfile.ZipFile(p,'a',compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr('assets/expanded',b'x'*4096)
            with patch.object(apk,'MAX_EXPANDED_BYTES',1024,create=True), patch.object(zipfile.ZipFile,'testzip',side_effect=AssertionError('CRC before budget')):
                with self.assertRaisesRegex(ValueError,'expanded'):apk.check(p,True)

    def test_apk_size_budget(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,{})
            with patch.object(apk,'MAX_APK_BYTES',p.stat().st_size), patch.object(zipfile,'ZipFile',side_effect=AssertionError('ZIP opened before size check')):
                with self.assertRaisesRegex(ValueError,'size outside'):apk.check(p,True)

    def test_apk_entry_budget(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,{})
            with patch.object(apk,'MAX_ENTRIES',1,create=True):
                with self.assertRaisesRegex(ValueError,'entry count'):apk.check(p,True)

    def test_duplicate_non_native_entry(self):
        import warnings
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'app.apk';self.make_apk(p,apk.ABIS)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', UserWarning)
                with zipfile.ZipFile(p,'a') as z:z.writestr('classes.dex',b'different')
            with self.assertRaisesRegex(ValueError,'Duplicate'):apk.check(p)
    def test_unsafe_paths(self):
        for name in ('../outside','assets/../../outside','/absolute','assets\\outside'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                p=pathlib.Path(d)/'app.apk';self.make_apk(p,apk.ABIS)
                with zipfile.ZipFile(p,'a') as z:z.writestr(name,b'x')
                with self.assertRaisesRegex(ValueError,'Unsafe'):apk.check(p)

if __name__=='__main__':unittest.main(verbosity=2)
