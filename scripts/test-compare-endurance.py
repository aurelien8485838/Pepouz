import importlib.util
from pathlib import Path
import tempfile
import unittest
spec=importlib.util.spec_from_file_location('compare',Path(__file__).with_name('compare-endurance.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Test(unittest.TestCase):
    def report(self, pss=40000, charging='false', last=60000, status='TERMINÉE (durée cible atteinte)'):
        def row(t,p): return f'{t};{t};{t//100};{p};1;2;3;4;0;90;{charging};true;false;READY;1;0;0;0;0;0;0;0'
        return '\n'.join(['ENDURANCE LOCALE v1','Version: 1.9.6',f'État: {status}','Durée cible ms: 60000','Intervalle cible ms: 60000','Échantillons: 2','Erreurs de prélèvement: 0',m.HEADER,row(0,pss),row(last,pss+100),'Limites: test'])
    def parse(self,s):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'r.txt';p.write_text(s,encoding='utf-8');return m.parse(p)
    def test_comparison(self):
        a=self.parse(self.report().replace('Version: 1.9.6','Version: 1.9.5'));b=self.parse(self.report(30000));r=m.compare(a,b)
        self.assertEqual(r['delta_candidate_minus_reference']['pss_median_kib'],-10000);self.assertEqual(a['pss_p95_kib'],40100);self.assertTrue(r['comparable_on_recorded_indicators'])
    def test_charging(self):
        a=self.parse(self.report(charging='true'));self.assertIsNone(a['battery_drop_points']);self.assertTrue(a['warnings'])
    def test_incomplete(self): self.assertTrue(self.parse(self.report(last=30000))['warnings'])
    def test_interrupted(self): self.assertTrue(self.parse(self.report(status='EN COURS'))['warnings'])
    def test_missing_pss(self): self.assertTrue(self.parse(self.report(pss=-1))['warnings'])
    def test_bad_rows(self):
        for s in (self.report().replace('Échantillons: 2','Échantillons: 3'),self.report().replace('Limites: test',''),self.report().replace(';READY;',';READY;extra;'),self.report(last=-1)):
            with self.assertRaises(ValueError): self.parse(s)
    def test_duplicate_meta(self):
        with self.assertRaises(ValueError): self.parse(self.report().replace('Version: 1.9.6','Version: 1.9.6\nVersion: 1.9.5'))
    def test_same_version(self):
        a=self.parse(self.report()); self.assertFalse(m.compare(a,a)['comparable_on_recorded_indicators'])
    def test_awake_impossible(self):
        with self.assertRaises(ValueError): self.parse(self.report().replace('60000;60000;600;', '60000;60003;600;'))
    def test_counter_drop(self):
        s=self.report().replace(';READY;1;0;0;0;0;0;0;0', ';READY;1;5;0;0;0;0;0;0',1)
        self.assertIn('compteur décroissant dans un même tunnel',self.parse(s)['warnings'])
    def test_counter_reset_new_tunnel(self):
        s=self.report().replace(';READY;1;0;0;0;0;0;0;0',';READY;1;5;0;0;0;0;0;0',1)
        s=s.replace(';READY;1;0;0;0;0;0;0;0',';READY;2;0;0;0;0;0;0;0')
        self.assertNotIn('compteur décroissant dans un même tunnel',self.parse(s)['warnings'])
        self.assertIn('changement de tunnel',self.parse(s)['warnings'])
    def test_battery_rise(self):
        s=self.report().replace(';90;false;', ';89;false;',1)
        self.assertIn('niveau de batterie en hausse sans charge observée',self.parse(s)['warnings'])
    def test_duplicate_time(self):
        s=self.report().replace('Échantillons: 2','Échantillons: 3').replace('60000;60000;600;', '0;0;0;40000;1;2;3;4;0;90;false;true;false;READY;1;0;0;0;0;0;0;0\n60000;60000;600;')
        self.assertIn('prélèvements simultanés',self.parse(s)['warnings'])
    def test_negative_counter(self):
        with self.assertRaises(ValueError): self.parse(self.report().replace(';READY;1;0;', ';READY;1;-1;'))
    def test_bound(self):
        with self.assertRaises(ValueError): self.parse('x'*(m.LIMIT+1))
if __name__=='__main__': unittest.main(verbosity=2)
