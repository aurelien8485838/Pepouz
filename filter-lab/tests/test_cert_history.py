import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import cert_history as c

AT='2026-12-20T12:00:00Z'
HEADER=b'RegisterPositionId\tDomainAddress\tInsertDate\tDeleteDate\n'
BODY=HEADER+b'1\tfixture.test\t2026-12-19T13:00:00+00:00\t\n2\told.test\t2026-12-19T13:00:00Z\t2026-12-20T10:00:00Z\n3\tfixture.test\t2026-12-18T12:00:00Z\t2026-12-19T12:00:00Z\n'

class CertHistoryTest(unittest.TestCase):
    def test_reconciled_and_withdrawals(self):
        r=c.compare(BODY,{b'fixture.test'},AT)
        self.assertEqual(r['status'],'RECONCILED')
        self.assertEqual(r['observed_utc'],'2026-12-20T12:00:00+00:00')
        self.assertEqual(r['active_domains'],1)
        self.assertEqual(r['withdrawn_only_domains'],1)
        self.assertEqual(r['relisted_domains'],1)
        self.assertEqual(r['active_inserted_last_24h'],1)
        self.assertEqual(r['withdrawals_last_24h'],1)
        self.assertFalse(r['label_freshness_attested'])
        self.assertNotIn('fixture.test',str(r))

    def test_race_or_withdrawal_mismatch(self):
        r=c.compare(BODY,{b'old.test',b'new.test'},AT)
        self.assertEqual(r['status'],'DIFFERENT_SNAPSHOT')
        self.assertEqual(r['withdrawn_only_still_in_text'],1)
        self.assertEqual(r['active_only_in_text'],2)
        self.assertFalse(r['admissible'])

    def test_invalid_or_future_chronology(self):
        for body in (BODY.replace(b'2026-12-20T10:00:00Z',b'2026-12-21T10:00:00Z'),
                     BODY.replace(b'2026-12-20T10:00:00Z',b'2026-12-18T10:00:00Z'),
                     BODY.replace(b'2026-12-19T13:00:00+00:00',b'2026-12-19T13:00:00'),
                     BODY.replace(b'2\told.test',b'1\told.test'),
                     BODY+b'4\tfixture.test\t2026-12-19T13:00:00Z\t\n', b'html'):
            with self.subTest(body=body[:20]),self.assertRaises(ValueError):
                c.compare(body,{b'fixture.test'},AT)

    def test_documented_polish_header_and_no_header(self):
        for body in (BODY.replace(HEADER,b'PozycjaRejestru\tAdresDomeny\tDataWpisu\tDataWykreslenia\n'),
                     BODY[len(HEADER):],BODY.replace(b'\n',b'\r\n')):
            self.assertEqual(c.compare(body,{b'fixture.test'},AT)['status'],'RECONCILED')

if __name__=='__main__':unittest.main()
