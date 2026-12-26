import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "trial"))
import france as f


class FranceTest(unittest.TestCase):
    def test_flagged(self):
        for d in ("ameli-remboursement.fr", "antai-paiement-amende.fr", "impots-gouv-remboursement.fr", "suivi-colissimo.fr", "laposte-suivi.fr", "leboncoinpaiement-securise.fr", "chronopost-livraison.fr",
                  "espaceclient-boursobank.fr", "assistance-paypal.fr", "netfl1x-abonnement.fr", "boursorana.fr", "amende-gouv-fr.fr", "vitale-renouvellement.fr", "suivi-colis-reprogrammation.fr", "consogouv.fr", "prefecture-cergy.fr", "convention-ants.fr", "dgfip-espace.fr", "cetelem-reclamation.fr", "nettflix.fr", "ameli-remb.fr"):
            self.assertIsNotNone(f.suspect(d), d)

    def test_ordinary_names_pass(self):
        for d in ("amelie-coiffure.fr", "amelioration-habitat.fr", "orangerie-du-lac.fr", "free-lance-info.fr", "caf-cafe.fr", "gouvernante.fr", "colis-express.fr", "apple-tart.fr", "credit-conseil.fr", "boursorama.fr",
                  "banque-alimentaire-info.fr", "les-antaises.fr", "impotence.fr", "sante-info.fr", "service-plomberie.fr", "vintedge.fr", "poste-de-garde.fr", "lapostelle.fr", "finance.fr", "impots-2010.fr", "laposte20projetspour2020.fr", "google-site-verification-abc.fr", "elephants.fr", "restaurants.fr", "prefecture.fr"):
            self.assertIsNone(f.suspect(d), d)

    def test_reading(self):
        self.assertEqual(f.created("# TLD : .fr\nAbc.fr\nx-1.fr \nautre.com\n#BOF\nxn--caf-dma.fr\n"), {"abc.fr", "x-1.fr", "xn--caf-dma.fr"})
        self.assertTrue(f.near("abcd", "abd") and f.near("abcd", "acbd") and f.near("abcd", "abxd") and f.near("abc", "abcd"))
        self.assertFalse(f.near("abcd", "abcd") or f.near("abcd", "axyd") or f.near("ab", "abcd"))


if __name__ == "__main__": unittest.main()
