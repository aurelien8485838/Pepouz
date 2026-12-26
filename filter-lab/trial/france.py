"""Our own French warning: new .fr names published daily by Afnic, read for impersonation. Pure decisions."""
import re
import unicodedata

# Long enough to mean only that organisation, wherever it appears in the name.
STRONG = ("ameli-", "impots", "impotsgouv", "antai", "franceconnect", "cartevitale", "assurancemaladie", "assuranceretraite", "urssaf", "francetravail", "moncompteformation",
          "chronopost", "colissimo", "laposte", "mondialrelay", "relaiscolis", "creditagricole", "banquepostale", "bnpparibas", "societegenerale", "boursorama", "boursobank",
          "caissedepargne", "caisseepargne", "banquepopulaire", "creditmutuel", "fortuneo", "hellobank", "revolut", "paypal", "netflix", "leboncoin", "vinted", "bouyguestelecom",
          "doctolib", "binance", "coinbase", "metamask", "trustwallet", "microsoft", "whatsapp", "totalenergies", "cofidis", "sofinco", "cetelem", "younitedcredit", "financespubliques")
# The State only uses .gouv.fr: these words in a new ordinary .fr name announce an imitation by themselves.
STATE = re.compile(r"(?:^|[-_])(?:gouv|dgfip|franceconnect|prefet)(?:[-_]|$)|gouv(?:fr)?$|^(?:sous-?)?prefecture-|(?:^|-)ants$|^ants-")
COMMON = frozenset(("binance", "laposte"))   # one letter away from an ordinary word
# Short or ordinary words: they count only when they stand alone between hyphens.
WEAK = frozenset("ameli cpam caf ants dgfip gouv orange sfr free sosh edf engie dpd gls ups dhl fedex lcl cic axa maif macif amazon apple icloud google ledger poste vitale bnp darty carrefour auchan credit banque amende amendes colis impot fps crit critair".split())
BAIT = frozenset("""paiement paiements payer paye regler reglement regularisation regulariser regul remboursement rembourse suivi livraison livraisons colis client clients clientele espace espaces compte comptes
 connexion connect connecter identification identifiant securise securisee secure securite verif verification verifier authentification auth login support service services assistance aide avis facture factures
 infraction infractions majoration dossier dossiers renouvellement renouveler update miseajour maj activation validation valider confirmation confirmer portail acces moncompte monespace espaceclient abonnement resiliation
 carte vitale gouv fr info infos information informations notification alerte alertes suspension bloque deblocage reprogrammer reprogrammation frais douane douanes virement transfert conseiller fraude litige contestation prelevement declaration retraite
 offre annonce paie sav recouvrement relance consultation telepaiement stationnement remb facturation signature contact reclamation contrat conformite messagerie justificatif quitus convocation client clientele""".split())
SOFT = frozenset("fr info infos service services aide offre annonce avis credit banque support carte espace".split())
SWAPS = (str.maketrans("01345", "oleas"), str.maketrans("01345", "oieas"))


def plain(label):
    if label.startswith("xn--"):
        try: label = label.encode("ascii").decode("idna")
        except UnicodeError: return label
    return "".join(c for c in unicodedata.normalize("NFKD", label.lower()) if not unicodedata.combining(c))


def near(a, b):
    """One letter changed, missing, added or swapped."""
    if a == b or abs(len(a) - len(b)) > 1: return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]: i += 1
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:] or a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]


def baits(text, words):
    found = {w for w in words if w in BAIT}
    # Stuck words count from six letters: "suivicolis" but not "affranchir".
    return found | {b for b in BAIT if len(b) >= 6 and b in text}


def suspect(domain):
    """Reason, or None. The brand alone never suffices, except written with a slip."""
    label = plain(domain.split(".")[0])
    if "site-verification" in label: return None
    if STATE.search(label): return "imite l'administration"
    words = [w for w in re.split(r"[-_]", label) if w]
    text = "".join(words)
    for shape in dict.fromkeys((text, *(text.translate(t) for t in SWAPS))):
        for brand in STRONG:
            brand = brand.rstrip("-")
            if len(brand) > 5 and brand in shape and shape != brand:
                rest = shape.replace(brand, " ", 1)
                parts = [w for w in words if brand not in w and w not in brand] + rest.split()
                if baits(rest.replace(" ", ""), parts): return "imite " + brand
                if brand not in text: return "imite " + brand + " (chiffres)"
    for brand in STRONG:
        if len(brand) >= 7 and brand not in COMMON and near(text, brand): return "faute de frappe " + brand
    solid = [w for w in words if w in WEAK]
    if solid:
        others = list(words); others.remove(solid[0])
        hard = baits("".join(others), others) - SOFT - {solid[0]}
        if hard and (solid[0] not in ("credit", "banque", "orange", "free", "apple", "colis", "poste", "caf") or len(hard) > 1 or len(set(solid)) > 1): return "imite " + solid[0]
    return None


def created(text):
    """Names in one Afnic daily file."""
    return {l.strip().lower() for l in text.splitlines() if re.fullmatch(r"[a-z0-9-]+\.fr", l.strip().lower())}
