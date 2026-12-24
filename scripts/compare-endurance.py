#!/usr/bin/env python3
"""Offline comparison of two local ENDURANCE LOCALE v1 exports; no network."""
import argparse
import json
from pathlib import Path
import statistics

HEADER = 'elapsed;uptime;cpu;pss;java;native;graphics;system;swap;battery;charging;vpn;reprise;tcp;tunnel;total;blocked;failed;rejected;lost;invalid;tcpPolls'
LIMIT = 262144


def parse(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('rapport trop volumineux')
    lines = raw.decode('utf-8-sig').splitlines()
    start = lines.index('ENDURANCE LOCALE v1')
    table = lines.index(HEADER, start)
    meta = {}
    for line in lines[start+1:table]:
        if ': ' in line:
            key, value = line.split(': ', 1)
            if key in meta:
                raise ValueError('métadonnée dupliquée: ' + key)
            meta[key] = value
    rows = []
    for line in lines[table+1:]:
        if line.startswith('Limites: '):
            break
        fields = line.split(';')
        if len(fields) != 22 or any(fields[i] not in ('true', 'false') for i in (10,11,12)):
            raise ValueError('ligne brute invalide')
        for i in (*range(10), *range(14,22)):
            fields[i] = int(fields[i])
        if min(fields[:3]) < 0 or min(fields[3:9]) < -1 or not -1 <= fields[9] <= 100 or min(fields[14:]) < 0:
            raise ValueError('mesure invalide')
        if rows and any(fields[i] < rows[-1][i] for i in (0,1,2,14)):
            raise ValueError('compteur non monotone')
        if fields[1] > fields[0]+2:
            raise ValueError('temps éveillé supérieur au temps écoulé')
        rows.append(fields)
    else:
        raise ValueError('fin de rapport manquante')
    if not 2 <= len(rows) <= 291 or len(rows) != int(meta['Échantillons']) or rows[0][:3] != [0,0,0]:
        raise ValueError('nombre de points ou origine invalide')
    elapsed, uptime, cpu = rows[-1][:3]
    target, interval = int(meta['Durée cible ms']), int(meta['Intervalle cible ms'])
    if not 0 < elapsed or not 0 <= uptime <= elapsed+2 or not 60000 <= interval <= target <= 86400000:
        raise ValueError('durée invalide')
    pss = sorted(r[3] for r in rows if r[3] >= 0)
    warnings = []
    if int(meta['Erreurs de prélèvement']) < 0 or not meta['Version'].strip():
        raise ValueError('métadonnée invalide')
    if any(b[0] == a[0] for a,b in zip(rows,rows[1:])):
        warnings.append('prélèvements simultanés')
    if any(b[1]-a[1] > b[0]-a[0]+2 for a,b in zip(rows,rows[1:])):
        warnings.append('variation incohérente du temps éveillé')
    if any(a[14] == b[14] and any(b[i] < a[i] for i in range(15,22)) for a,b in zip(rows,rows[1:])):
        warnings.append('compteur décroissant dans un même tunnel')
    if any(b[9] > a[9] >= 0 and a[10] == b[10] == 'false' for a,b in zip(rows,rows[1:])):
        warnings.append('niveau de batterie en hausse sans charge observée')
    if start or meta['État'] != 'TERMINÉE (durée cible atteinte)' or int(meta['Erreurs de prélèvement']) or elapsed < target * .95:
        warnings.append('campagne interrompue, incomplète ou avec erreurs')
    gaps = sum(b[0]-a[0] > interval*1.5 for a,b in zip(rows,rows[1:]))
    if gaps: warnings.append('intervalles de prélèvement manquants')
    if len(pss) != len(rows): warnings.append('PSS manquantes')
    if any(r[10]=='true' or r[9]<0 for r in rows): warnings.append('charge ou batterie inconnue')
    if any(r[11]!='true' or r[12]=='true' or r[13]!='READY' for r in rows): warnings.append('VPN non actif ou TCP non READY sur certains points')
    if len({r[14] for r in rows})>1: warnings.append('changement de tunnel')
    return dict(version=meta['Version'], target_ms=target, interval_ms=interval, elapsed_ms=elapsed, samples=len(rows), pss_median_kib=statistics.median(pss) if pss else None, pss_p95_kib=pss[(95*len(pss)+99)//100-1] if pss else None, pss_sample_max_kib=max(pss) if pss else None, cpu_core_percent=100*cpu/elapsed, awake_fraction=min(1.0,uptime/elapsed), battery_drop_points=rows[0][9]-rows[-1][9] if all(r[9]>=0 and r[10]=='false' for r in rows) else None, gaps=gaps, warnings=warnings)


def compare(a,b):
    warnings = a['warnings'] + b['warnings']
    if a['version'] == b['version']: warnings.append('versions identiques: comparaison inter-version non établie')
    if (a['target_ms'],a['interval_ms']) != (b['target_ms'],b['interval_ms']): warnings.append('durées ou cadences différentes')
    if abs(a['awake_fraction']-b['awake_fraction'])>.1: warnings.append('fractions éveillées différentes de plus de 10 points')
    delta = {k: b[k]-a[k] if a[k] is not None and b[k] is not None else None for k in ('pss_median_kib','pss_p95_kib','pss_sample_max_kib','cpu_core_percent','battery_drop_points')}
    return dict(reference=a,candidate=b,delta_candidate_minus_reference=delta,warnings=warnings,comparable_on_recorded_indicators=not warnings,limitations='Observations ponctuelles, pas de pic absolu ni attribution énergétique. Appareil, charge de travail, filtres, réseau et conditions à vérifier manuellement. Aucun verdict automatique de validation.')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('reference');p.add_argument('candidate');p.add_argument('output');args=p.parse_args()
    try:
        report=compare(parse(args.reference),parse(args.candidate))
        with Path(args.output).open('x',encoding='utf-8') as out: json.dump(report,out,ensure_ascii=False,indent=2,allow_nan=False)
    except (OSError,ValueError,KeyError) as e:
        p.exit(2,f'Rapport invalide ou inaccessible: {e}\n')
    return 1 if report['warnings'] else 0

if __name__=='__main__': raise SystemExit(main())
