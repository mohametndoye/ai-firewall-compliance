# Résultats des tests — version finale

Exécutés sur un serveur local (Python 3.12, SQLite, Presidio actif, modèle cible simulé).

## Tests automatiques
`pytest` : **34 tests réussis** (base SQLite jetable, voir `tests/conftest.py`).

## Latence (cible : P95 < 50 ms, hors couche IA)
`python scripts/charge.py --n 500` : moyenne 13,36 ms · P50 15,3 · **P95 22,49** · P99 26,9 · max 32,83.
Avec 8 requêtes en parallèle : P95 16,39 ms. Étapes : règles 0,48 ms · PII (requête + réponse) 16,3 ms · audit **0,04 ms**.

## Comparaison écriture d'audit synchrone / différée (base distante simulée, 45 ms par écriture)
`python scripts/ab_audit.py --n 300 --db-ms 45`

| mode | moyenne | P95 | cible |
|---|---|---|---|
| synchrone | 55,28 ms | 60,0 ms | dépassée |
| différée | 6,13 ms | 9,55 ms | respectée |

## Red Team (couche 1 seule, sans clé API)
Corpus principal 88/88 · lot A 43/43 · **lot B 7/32** · 0 faux positif.
Avec la couche IA (Claude Haiku 4.5, mesuré en production) : lot B 32/32, 1 faux positif sur 50 (corpus principal).

## Simulation d'utilisateurs (`python scripts/e2e_ui.py`)
7 scénarios joués dans l'application employé : 7/7 décisions conformes (2 requêtes normales + 1 question légitime sur l'audit RGPD autorisées, 1 PII assainie, 3 injections bloquées).

## À refaire après chaque déploiement
`python scripts/charge.py --n 300 --url https://<backend>.onrender.com` pour valider la cible en production.
