"""Isole TOUS les tests dans une base SQLite jetable.

Doit s'exécuter avant tout `import app...` : plusieurs fichiers de test importent
l'application, et le premier import fige DATABASE_URL. Sans ce fichier, un fichier
collecté avant test_proxy.py pouvait faire pointer les tests vers la vraie base de
développement (ai_firewall.db), dont les mesures de charge faussaient les P95.
"""
import os
import tempfile

_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp.name}"
