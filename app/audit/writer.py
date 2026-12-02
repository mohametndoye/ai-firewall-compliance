"""Écriture différée (write-behind) du journal d'audit et des métriques.

Problème mesuré en production : chaque requête attendait deux écritures
PostgreSQL synchrones (audit ~15 ms, + métriques) avant de répondre, ce qui
faisait passer le P95 de la couche 1 à 57 ms, au-dessus de la cible de 50 ms.

Solution : le décideur (règles, PII, classifieur) calcule le verdict, le met en
file d'attente puis répond. UN SEUL thread écrit en base, dans l'ordre d'arrivée :
la chaîne de hachage du journal reste donc cohérente (chaque entrée lit le hash
de la précédente sans concurrence).

Garanties :
  - ordre FIFO strict, un seul consommateur ;
  - file bornée : si elle est pleine, l'appelant écrit lui-même (contre-pression,
    jamais de perte silencieuse) ;
  - 3 tentatives par écriture avant abandon (journalisé sur stderr) ;
  - vidage de la file à l'arrêt du serveur (lifespan) et avant chaque lecture
    (stats, événements, vérification de chaîne) pour que le tableau de bord
    voie toujours un journal à jour ;
  - AI_FIREWALL_AUDIT_MODE=sync rétablit l'écriture synchrone (tests stricts,
    exigences de preuve immédiate).

Limite assumée : si le processus est tué brutalement (SIGKILL) entre la réponse
et l'écriture, les quelques entrées en file sont perdues. C'est le compromis
classique « latence contre durabilité immédiate » ; il est documenté dans le rapport.
"""
import os
import queue
import sys
import threading

MODE = os.getenv("AI_FIREWALL_AUDIT_MODE", "async").strip().lower()
QUEUE_MAX = int(os.getenv("AI_FIREWALL_AUDIT_QUEUE_MAX", "10000"))

_q: "queue.Queue" = queue.Queue(maxsize=QUEUE_MAX)
_thread: threading.Thread | None = None
_lock = threading.Lock()
_stats = {"enqueued": 0, "written": 0, "failed": 0, "sync_fallback": 0}


def _run_with_retry(fn, args) -> bool:
    for attempt in range(3):
        try:
            fn(*args)
            return True
        except Exception as exc:  # noqa: BLE001
            if attempt == 2:
                print(f"[audit-writer] écriture abandonnée : {exc}", file=sys.stderr)
    return False


def _worker() -> None:
    while True:
        fn, args = _q.get()
        try:
            ok = _run_with_retry(fn, args)
            _stats["written" if ok else "failed"] += 1
        finally:
            _q.task_done()


def _ensure_thread() -> None:
    global _thread
    if _thread is None or not _thread.is_alive():
        with _lock:
            if _thread is None or not _thread.is_alive():
                _thread = threading.Thread(target=_worker, name="audit-writer", daemon=True)
                _thread.start()


def submit(fn, *args) -> None:
    """Planifie fn(*args). Retourne immédiatement en mode async."""
    if MODE == "sync":
        _run_with_retry(fn, args)
        return
    _ensure_thread()
    try:
        _q.put_nowait((fn, args))
        _stats["enqueued"] += 1
    except queue.Full:
        _stats["sync_fallback"] += 1
        _run_with_retry(fn, args)


def flush() -> None:
    """Attend que tout ce qui est en file soit écrit."""
    if MODE != "sync" and _thread is not None:
        _q.join()


def status() -> dict:
    return {"mode": MODE, "pending": _q.qsize(), **_stats}
