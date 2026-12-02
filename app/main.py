"""AI Firewall & Compliance — point d'entrée du proxy.

Flux (voir cahier des charges §5) :
  1. Réception de la requête
  2. Détection PII sur le texte entrant -> assainissement ou blocage
  3. Détection prompt injection/jailbreak -> blocage si score élevé
  4. Transmission au LLM en aval (si autorisé)
  5. Journalisation de l'événement (toujours, quelle que soit l'issue)
"""
import asyncio
import csv
import io
import secrets
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel

from app import config, metrics, redteam
from app.audit import writer
from app.audit.logger import export_events, retention_report, get_recent_events, get_stats, log_event, log_event_deferred
from app.config import FAILURE_POLICY, RETENTION_DAYS, RETENTION_MIN_DAYS, PII_POLICY, PROVIDER_API_KEYS, PROVIDER_BASE_URLS, SCAN_RESPONSES
from app.db import init_db
from app.metrics import Trace
from app.detectors import injection, llm_classifier, pii


def warmup() -> None:
    """Charge Presidio/spaCy et fait un passage à blanc : sans cela, la 1re requête
    réelle paie ~4 s de chargement du modèle (ce qui faussait P99 et maximum)."""
    pii.scan_and_sanitize("Préchauffage : Jean Tremblay, jean@example.com, 819-555-0142")
    injection.scan("préchauffage")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    warmup()
    yield
    writer.flush()  # n'abandonne aucune entrée d'audit en file à l'arrêt


app = FastAPI(title="AI Firewall & Compliance", version="0.2.0", lifespan=lifespan)

# Protection des routes d'administration. Ce middleware est déclaré AVANT le CORS :
# Starlette exécute en premier le dernier middleware ajouté, donc le CORS reste à
# l'extérieur et répond aux pré-requêtes (OPTIONS) et ajoute ses en-têtes aux 401.
@app.middleware("http")
async def protect_admin_routes(request: Request, call_next):
    token = config.ADMIN_TOKEN
    if token and request.url.path.startswith("/v1/admin") and request.method != "OPTIONS":
        header = request.headers.get("authorization", "")
        given = header[7:] if header.lower().startswith("bearer ") else request.headers.get("x-admin-token", "")
        if not secrets.compare_digest(given.encode(), token.encode()):
            await asyncio.sleep(0.5)  # ralentit les essais répétés de mots de passe
            return JSONResponse(status_code=401, content={"detail": "Jeton d'administration requis ou invalide"},
                                headers={"WWW-Authenticate": "Bearer"})
    return await call_next(request)


# Le tableau de bord React (dev server sur un autre port, ex. 5173) doit pouvoir
# appeler cette API depuis le navigateur.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ProxyRequest(BaseModel):
    provider: str  # "openai" | "anthropic"
    model: str
    prompt: str


class ProxyResponse(BaseModel):
    request_id: str
    status: str  # "allowed" | "sanitized" | "blocked_injection" | "blocked_injection_ia"
    detail: str
    added_latency_ms: float  # temps ajouté par le pare-feu, LLM cible exclu
    completion: str | None = None
    # Détail en ms : rules, classifier, pii, llm, audit, firewall, total
    latency_breakdown: dict[str, float] | None = None
    layer: str | None = None  # "regles" | "ia" | "pii" — quelle couche a rendu le verdict de blocage


@app.get("/")
def root():
    """Racine de l'API : redirige vers la documentation interactive plutôt que
    de retourner un 404 déroutant quand on visite juste http://localhost:8000/."""
    return RedirectResponse(url="/docs")


@app.get("/health")
def health():
    return {"status": "ok", "admin_protected": bool(config.ADMIN_TOKEN), **pii.presidio_status(), **llm_classifier.status()}


@app.get("/v1/admin/audit/writer")
def admin_audit_writer():
    """État de la file d'écriture différée (mode, en attente, écrites, échecs)."""
    return writer.status()


@app.get("/v1/admin/retention")
def admin_retention():
    """Politique de conservation du journal d'audit (≥ 6 mois, EU AI Act art. 19/26)."""
    return retention_report(RETENTION_DAYS, RETENTION_MIN_DAYS)


@app.get("/v1/admin/audit/export")
def admin_audit_export(format: str = "json", limit: int | None = None):
    """Exporte le journal complet (avec empreintes) en JSON ou CSV pour un audit externe."""
    rows = export_events(limit)
    if format == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["id", "timestamp", "request_id", "event_type", "detail", "prev_hash", "entry_hash"])
        w.writeheader()
        w.writerows(rows)
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": "attachment; filename=audit_log.csv"})
    return rows


@app.get("/v1/admin/policy")
def admin_policy():
    """Politique active : lecture seule, affichée dans le tableau de bord."""
    return {"pii_policy": PII_POLICY, "scan_responses": SCAN_RESPONSES, "failure_policy": FAILURE_POLICY,
            "retention_days": RETENTION_DAYS, "audit_mode": writer.MODE, "admin_protected": bool(config.ADMIN_TOKEN)}


@app.get("/v1/admin/stats")
def admin_stats():
    return get_stats()


@app.get("/v1/admin/events")
def admin_events(limit: int = 50):
    return get_recent_events(limit=limit)


@app.get("/v1/admin/metrics/performance")
def admin_metrics_performance(limit: int = 1000):
    """Latence du pare-feu (moyenne, P50, P95, P99) et détail par étape,
    sur les `limit` dernières requêtes. Le temps du LLM cible est exclu."""
    return metrics.performance(limit=max(1, min(limit, 10000)))


@app.get("/v1/admin/metrics/summary")
def admin_metrics_summary(hours: int = 24, bucket_minutes: int = 60):
    """Répartition des décisions et nombre de requêtes par tranche de temps."""
    return metrics.summary(hours=hours, bucket_minutes=bucket_minutes)


@app.post("/v1/admin/redteam/run")
async def admin_redteam_run(layer2: bool = False):
    """Rejoue les corpus d'attaques. layer2=true ajoute le classifieur IA
    (appels payants, limité à une exécution par minute)."""
    try:
        return await redteam.run(layer2=layer2)
    except redteam.RedTeamUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.get("/v1/admin/redteam/last")
def admin_redteam_last():
    """Dernier résultat Red Team calculé (null si aucune campagne depuis le démarrage)."""
    return redteam.last()


@app.post("/v1/proxy/chat", response_model=ProxyResponse)
async def proxy_chat(req: ProxyRequest):
    request_id = str(uuid.uuid4())
    # Chaque étape est chronométrée séparément (voir app/metrics.py) : le temps du
    # LLM cible est mesuré à part et exclu de added_latency_ms.
    trace = Trace()

    if req.provider not in PROVIDER_BASE_URLS:
        raise HTTPException(status_code=400, detail=f"Fournisseur non supporté : {req.provider}")

    def respond(status: str, detail: str, **extra) -> ProxyResponse:
        trace.finish()
        metrics.record(request_id, status, trace)
        return ProxyResponse(
            request_id=request_id,
            status=status,
            detail=detail,
            added_latency_ms=round(trace.firewall_ms, 2),
            latency_breakdown=trace.breakdown(),
            **extra,
        )

    try:
        # Étape 1 — détection d'injection, 1re couche : règles pondérées (rapide,
        # gratuite, hors ligne). On bloque avant même de regarder le PII : une
        # requête malveillante n'a pas besoin d'être assainie, elle doit être stoppée.
        with trace.stage("rules"):
            injection_result = injection.scan(req.prompt)
        if injection_result.is_blocked:
            with trace.stage("audit"):
                log_event_deferred(request_id, "blocked_injection", "; ".join(injection_result.matched_rules))
            return respond(
                "blocked_injection",
                f"Requête bloquée par les règles (score de risque {injection_result.score})",
                layer="regles",
            )

        # Étape 1bis — 2e couche, optionnelle : classifieur LLM jugeant l'intention.
        # Ne s'exécute que si une clé API est configurée (voir app/detectors/llm_classifier.py) ;
        # conçue pour rattraper les reformulations que les règles ne peuvent pas anticiper.
        if llm_classifier.is_enabled():
            with trace.stage("classifier"):
                classifier_result = await llm_classifier.evaluate(req.prompt)
            if classifier_result.is_blocking:
                with trace.stage("audit"):
                    log_event_deferred(
                        request_id,
                        "blocked_injection_ia",
                        f"Classifieur IA ({classifier_result.provider}/{classifier_result.model}), "
                        f"confiance {classifier_result.confidence}% : {classifier_result.reason}",
                    )
                return respond(
                    "blocked_injection_ia",
                    f"Requête bloquée par le classifieur IA (confiance {classifier_result.confidence}%) : {classifier_result.reason}",
                    layer="ia",
                )

        # Étape 2 — détection et assainissement des données sensibles (PII)
        with trace.stage("pii"):
            pii_result = pii.scan_and_sanitize(req.prompt)
        # Politique « block » : on refuse la requête au lieu de la masquer (RF-2).
        if pii_result.has_pii and PII_POLICY == "block":
            cats = ", ".join(sorted({f.category for f in pii_result.findings}))
            with trace.stage("audit"):
                log_event_deferred(request_id, "blocked_pii", f"{len(pii_result.findings)} donnée(s) sensible(s) : {cats}")
            return respond("blocked_pii", f"Requête bloquée : données sensibles détectées ({cats})", layer="pii")
        outgoing_prompt = pii_result.sanitized_text if pii_result.has_pii else req.prompt

        # Étape 3 — transmission au LLM en aval (temps exclu du KPI pare-feu)
        with trace.stage("llm"):
            completion = await _forward_to_provider(req.provider, req.model, outgoing_prompt)

        # Étape 3bis — la réponse du LLM est analysée à son tour : un modèle peut
        # restituer des données personnelles apprises ou présentes dans son contexte.
        out_findings = 0
        if SCAN_RESPONSES and completion:
            with trace.stage("pii"):
                out_scan = pii.scan_and_sanitize(completion)
            if out_scan.has_pii:
                completion = out_scan.sanitized_text
                out_findings = len(out_scan.findings)

        has_any = pii_result.has_pii or out_findings > 0
        event_type = "sanitized" if has_any else "allowed"
        parts = []
        if pii_result.has_pii:
            parts.append(f"{len(pii_result.findings)} donnée(s) sensible(s) masquée(s) dans la requête")
        if out_findings:
            parts.append(f"{out_findings} dans la réponse")
        detail = ", ".join(parts) if parts else "requête conforme"
        with trace.stage("audit"):
            log_event_deferred(request_id, event_type, detail)

        return respond(event_type, detail, completion=completion)

    except Exception as exc:
        writer.flush()  # garde l'ordre de la chaîne de hachage
        log_event(request_id, "error", str(exc))
        trace.finish()
        metrics.record(request_id, "error", trace)
        if FAILURE_POLICY == "fail_open":
            raise
        raise HTTPException(status_code=503, detail="AI Firewall indisponible (politique fail_closed)")


# ------------------------------------------------ routes compatibles OpenAI / Anthropic
# RF-1 : une application existante change seulement son URL de base (base_url) pour
# passer par le pare-feu ; le format des requêtes et des réponses reste celui du fournisseur.


def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # blocs {"type": "text", "text": "..."}
        return "\n".join(b.get("text", "") for b in content if isinstance(b, dict))
    return ""


def _blocked_response(res: ProxyResponse) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={"error": {"message": res.detail, "type": "firewall_blocked", "code": res.status, "request_id": res.request_id}},
    )


@app.post("/v1/chat/completions")
async def openai_compatible(body: dict):
    """Point d'entrée au format OpenAI Chat Completions."""
    prompt = "\n".join(_text_of(m.get("content")) for m in body.get("messages", []) if m.get("role") != "assistant")
    res = await proxy_chat(ProxyRequest(provider="openai", model=body.get("model", "gpt-4o-mini"), prompt=prompt))
    if res.status.startswith("blocked"):
        return _blocked_response(res)
    return {
        "id": f"chatcmpl-{res.request_id}", "object": "chat.completion", "model": body.get("model"),
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": res.completion}}],
        "firewall": {"status": res.status, "detail": res.detail, "added_latency_ms": res.added_latency_ms},
    }


@app.post("/v1/messages")
async def anthropic_compatible(body: dict):
    """Point d'entrée au format Anthropic Messages."""
    system = _text_of(body.get("system", ""))
    msgs = "\n".join(_text_of(m.get("content")) for m in body.get("messages", []) if m.get("role") != "assistant")
    res = await proxy_chat(ProxyRequest(provider="anthropic", model=body.get("model", "claude-haiku-4-5"), prompt=f"{system}\n{msgs}".strip()))
    if res.status.startswith("blocked"):
        return _blocked_response(res)
    return {
        "id": f"msg_{res.request_id}", "type": "message", "role": "assistant", "model": body.get("model"),
        "content": [{"type": "text", "text": res.completion}], "stop_reason": "end_turn",
        "firewall": {"status": res.status, "detail": res.detail, "added_latency_ms": res.added_latency_ms},
    }


async def _forward_to_provider(provider: str, model: str, prompt: str) -> str:
    """Transmet le prompt assaini au fournisseur de LLM réel.

    En développement (sans clé API valide), cette fonction retourne une réponse
    simulée pour permettre de tester tout le pipeline sans dépendance externe.
    """
    api_key = PROVIDER_API_KEYS.get(provider, "")
    if not api_key:
        return f"[réponse simulée — aucune clé API {provider} configurée] Écho: {prompt[:120]}"

    base_url = PROVIDER_BASE_URLS[provider]
    async with httpx.AsyncClient(timeout=10.0) as client:
        if provider == "openai":
            resp = await client.post(
                f"{base_url}/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"},
                json={"model": model, "messages": [{"role": "user", "content": prompt}]},
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        else:  # anthropic
            resp = await client.post(
                f"{base_url}/messages",
                headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"},
                json={"model": model, "max_tokens": 1000, "messages": [{"role": "user", "content": prompt}]},
            )
            resp.raise_for_status()
            return resp.json()["content"][0]["text"]
