import { useEffect, useState } from "react";

import { adminFetch } from "./api.js";

/** Panneau « Conformité » : politique active, rétention du journal (EU AI Act
 *  art. 19/26, ≥ 6 mois) et export du journal d'audit pour un audit externe. */
export default function Compliance() {
  const [policy, setPolicy] = useState(null);
  const [retention, setRetention] = useState(null);

  useEffect(() => {
    let alive = true;
    async function load() {
      try {
        const [p, r] = await Promise.all([
          adminFetch("/v1/admin/policy").then((x) => x.json()),
          adminFetch("/v1/admin/retention").then((x) => x.json()),
        ]);
        if (alive) {
          setPolicy(p);
          setRetention(r);
        }
      } catch {
        /* le bandeau d'erreur global signale déjà l'API injoignable */
      }
    }
    load();
    const id = setInterval(load, 10000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, []);

  // Le téléchargement passe par fetch : un simple lien ne pourrait pas envoyer le jeton.
  async function download(format) {
    const res = await adminFetch(`/v1/admin/audit/export?format=${format}`);
    if (!res.ok) return;
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit_log.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (!policy || !retention) return null;
  const pii = policy.pii_policy === "block" ? "bloquer la requête" : "masquer les données";
  return (
    <section className="compliance-panel" aria-label="Conformité">
      <h2>Conformité &amp; politique active</h2>
      <dl className="compliance-grid">
        <div><dt>Données sensibles</dt><dd>{pii}</dd></div>
        <div><dt>Analyse des réponses LLM</dt><dd>{policy.scan_responses ? "activée" : "désactivée"}</dd></div>
        <div><dt>En cas d'erreur interne</dt><dd>{policy.failure_policy === "fail_closed" ? "fail-closed (bloque)" : "fail-open (laisse passer)"}</dd></div>
        <div><dt>Écriture du journal</dt><dd>{policy.audit_mode === "async" ? "différée (hors chemin critique)" : "synchrone"}</dd></div>
        <div>
          <dt>Rétention (min. légal {retention.legal_minimum_days} j)</dt>
          <dd className={retention.compliant_with_minimum ? "ok" : "ko"}>{retention.retention_days} jours {retention.compliant_with_minimum ? "✓" : "✗"}</dd>
        </div>
        <div><dt>Entrées / archivables</dt><dd>{retention.total_entries} / {retention.archivable_entries}</dd></div>
      </dl>
      <div className="compliance-actions">
        <button type="button" className="btn-link" onClick={() => download("csv")}>Exporter le journal (CSV)</button>
        <button type="button" className="btn-link" onClick={() => download("json")}>Exporter (JSON)</button>
      </div>
    </section>
  );
}
