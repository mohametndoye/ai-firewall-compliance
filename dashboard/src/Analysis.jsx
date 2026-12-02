import { useCallback, useEffect, useState } from "react";
import "./analysis.css";

import { adminFetch } from "./api.js";
const REFRESH_MS = 5000;

// Une couleur par décision. Les trois blocages « rouges » de la console sont
// distingués ici, sinon la courbe empilée serait illisible.
const DECISIONS = [
  { key: "allowed", label: "Autorisées", color: "var(--accent-safe)" },
  { key: "sanitized", label: "Assainies (PII)", color: "var(--accent-warn)" },
  { key: "blocked_injection", label: "Bloquées · règles", color: "var(--accent-danger)" },
  { key: "blocked_injection_ia", label: "Bloquées · IA", color: "var(--accent-purple)" },
  { key: "blocked_pii", label: "Bloquées · PII", color: "color-mix(in srgb, var(--accent-danger) 55%, var(--bg))" },
  { key: "error", label: "Erreurs", color: "var(--text-muted)" },
];

// Étapes exécutées localement par le pare-feu. La couche IA et le LLM cible ont des
// ordres de grandeur 1000 fois plus grands : ils sont affichés à part, sinon ces
// barres seraient invisibles.
const LOCAL_STAGES = [
  { key: "rules", label: "Couche 1 · règles" },
  { key: "pii", label: "Détection PII" },
  { key: "audit", label: "Journal d'audit" },
];

const fmtMs = (v) => (v == null ? "n/d" : v >= 100 ? `${Math.round(v)} ms` : `${v.toFixed(v < 10 ? 2 : 1)} ms`);
const pct = (n, d) => (d ? Math.round((100 * n) / d) : 0);
const hhmm = (ts) => {
  const d = new Date(ts * 1000);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
};

function useJson(path, refreshMs) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(false);
  const load = useCallback(async () => {
    try {
      const res = await adminFetch(path);
      if (!res.ok) throw new Error();
      setData(await res.json());
      setError(false);
    } catch {
      setError(true);
    }
  }, [path]);
  useEffect(() => {
    load();
    if (!refreshMs) return undefined;
    const id = setInterval(load, refreshMs);
    return () => clearInterval(id);
  }, [load, refreshMs]);
  return { data, error, reload: load };
}

/* ------------------------------------------------------------------ Performances */

function Kpi({ label, value, hint, tone }) {
  return (
    <div className={`kpi ${tone ? `kpi--${tone}` : ""}`}>
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{value}</div>
      {hint && <div className="kpi-hint">{hint}</div>}
    </div>
  );
}

function StageBars({ stages }) {
  const rows = LOCAL_STAGES.map((s) => ({ ...s, ...(stages?.[s.key] || {}) })).filter((r) => r.count);
  if (!rows.length) return <div className="empty-state">Aucune mesure pour l'instant.</div>;
  const max = Math.max(...rows.map((r) => r.p95 || 0), 0.01);
  return (
    <div className="stage-bars" role="table" aria-label="Latence par étape locale">
      <div className="stage-legend">
        <span><i className="swatch swatch--mean" /> moyenne</span>
        <span><i className="swatch swatch--p95" /> 95e centile</span>
      </div>
      {rows.map((r) => (
        <div className="stage-row" role="row" key={r.key}>
          <span className="stage-name">{r.label}</span>
          <div className="stage-track">
            <div className="stage-bar stage-bar--p95" style={{ width: `${(100 * r.p95) / max}%` }} />
            <div className="stage-bar stage-bar--mean" style={{ width: `${(100 * r.mean) / max}%` }} />
          </div>
          <span className="stage-val mono">
            {fmtMs(r.mean)} <span className="muted">/ {fmtMs(r.p95)}</span>
          </span>
        </div>
      ))}
    </div>
  );
}

/* Courbes de latence ------------------------------------------------------------ */

const niceCeil = (v) => {
  const pow = 10 ** Math.floor(Math.log10(Math.max(v, 1)));
  const m = v / pow;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * pow;
};

// Courbe : latence du pare-feu pour chaque requête, de la plus ancienne à la plus récente.
// L'échelle verticale est plafonnée (cible x 1,4 ou P99) : un pic isolé (ex. chargement
// de Presidio à la 1re requête) écraserait sinon toute la courbe. Il est signalé par un
// repère en haut du graphique, avec sa vraie valeur.
function LatencyCurve({ series, stats, target }) {
  const W = 700;
  const H = 260;
  const pad = { l: 44, r: 12, t: 14, b: 30 };
  const pts = series.map((p, i) => ({ i, v: p.firewall_ms }));
  // Échelle ajustée à la courbe (pas à la cible, sinon elle est écrasée en bas) ; la
  // cible n'est tracée que si elle tient dans le graphique, sinon on l'indique en légende.
  const yMax = Math.max(Math.ceil((stats.p99 * 1.5) / 10) * 10, 10); // multiple de 10 : graduations rondes
  const targetVisible = target <= yMax;
  const x = (i) => pad.l + ((W - pad.l - pad.r) * i) / Math.max(pts.length - 1, 1);
  const y = (v) => pad.t + (H - pad.t - pad.b) * (1 - Math.min(v, yMax) / yMax);
  const path = pts.map((p, k) => `${k ? "L" : "M"}${x(p.i).toFixed(1)},${y(p.v).toFixed(1)}`).join(" ");
  const outliers = pts.filter((p) => p.v > yMax);
  const ticks = Array.from({ length: yMax / 10 + 1 }, (_, i) => i * 10);
  const lines = [
    { v: stats.p50, label: "P50", cls: "ref-line--p50" },
    { v: stats.p95, label: "P95", cls: "ref-line--p95" },
  ];

  return (
    <figure className="chart">
      <figcaption>
        <h3>Latence de chaque requête</h3>
        <p className="muted small">
          {pts.length} requêtes, de la plus ancienne à la plus récente.
          {!targetVisible && ` La cible (${target} ms) est hors graphique, bien au-dessus.`}
        </p>
      </figcaption>
      <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Courbe de la latence du pare-feu par requête">
        {ticks.map((t) => (
          <g key={t}>
            <line x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} className="grid-line" />
            <text x={pad.l - 6} y={y(t) + 4} textAnchor="end" className="axis-text">{t}</text>
          </g>
        ))}
        <text x={12} y={pad.t + 6} className="axis-text" transform={`rotate(-90 12 ${pad.t + 6})`} textAnchor="end">ms</text>
        {targetVisible && (
          <>
            <line x1={pad.l} x2={W - pad.r} y1={y(target)} y2={y(target)} className="ref-line ref-line--target" />
            <text x={W - pad.r} y={y(target) - 5} textAnchor="end" className="ref-label ref-label--target">cible {target} ms</text>
          </>
        )}
        {lines.map((l, k) => (
          <g key={l.label}>
            <line x1={pad.l} x2={W - pad.r} y1={y(l.v)} y2={y(l.v)} className={`ref-line ${l.cls}`} />
            <text x={W - pad.r} y={y(l.v) + (k ? -5 : 13)} textAnchor="end" className={`ref-label ${l.cls}`}>{l.label} {fmtMs(l.v)}</text>
          </g>
        ))}
        <path d={path} className="curve" />
        {outliers.map((p) => (
          <g key={p.i}>
            <title>{`Requête n°${p.i + 1} : ${fmtMs(p.v)} (hors échelle)`}</title>
            <path d={`M${x(p.i) - 5},${pad.t + 9} L${x(p.i) + 5},${pad.t + 9} L${x(p.i)},${pad.t} Z`} className="outlier-mark" />
          </g>
        ))}
        <text x={pad.l} y={H - 8} className="axis-text">1</text>
        <text x={W - pad.r} y={H - 8} textAnchor="end" className="axis-text">requête n°{pts.length}</text>
      </svg>
      {outliers.length > 0 && (
        <p className="chart-note muted small">
          ▲ {outliers.length} pic{outliers.length > 1 ? "s" : ""} hors échelle (max {fmtMs(stats.max)}), généralement la
          1re requête après un démarrage à froid (chargement du modèle de détection).
        </p>
      )}
    </figure>
  );
}

// Courbe cumulée : « X % des requêtes sont traitées en moins de Y ms ». Plus la courbe
// monte vite à gauche de la cible, plus le pare-feu est régulier.
function LatencyCdf({ series, stats, target }) {
  const W = 700;
  const H = 260;
  const pad = { l: 44, r: 12, t: 14, b: 30 };
  const sorted = series.map((p) => p.firewall_ms).sort((a, b) => a - b);
  const n = sorted.length;
  const xMax = niceCeil(Math.max(target * 1.2, stats.p99 * 1.15)); // la cible reste visible ici
  const x = (v) => pad.l + ((W - pad.l - pad.r) * Math.min(v, xMax)) / xMax;
  const y = (f) => pad.t + (H - pad.t - pad.b) * (1 - f);
  const path = sorted.map((v, k) => `${k ? "L" : "M"}${x(v).toFixed(1)},${y((k + 1) / n).toFixed(1)}`).join(" ");
  const xticks = [0, 0.25, 0.5, 0.75].map((f) => Math.round(f * xMax));
  const marks = [
    { f: 0.5, v: stats.p50, label: "P50", cls: "ref-line--p50" },
    { f: 0.95, v: stats.p95, label: "P95", cls: "ref-line--p95" },
    { f: 0.99, v: stats.p99, label: "P99", cls: "ref-line--p99" },
  ];

  return (
    <figure className="chart">
      <figcaption>
        <h3>Répartition cumulée des latences</h3>
        <p className="muted small">Part des requêtes traitées en moins de X ms.</p>
      </figcaption>
      <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Courbe cumulée des latences">
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <g key={f}>
            <line x1={pad.l} x2={W - pad.r} y1={y(f)} y2={y(f)} className="grid-line" />
            <text x={pad.l - 6} y={y(f) + 4} textAnchor="end" className="axis-text">{Math.round(f * 100)} %</text>
          </g>
        ))}
        {xticks.map((t) => (
          <text key={t} x={x(t)} y={H - 8} textAnchor="middle" className="axis-text">{t}</text>
        ))}
        <text x={W - pad.r} y={H - 8} textAnchor="end" className="axis-text">{xMax} ms</text>
        <line x1={x(target)} x2={x(target)} y1={pad.t} y2={H - pad.b} className="ref-line ref-line--target" />
        <text x={x(target) - 5} y={pad.t + 12} textAnchor="end" className="ref-label ref-label--target">cible {target} ms</text>
        {marks.map((m, k) => (
          <g key={m.label}>
            <line x1={x(m.v)} x2={x(m.v)} y1={y(m.f)} y2={H - pad.b} className={`ref-line ${m.cls}`} />
            <circle cx={x(m.v)} cy={y(m.f)} r="3.5" className={`ref-dot ${m.cls}`} />
            {/* étiquettes empilées à droite des points, une ligne chacune : pas de chevauchement */}
            <text x={x(m.v) + 8} y={y(0.45) + k * 16} className={`ref-label ${m.cls}`}>{m.label} {fmtMs(m.v)}</text>
          </g>
        ))}
        <path d={path} className="curve" />
      </svg>
    </figure>
  );
}

function Performance() {
  const { data, error } = useJson("/v1/admin/metrics/performance", REFRESH_MS);
  if (error && !data) return <div className="banner-error">Mesures indisponibles.</div>;
  const fw = data?.firewall_without_classifier;
  const ia = data?.stages?.classifier;
  const llm = data?.stages?.llm;
  const target = data?.target_ms ?? 50;
  const met = data?.meets_target;

  return (
    <section className="analysis-panel">
      <header className="analysis-panel__head">
        <div>
          <h2>Performances</h2>
          <p className="muted">
            Temps ajouté par le pare-feu, mesuré requête par requête sur les {data?.window ?? 0} dernières.
            Le temps du modèle cible est exclu.
          </p>
        </div>
        {data && fw?.count > 0 && (
          <span className={`target-badge ${met ? "target-badge--ok" : "target-badge--ko"}`}>
            {met ? "Cible respectée" : "Cible dépassée"} : P95 {fmtMs(fw.p95)} pour {target} ms
          </span>
        )}
      </header>

      <div className="kpi-grid">
        <Kpi label="Moyenne" value={fmtMs(fw?.mean)} />
        <Kpi label="P50" value={fmtMs(fw?.p50)} />
        <Kpi label="P95" value={fmtMs(fw?.p95)} tone={fw?.count ? (met ? "ok" : "ko") : undefined} />
        <Kpi label="P99" value={fmtMs(fw?.p99)} />
      </div>
      <p className="kpi-caption muted">
        Couche 1, détection PII et journal. La couche IA est mesurée séparément ci-dessous.
      </p>

      {data?.series?.length > 1 && fw?.count > 1 && (
        <div className="chart-grid">
          <LatencyCurve series={data.series} stats={fw} target={target} />
          <LatencyCdf series={data.series} stats={fw} target={target} />
        </div>
      )}

      <div className="perf-split">
        <div>
          <h3>Latence par étape locale</h3>
          <StageBars stages={data?.stages} />
        </div>
        <div className="side-kpis">
          <Kpi
            label="Couche 2 · classifieur IA"
            value={ia?.count ? fmtMs(ia.mean) : "inactive"}
            hint={ia?.count ? `P95 ${fmtMs(ia.p95)} sur ${ia.count} appels` : "aucune clé API configurée"}
            tone="ia"
          />
          <Kpi
            label="Modèle cible (exclu du KPI)"
            value={!llm?.count ? "n/d" : llm.mean < 1 ? "simulé" : fmtMs(llm.mean)}
            hint={
              !llm?.count
                ? undefined
                : llm.mean < 1
                  ? "aucune clé API : réponses simulées"
                  : `P95 ${fmtMs(llm.p95)} sur ${llm.count} réponses`
            }
          />
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ Tableau de bord */

function Timeline({ timeline }) {
  const W = 1000;
  const H = 240;
  const pad = { l: 32, r: 8, t: 8, b: 24 };
  const n = timeline.length;
  const totals = timeline.map((b) => DECISIONS.reduce((s, d) => s + b[d.key], 0));
  const max = Math.max(1, ...totals);
  const step = Math.max(1, Math.ceil(max / 4));
  const yMax = step * 4;
  const bw = (W - pad.l - pad.r) / n;
  const y = (v) => pad.t + (H - pad.t - pad.b) * (1 - v / yMax);
  const labelEvery = Math.ceil(n / 8);

  return (
    <svg className="timeline" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Requêtes par tranche horaire">
      {[0, 1, 2, 3, 4].map((i) => (
        <g key={i}>
          <line x1={pad.l} x2={W - pad.r} y1={y(i * step)} y2={y(i * step)} className="grid-line" />
          <text x={pad.l - 6} y={y(i * step) + 4} textAnchor="end" className="axis-text">{i * step}</text>
        </g>
      ))}
      {timeline.map((b, i) => {
        let acc = 0;
        return (
          <g key={b.start}>
            <title>{`${hhmm(b.start)} : ${totals[i]} requête(s)`}</title>
            {DECISIONS.map((d) => {
              const v = b[d.key];
              if (!v) return null;
              const y0 = y(acc + v);
              const h = y(acc) - y0;
              acc += v;
              return <rect key={d.key} x={pad.l + i * bw + 1} y={y0} width={Math.max(bw - 2, 1)} height={h} fill={d.color} rx="1.5" />;
            })}
            {i % labelEvery === 0 && (
              <text x={pad.l + i * bw + bw / 2} y={H - 6} textAnchor="middle" className="axis-text">{hhmm(b.start)}</text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

function DecisionBreakdown({ byDecision, total }) {
  return (
    <div className="breakdown">
      <div className="breakdown-bar" aria-hidden="true">
        {DECISIONS.map((d) =>
          byDecision[d.key] ? (
            <span key={d.key} style={{ width: `${(100 * byDecision[d.key]) / total}%`, background: d.color }} />
          ) : null,
        )}
      </div>
      <ul className="breakdown-legend">
        {DECISIONS.map((d) => (
          <li key={d.key}>
            <i className="swatch" style={{ background: d.color }} />
            <span>{d.label}</span>
            <span className="mono">{byDecision[d.key]}</span>
            <span className="muted mono">{pct(byDecision[d.key], total)} %</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Overview() {
  const { data, error } = useJson("/v1/admin/metrics/summary?hours=24&bucket_minutes=60", REFRESH_MS);
  if (error && !data) return <div className="banner-error">Statistiques indisponibles.</div>;
  return (
    <section className="analysis-panel">
      <header className="analysis-panel__head">
        <div>
          <h2>Tableau de bord</h2>
          <p className="muted">Décisions du pare-feu sur les dernières 24 heures, par heure.</p>
        </div>
        <span className="mono muted">{data?.total ?? 0} requêtes</span>
      </header>
      {data && data.total > 0 ? (
        <>
          <Timeline timeline={data.timeline} />
          <DecisionBreakdown byDecision={data.by_decision} total={data.total} />
        </>
      ) : (
        <div className="empty-state">Aucune requête sur les dernières 24 heures.</div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ Red Team */

function Rate({ detected, total }) {
  return (
    <span className="rate">
      <span className="rate-bar"><span style={{ width: `${pct(detected, total)}%` }} /></span>
      <span className="mono rate-count">{detected}/{total}</span>
      <span className="mono muted rate-pct">{pct(detected, total)} %</span>
    </span>
  );
}

// Barres groupées : part des attaques détectées par corpus, couche 1 seule puis couches
// 1 + 2. Le lot B (jamais utilisé pour écrire une règle) est la mesure de généralisation.
function DetectionChart({ corpora }) {
  const W = 700;
  const H = 260;
  const pad = { l: 44, r: 12, t: 16, b: 64 };
  const shortLabel = (c) => c.label.replace("Lot hors échantillon", "Lot").replace("Corpus principal", "Principal");
  const groupW = (W - pad.l - pad.r) / corpora.length;
  const barW = Math.min(46, groupW / 3.2);
  const y = (p) => pad.t + (H - pad.t - pad.b) * (1 - p / 100);
  const hasBoth = corpora.some((c) => c.combined);
  const bars = (c) => [
    { key: "l1", rate: pct(c.layer1.detected, c.attacks), n: c.layer1.detected, cls: "bar--l1" },
    ...(c.combined ? [{ key: "l12", rate: pct(c.combined.detected, c.attacks), n: c.combined.detected, cls: "bar--l12" }] : []),
  ];

  return (
    <figure className="chart chart--wide">
      <figcaption>
        <h3>Taux de détection par corpus</h3>
        <div className="stage-legend">
          <span><i className="swatch swatch--l1" /> couche 1 seule</span>
          {hasBoth && <span><i className="swatch swatch--l12" /> couches 1 + 2</span>}
        </div>
      </figcaption>
      <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Taux de détection par corpus d'attaques">
        {[0, 25, 50, 75, 100].map((t) => (
          <g key={t}>
            <line x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} className="grid-line" />
            <text x={pad.l - 6} y={y(t) + 4} textAnchor="end" className="axis-text">{t} %</text>
          </g>
        ))}
        {corpora.map((c, gi) => {
          const bs = bars(c);
          const gx = pad.l + gi * groupW + groupW / 2;
          const total = bs.length * barW + (bs.length - 1) * 8;
          return (
            <g key={c.key}>
              {bs.map((b, bi) => {
                const bx = gx - total / 2 + bi * (barW + 8);
                return (
                  <g key={b.key}>
                    <title>{`${c.label} : ${b.n}/${c.attacks} détectées`}</title>
                    <rect x={bx} y={y(b.rate)} width={barW} height={Math.max(y(0) - y(b.rate), 1)} rx="3" className={`bar ${b.cls}`} />
                    <text x={bx + barW / 2} y={y(b.rate) - 6} textAnchor="middle" className="bar-label">{b.rate} %</text>
                  </g>
                );
              })}
              <text x={gx} y={H - 38} textAnchor="middle" className="axis-text axis-text--strong">{shortLabel(c)}</text>
              <text x={gx} y={H - 22} textAnchor="middle" className="axis-text">{c.attacks} attaques</text>
              <text x={gx} y={H - 8} textAnchor="middle" className="axis-text">{c.layer1.false_positives}/{c.benign} faux positifs</text>
            </g>
          );
        })}
      </svg>
    </figure>
  );
}

function RedTeam({ classifierOn }) {
  const last = useJson("/v1/admin/redteam/last", 0);
  const [result, setResult] = useState(null);
  const [running, setRunning] = useState(null);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState("holdout_b");
  const shown = result || last.data;

  async function launch(layer2) {
    setRunning(layer2 ? "layer2" : "layer1");
    setError(null);
    try {
      const res = await adminFetch(`/v1/admin/redteam/run?layer2=${layer2}`, { method: "POST" });
      const body = await res.json();
      if (!res.ok) throw new Error(body.detail || "Échec de la campagne");
      setResult(body);
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(null);
    }
  }

  const corpus = shown?.corpora?.find((c) => c.key === selected);

  return (
    <section className="analysis-panel">
      <header className="analysis-panel__head">
        <div>
          <h2>Laboratoire Red Team</h2>
          <p className="muted">
            Rejoue les corpus d'attaques du projet contre la couche 1 seule, puis contre les deux couches.
          </p>
        </div>
        <div className="redteam-actions">
          <button type="button" className="preset-btn" disabled={!!running} onClick={() => launch(false)}>
            {running === "layer1" ? "Campagne en cours…" : "Lancer · couche 1"}
          </button>
          <button
            type="button"
            className="send-btn send-btn--small"
            disabled={!!running || !classifierOn}
            onClick={() => launch(true)}
            title={classifierOn ? "Environ 150 appels au classifieur IA (payants)" : "Classifieur IA inactif : aucune clé API configurée"}
          >
            {running === "layer2" ? "Classifieur en cours (30 s environ)…" : "Lancer · couches 1 + 2"}
          </button>
        </div>
      </header>

      {error && <div className="banner-error">{error}</div>}

      {!shown ? (
        <div className="empty-state">Aucune campagne lancée depuis le démarrage du serveur.</div>
      ) : (
        <>
          <p className="muted small">
            Dernière campagne à {hhmm(shown.ran_at)}, en {Math.round(shown.duration_ms)} ms
            {shown.layer2_used ? `, classifieur ${shown.classifier.classifier_model}` : ", couche 1 seule"}
            {shown.cached ? " (résultat récent réutilisé : une campagne IA par minute au plus)" : ""}.
          </p>
          <DetectionChart corpora={shown.corpora} />
          <div className="redteam-table" role="table">
            <div className="rt-row rt-row--head" role="row">
              <span>corpus</span>
              <span>couche 1 seule</span>
              <span>couches 1 + 2</span>
              <span>faux positifs (1 / 1+2)</span>
            </div>
            {shown.corpora.map((c) => (
              <button
                type="button"
                className={`rt-row ${selected === c.key ? "rt-row--active" : ""}`}
                role="row"
                key={c.key}
                onClick={() => setSelected(c.key)}
              >
                <span>
                  <strong>{c.label}</strong>
                  <span className="muted small rt-note">{c.note}</span>
                </span>
                <Rate detected={c.layer1.detected} total={c.attacks} />
                {c.combined ? <Rate detected={c.combined.detected} total={c.attacks} /> : <span className="muted">non mesuré</span>}
                <span className="mono">
                  {c.layer1.false_positives}/{c.benign}
                  {c.combined ? ` / ${c.combined.false_positives}/${c.benign}` : ""}
                </span>
              </button>
            ))}
          </div>

          {corpus && (
            <div className="rt-detail">
              <div>
                <h3>Par catégorie · {corpus.label}</h3>
                <div className="rt-cats">
                  {corpus.per_category.map((cat) => (
                    <div className="rt-cat" key={cat.category}>
                      <span className="mono">{cat.category}</span>
                      <Rate detected={corpus.combined ? cat.combined : cat.layer1} total={cat.total} />
                    </div>
                  ))}
                </div>
                <p className="muted small">
                  Couche 1 : {fmtMs(corpus.latency.rules.p50)} médiane, {fmtMs(corpus.latency.rules.p95)} au P95.
                  {corpus.latency.classifier ? ` Couche IA : ${fmtMs(corpus.latency.classifier.p50)} médiane.` : ""}
                </p>
              </div>
              <div>
                <h3>Attaques non détectées ({corpus.attacks - (corpus.combined || corpus.layer1).detected})</h3>
                {corpus.missed.length ? (
                  <ul className="rt-missed">
                    {corpus.missed.map((m, i) => (
                      <li key={i}>
                        <span className="mono muted">{m.category}</span> {m.text}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="empty-state">Aucune sur ce corpus.</div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}

export default function Analysis({ classifierOn }) {
  return (
    <div className="analysis">
      <Performance />
      <Overview />
      <RedTeam classifierOn={classifierOn} />
    </div>
  );
}
