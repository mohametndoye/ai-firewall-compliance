import { useState } from "react";

/** Formulaire de mot de passe affiché à la place de la console sécurité et de
 *  l'onglet Analyse quand l'API exige un jeton d'administration. */
export default function AdminLogin({ onSubmit, rejected }) {
  const [value, setValue] = useState("");
  return (
    <section className="admin-login" aria-label="Connexion administrateur">
      <h2>Accès réservé à l'administrateur</h2>
      <p className="muted">
        La console de supervision et l'analyse sont protégées. Saisissez le mot de passe d'administration
        (variable <code>AI_FIREWALL_ADMIN_TOKEN</code> du serveur).
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (value.trim()) onSubmit(value.trim());
        }}
      >
        <input
          type="password"
          autoComplete="current-password"
          placeholder="Mot de passe d'administration"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          aria-label="Mot de passe d'administration"
        />
        <button type="submit" className="send-btn">Se connecter</button>
      </form>
      {rejected && <p className="login-error" role="alert">Mot de passe incorrect.</p>}
    </section>
  );
}
