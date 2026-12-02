// Accès à l'API d'administration protégée par un jeton (AI_FIREWALL_ADMIN_TOKEN).
// Le jeton est gardé dans sessionStorage : il disparaît à la fermeture de l'onglet.
export const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";
const KEY = "aifw_admin_token";

export function getToken() {
  try {
    return sessionStorage.getItem(KEY) || "";
  } catch {
    return "";
  }
}

export function setToken(token) {
  try {
    if (token) sessionStorage.setItem(KEY, token);
    else sessionStorage.removeItem(KEY);
  } catch {
    /* stockage indisponible : le jeton reste valable pour cette session seulement si resaisi */
  }
}

/** fetch vers l'API avec le jeton d'administration s'il existe. */
export function adminFetch(path, options = {}) {
  const token = getToken();
  const headers = { ...(options.headers || {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  return fetch(`${API_URL}${path}`, { ...options, headers });
}
