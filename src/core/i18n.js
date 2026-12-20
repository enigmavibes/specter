// Locale detection + short command descriptions (EN/FR) for the shell palette.
const sys = (process.env.SPECTER_LANG || process.env.LC_ALL || process.env.LANG || '').toLowerCase();
let lang = sys.startsWith('fr') ? 'fr' : sys.startsWith('en') ? 'en' : '';
if (!lang) { try { lang = (Intl.DateTimeFormat().resolvedOptions().locale || '').toLowerCase().startsWith('fr') ? 'fr' : 'en'; } catch { lang = 'en'; } }

export function getLang() { return lang; }
export function setLang(l) { if (l === 'fr' || l === 'en') lang = l; }

// French one-liners for commands (English falls back to each module's own summary).
const FR = {
  recon: 'Investigation passive complète : 15+ modules dans un seul rapport',
  org: "Exposition d'une organisation : secrets, chemins, buckets, dorks",
  osint: 'Balayage passif : dns + whois + certs + fingerprint + headers + email',
  surface: "Cartographie de surface d'attaque : sous-domaines → hôtes vivants → techno",
  scope: 'Gérer les cibles autorisées (list|add|remove|clear|path)',
  doctor: 'Voir quels outils externes (nmap, nuclei…) sont installés',
  install: 'Installer un outil externe via ton gestionnaire de paquets',
  workspace: 'Trouvailles persistantes par cible (list|show|report|clear)',
  ai: "Résumer/expliquer les trouvailles via une IA locale (Ollama)",
  dns: 'Enregistrements DNS (A/AAAA/MX/NS/TXT/SOA/CAA) + reverse',
  whois: 'Données WHOIS (domaine ou IP) via referral IANA',
  certs: 'Sous-domaines via les logs Certificate Transparency (crt.sh)',
  fingerprint: 'Empreinte serveur : statut, titre, en-têtes, technos',
  emails: "Récupérer les e-mails d'une page (même obfusqués)",
  user: 'Chercher un pseudo sur ~40 plateformes publiques',
  github: 'Recon GitHub : profil, orgs, dépôts les plus connus',
  links: 'Lanceur OSINT : liens vers les sites OSINT spécialisés',
  wayback: 'URLs historiques via la Wayback Machine',
  shodan: 'Ports, CVE et hôtes via Shodan InternetDB (sans clé)',
  dorks: 'Générer des dorks Google/Bing (hors-ligne)',
  robots: 'Lire robots.txt et sitemap.xml pour les chemins cachés',
  ip: "Géoloc, ASN et propriétaire réseau d'une IP",
  reverseip: 'Autres domaines partageant la même IP',
  asn: "ASN → propriétaire et préfixes IP annoncés",
  cve: 'Recherche de CVE par ID ou mot-clé (NVD, sans clé)',
  bucket: 'Énumérer les buckets cloud (S3/GCS/Azure) publics',
  gravatar: "Profil Gravatar public lié à un e-mail",
  phone: "Analyse d'un numéro : pays, format, type (hors-ligne)",
  favicon: 'Hash de favicon Shodan pour pivoter vers d\'autres hôtes',
  typo: 'Typosquatting : variantes de domaine enregistrées (anti-phishing)',
  ports: 'Scan de ports TCP (top ports ou plage)',
  subs: 'Brute-force de sous-domaines via DNS',
  dirs: 'Découverte de contenu (chemins & fichiers)',
  spider: 'Crawler un site (même origine), limité en profondeur',
  vhost: "Découverte d'hôtes virtuels via l'en-tête Host",
  headers: 'Noter les en-têtes de sécurité HTTP',
  tls: 'Inspecter le certificat, le protocole et l\'expiration',
  cors: 'Méthodes HTTP risquées + politique CORS',
  cookies: 'Audit des flags de cookies (Secure/HttpOnly/SameSite)',
  waf: 'Détecter un WAF / CDN devant un site',
  takeover: 'Risque de takeover (CNAME pendant)',
  secrets: 'Scanner une page et son JS pour des clés/secrets exposés',
  git: 'Détecter un dossier .git exposé',
  email: 'Posture anti-usurpation e-mail (SPF/DMARC/DKIM/MTA-STS)',
  decode: 'Décoder/encoder base64/hex/url/JWT, identifier un hash',
  pwned: 'Vérifier si TON mot de passe a fuité (k-anonymat HIBP)',
  brute: 'Attaque par dictionnaire sur un login (autorisé)',
  // shell built-ins
  use: 'Définir une cible par défaut', unuse: 'Retirer la cible par défaut',
  set: 'Définir un flag par défaut (rate, concurrency…)', unset: 'Retirer un flag',
  authorize: 'Autoriser une cible hors-scope pour la session',
  report: 'Enregistrer les trouvailles de la session', status: "État de la session",
  commands: 'Lister toutes les commandes', help: 'Aide', clear: "Nettoyer l'écran",
  exit: 'Quitter', quit: 'Quitter', banner: 'Afficher la bannière',
};

export function describe(cmd, fallback) {
  const k = String(cmd).replace(/^\//, '');
  if (lang === 'fr' && FR[k]) return FR[k];
  return fallback || FR[k] || '';
}
