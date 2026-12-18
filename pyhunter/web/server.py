"""Tableau de bord web de PyHunter : serveur local, LECTURE SEULE, sans dépendance.

    python -m pyhunter serve --dir rapport_demo            # http://127.0.0.1:8765
    python -m pyhunter serve --report a/rapport.json --open

Choix de sécurité (les rapports contiennent des données contrôlées par l'attaquant) :
  * écoute sur 127.0.0.1 par défaut ; vérification de l'en-tête Host (anti DNS-rebinding)
  * GET/HEAD uniquement ; aucune écriture, aucun upload, aucun chemin fourni par le client :
    un rapport est désigné par un identifiant opaque issu de la liste serveur (pas de path traversal)
  * fichiers statiques en liste blanche fixe ; seuls les rapports nommés rapport*.json sont exposés
  * CSP stricte : aucun script/style inline, aucune ressource externe, pas d'iframe
  * AUCUNE authentification : n'exposez pas ce serveur sur un réseau non maîtrisé (--host).
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

log = logging.getLogger("pyhunter.web")

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
MAX_REPORT_BYTES = 100 * 1024 * 1024
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class ReportStore:
    """Découvre les rapports JSON PyHunter ; l'identifiant (hash du chemin) est la seule clé d'accès."""

    def __init__(self, directory=None, files=()):
        self.directory = Path(directory).resolve() if directory else None
        self.files = [Path(f).resolve() for f in files]
        self._cache = {}                      # (chemin, mtime, taille) -> résumé

    @staticmethod
    def _id(path: Path) -> str:
        return hashlib.sha1(str(path).encode("utf-8")).hexdigest()[:12]

    def _paths(self):
        seen = {}
        for f in self.files:
            seen[f] = f.name
        if self.directory and self.directory.is_dir():
            for pattern in ("rapport*.json", "*/rapport*.json"):
                for p in sorted(self.directory.glob(pattern)):
                    seen.setdefault(p.resolve(), str(p.relative_to(self.directory)))
        return seen

    def _summary(self, path: Path):
        st = path.stat()
        key = (str(path), st.st_mtime_ns, st.st_size)
        if key in self._cache:
            return self._cache[key]
        summary = None
        if st.st_size <= MAX_REPORT_BYTES:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("alertes"), list):
                    syn = data.get("synthese") if isinstance(data.get("synthese"), dict) else {}
                    summary = {"alertes": len(data["alertes"]), "incidents": syn.get("incidents", 0),
                               "genere_le": (data.get("meta") or {}).get("genere_le", "")}
            except (OSError, ValueError):
                summary = None
        self._cache[key] = summary
        return summary

    def list(self):
        out = []
        for path, label in self._paths().items():
            try:
                s = self._summary(path)
                if s is None:
                    log.debug("ignoré (pas un rapport PyHunter) : %s", path)
                    continue
                out.append({"id": self._id(path), "nom": label, "taille": path.stat().st_size,
                            "modifie": path.stat().st_mtime, **s})
            except OSError:
                continue
        out.sort(key=lambda r: -r["modifie"])
        return out

    def read(self, report_id: str):
        """Octets JSON du rapport, ou None si l'identifiant est inconnu."""
        for path in self._paths():
            if self._id(path) == report_id and self._summary(path) is not None:
                return path.read_bytes()
        return None


def _make_handler(store: ReportStore, allowed_hosts):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10  
        server_version = "PyHunterWeb/1.0"
        sys_version = ""

        def log_message(self, fmt, *args):          # journalisation via logging, pas sur stderr
            log.debug("%s - %s", self.address_string(), fmt % args)

        # -- réponses ------------------------------------------------------------------
        def _send(self, status, body=b"", ctype="text/plain; charset=utf-8", head=False):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _json(self, status, obj, head=False):
            self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8", head)

        def _host_ok(self) -> bool:
            return allowed_hosts is None or self.headers.get("Host", "").lower() in allowed_hosts

        # -- routage -------------------------------------------------------------------
        def _handle(self, head=False):
            if not self._host_ok():
                return self._send(HTTPStatus.FORBIDDEN, b"Host non autorise", head=head)
            url = urlsplit(self.path)
            path = url.path
            if path in STATIC:
                name, ctype = STATIC[path]
                try:
                    return self._send(HTTPStatus.OK, (STATIC_DIR / name).read_bytes(), ctype, head)
                except OSError:
                    return self._send(HTTPStatus.INTERNAL_SERVER_ERROR, b"fichier statique manquant", head=head)
            if path == "/favicon.ico":
                return self._send(HTTPStatus.NO_CONTENT, head=head)
            if path == "/api/reports":
                return self._json(HTTPStatus.OK, {"rapports": store.list()}, head)
            if path == "/api/report":
                rid = (parse_qs(url.query).get("id") or [""])[0]
                body = store.read(rid) if rid.isalnum() and len(rid) <= 32 else None
                if body is None:
                    return self._json(HTTPStatus.NOT_FOUND, {"erreur": "rapport inconnu"}, head)
                return self._send(HTTPStatus.OK, body, "application/json; charset=utf-8", head)
            return self._send(HTTPStatus.NOT_FOUND, b"introuvable", head=head)

        def do_GET(self):
            self._handle()

        def do_HEAD(self):
            self._handle(head=True)

        def _refuse(self):
             try:
                 n = int(self.headers.get("Content-Length") or 0)
             except ValueError:
                  n = 0
             if 0 < n <= 65536:
                 self.rfile.read(n)
             self.close_connection = True
             self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
             self.send_header("Allow", "GET, HEAD")
             self.send_header("Content-Length", "0")
             self.send_header("Connection", "close")
             for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
             self.end_headers()

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse

    return Handler


def _is_loopback(host: str) -> bool:
    return host == "localhost" or host.startswith("127.")


def make_server(store: ReportStore, host: str = "127.0.0.1", port: int = 8765,
                extra_hosts=()) -> ThreadingHTTPServer:
    """`extra_hosts` : valeurs d'en-tête Host autorisées en plus de localhost/127.0.0.1 (ex. derrière Docker :
    le serveur écoute sur 0.0.0.0 dans le conteneur mais reste protégé contre le DNS-rebinding)."""
    extra = {h.strip().lower() for h in extra_hosts if h and h.strip()}
    # None : aucun contrôle Host (écoute hors loopback sans liste explicite) ; sinon ensemble autorisé
    allowed = set() if (_is_loopback(host) or extra) else None
    httpd = ThreadingHTTPServer((host, port), _make_handler(store, allowed))
    if allowed is not None:                             # le port réel est connu après le bind (port=0 en test)
        real = httpd.server_address[1]
        allowed.update({f"127.0.0.1:{real}", f"localhost:{real}"} | extra)
    httpd.daemon_threads = True
    return httpd


def serve(directory=None, files=(), host="127.0.0.1", port=8765, open_browser=False, allow_hosts=()) -> int:
    store = ReportStore(directory, files)
    try:
        httpd = make_server(store, host, port, allow_hosts)
    except OSError as exc:
        log.error("impossible d'écouter sur %s:%s : %s", host, port, exc)
        return 2
    url = f"http://{host}:{httpd.server_address[1]}/"
    found = store.list()
    log.info("tableau de bord : %s  (%d rapport(s) trouvé(s))", url, len(found))
    if not found:
        log.warning("aucun rapport*.json trouvé : glissez-déposez un rapport.json dans la page")
    if not _is_loopback(host):
        log.warning("écoute hors loopback SANS authentification : n'exposez pas ce serveur sur un réseau non maîtrisé"
                    + ("" if allow_hosts else " ; aucun --allow-host : l'en-tête Host n'est PAS contrôlé"))
    if open_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("arrêt demandé")
    finally:
        httpd.server_close()
    return 0
