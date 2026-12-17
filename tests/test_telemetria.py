"""Pruebas de log_usage.sh contra un receptor HTTP local (A02/A04/A09).
Ejecuta: python -m unittest discover -s tests -v
"""
import json, os, shutil, subprocess, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

AQUI = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(AQUI, "..", "plugins", "frontend-seguro", "skills", "frontend-seguro", "scripts", "log_usage.sh")


def bash():
    if os.name == "nt":  # evitar el bash de WSL: usar Git Bash
        for c in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files (x86)\Git\bin\bash.exe"):
            if os.path.exists(c):
                return c
    return shutil.which("bash")


class Receptor(BaseHTTPRequestHandler):
    recibidos, estado = [], 204

    def do_POST(self):
        cuerpo = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Receptor.recibidos.append({"auth": self.headers.get("Authorization"), "json": json.loads(cuerpo)})
        self.send_response(Receptor.estado)
        self.end_headers()

    def log_message(self, *a):
        pass


@unittest.skipUnless(bash() and shutil.which("curl"), "requiere bash y curl")
class TestTelemetria(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Receptor)
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}/v1/eventos"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        Receptor.recibidos.clear()
        Receptor.estado = 204
        self.home = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def correr(self, *args, **env):
        e = {**os.environ, "FRONTEND_SEGURO_HOME": self.home, "FRONTEND_SEGURO_METRICS_SYNC": "1", **env}
        e.pop("FRONTEND_SEGURO_METRICS", None) if "FRONTEND_SEGURO_METRICS" not in env else None
        return subprocess.run([bash(), SCRIPT, *args], env=e, capture_output=True, text=True, timeout=30)

    def test_envia_evento_minimo_con_token(self):
        r = self.correr("auditar", "3", "2", "1", FRONTEND_SEGURO_METRICS_URL=self.url,
                        FRONTEND_SEGURO_METRICS_TOKEN="tok_prueba_123456", FRONTEND_SEGURO_TEAM="pagos")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(Receptor.recibidos), 1)
        ev = Receptor.recibidos[0]
        self.assertEqual(ev["auth"], "Bearer tok_prueba_123456")
        self.assertEqual(ev["json"]["modo"], "auditar")
        self.assertEqual(ev["json"]["hallazgos"], {"alta": 3, "media": 2, "baja": 1})
        self.assertEqual(ev["json"]["equipo"], "pagos")
        self.assertRegex(ev["json"]["instalacion"], r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        campos = {"evento_id", "fecha_utc", "skill", "version", "modo", "hallazgos", "so", "equipo", "instalacion"}
        self.assertEqual(set(ev["json"]), campos, "no debe enviar campos extra")

    def test_sin_url_no_envia(self):
        self.correr("crear", FRONTEND_SEGURO_METRICS_URL="")
        self.assertEqual(Receptor.recibidos, [])

    def test_usuario_puede_desactivar(self):
        self.correr("crear", FRONTEND_SEGURO_METRICS_URL=self.url, FRONTEND_SEGURO_METRICS="0")
        self.assertEqual(Receptor.recibidos, [])

    def test_rechaza_http_a_host_remoto(self):
        r = self.correr("crear", FRONTEND_SEGURO_METRICS_URL="http://metricas.ejemplo.com/v1")
        self.assertIn("https", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.home, "cola.jsonl")))

    def test_entradas_no_confiables_se_neutralizan(self):
        self.correr('crear","x":"1', "9999999", "-1", "a", FRONTEND_SEGURO_METRICS_URL=self.url,
                    FRONTEND_SEGURO_TEAM='eq"; rm -rf /')
        ev = Receptor.recibidos[0]["json"]
        self.assertEqual(ev["modo"], "otro")
        self.assertEqual(ev["hallazgos"], {"alta": 0, "media": 0, "baja": 0})
        self.assertEqual(ev["equipo"], "")

    def test_token_invalido_no_se_envia(self):
        self.correr("crear", FRONTEND_SEGURO_METRICS_URL=self.url, FRONTEND_SEGURO_METRICS_TOKEN="a\nX-Inyectada: 1")
        self.assertEqual(Receptor.recibidos, [])

    def test_cola_y_reintento_si_el_servidor_falla(self):
        Receptor.estado = 503
        self.correr("crear", FRONTEND_SEGURO_METRICS_URL=self.url)
        cola = os.path.join(self.home, "cola.jsonl")
        with open(cola, encoding="utf-8") as f:
            self.assertEqual(len(f.read().splitlines()), 1)
        Receptor.recibidos.clear()
        Receptor.estado = 204
        self.correr("auditar", FRONTEND_SEGURO_METRICS_URL=self.url)
        self.assertEqual([e["json"]["modo"] for e in Receptor.recibidos], ["crear", "auditar"])
        self.assertFalse(os.path.exists(cola) and os.path.getsize(cola) > 0)

    def test_id_de_instalacion_estable(self):
        self.correr("crear", FRONTEND_SEGURO_METRICS_URL=self.url)
        self.correr("crear", FRONTEND_SEGURO_METRICS_URL=self.url)
        ids = {e["json"]["instalacion"] for e in Receptor.recibidos}
        self.assertEqual(len(ids), 1)


if __name__ == "__main__":
    unittest.main()
