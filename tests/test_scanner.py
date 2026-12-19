"""Pruebas del escáner: detecta lo vulnerable y no marca lo seguro.
Ejecuta: python -m unittest discover -s tests -v
"""
import json, os, subprocess, sys, unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(AQUI, "..", "plugins", "frontend-seguro", "skills", "frontend-seguro", "scripts", "scan_frontend.py")


def escanear(carpeta, *extra):
    p = subprocess.run([sys.executable, SCAN, os.path.join(AQUI, "fixtures", carpeta), "--json", *extra],
                       capture_output=True, text=True, encoding="utf-8")
    return p.returncode, json.loads(p.stdout)


class TestVulnerable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code, cls.data = escanear("vulnerable", "--fail-on", "Alta")
        cls.reglas = {h["regla"] for h in cls.data["hallazgos"]}

    def test_detecta_reglas_esperadas(self):
        esperadas = {
            "FS-XSS-001", "FS-XSS-002", "FS-XSS-003", "FS-XSS-004", "FS-XSS-008",   # A05 XSS
            "FS-CODE-001", "FS-CODE-002", "FS-CODE-003",                            # A05 código
            "FS-NAV-001", "FS-NAV-002", "FS-NAV-003", "FS-NAV-004",                 # A01
            "FS-STOR-001",                                                          # A07
            "FS-SEC-001", "FS-SEC-002", "FS-SEC-003", "FS-CRYPTO-001", "FS-NET-001", "FS-FORM-003",  # A04
            "FS-SUP-001", "FS-SUP-002", "FS-SUP-003", "FS-DEP-001", "FS-DEP-002",   # A03/A08
            "FS-CSP-001", "FS-LOG-001", "FS-FORM-002", "FS-PROTO-001", "FS-STOR-004", "FS-NET-002", "FS-INJ-001", "FS-XSS-009",
        }
        self.assertEqual(esperadas - self.reglas, set())

    def test_fail_on_alta_devuelve_1(self):
        self.assertEqual(self.code, 1)

    def test_ordenado_por_severidad(self):
        orden = {"Alta": 3, "Media": 2, "Baja": 1, "Info": 0}
        sev = [orden[h["severidad"]] for h in self.data["hallazgos"]]
        self.assertEqual(sev, sorted(sev, reverse=True))


class TestSeguro(unittest.TestCase):
    def test_sin_falsos_positivos(self):
        code, data = escanear("seguro", "--fail-on", "Baja")
        self.assertEqual(data["hallazgos"], [], data["hallazgos"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()


class TestAssets(unittest.TestCase):
    def test_plantilla_base_sin_hallazgos(self):
        ruta = os.path.join(AQUI, "..", "plugins", "frontend-seguro", "skills", "frontend-seguro", "assets")
        p = subprocess.run([sys.executable, SCAN, ruta, "--json"], capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(json.loads(p.stdout)["hallazgos"], [])


class TestCabeceras(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(AQUI, "..", "plugins", "frontend-seguro", "skills", "frontend-seguro", "scripts"))
        # No escribir __pycache__ dentro del skill: el auditor lo marca como binario (ESTR-001, Alta).
        sys.dont_write_bytecode = True
        import check_headers
        cls.ev = staticmethod(check_headers.evaluar)

    def estado(self, res, control):
        return next(r["estado"] for r in res if r["control"].startswith(control))

    def test_sitio_sin_cabeceras(self):
        res = self.ev({"Server": "nginx/1.18.0"}, ["sid=abc; Path=/"], True)
        self.assertEqual(self.estado(res, "Content-Security-Policy"), "FALTA")
        self.assertEqual(self.estado(res, "Strict-Transport-Security"), "FALTA")
        self.assertEqual(self.estado(res, "Cookie sid"), "DÉBIL")
        self.assertEqual(self.estado(res, "Divulgación"), "DÉBIL")

    def test_sitio_endurecido(self):
        h = {
            "Content-Security-Policy": "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
            "Cross-Origin-Opener-Policy": "same-origin",
        }
        res = self.ev(h, ["__Host-sid=x; Path=/; Secure; HttpOnly; SameSite=Lax"], True)
        self.assertTrue(all(r["estado"] == "OK" for r in res), res)
