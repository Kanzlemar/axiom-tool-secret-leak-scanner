import unittest
from secret_scan import scan_for_secrets

class TestSecretScan(unittest.TestCase):
    def test_detects_synthetic_secrets(self):
        src = chr(10).join(["T = " + chr(34) + "ghp_" + ("A" * 30) + chr(34), "P = -----BEGIN PRIVATE KEY-----"])
        r = scan_for_secrets(src)
        self.assertFalse(r["clean"])
        self.assertEqual(r["finding_count"], 2)
    def test_clean_env_lookup(self):
        r = scan_for_secrets("TOKEN = os.environ.get(chr(65))")
        self.assertTrue(r["clean"])

if __name__ == "__main__":
    unittest.main()
