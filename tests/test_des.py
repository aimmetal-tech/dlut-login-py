import unittest

from dlut_login._des import str_enc


class StrEncTests(unittest.TestCase):
    def test_matches_javascript_vectors(self):
        cases = [
            ("test", ("key",), "4D7757FF34F1949E"),
            ("abc", ("key",), "AC8FE983CC37A9EE"),
            ("中文", ("密钥",), "2968A95DB6B1D003"),
            (
                "hello world",
                ("key", "second", "third"),
                "099B80065D36349238CA3AC8F6E103115F11DF81AD7A2587",
            ),
        ]
        for data, keys, expected in cases:
            with self.subTest(data=data):
                self.assertEqual(str_enc(data, *keys), expected)

    def test_matches_go_login_keys(self):
        self.assertEqual(
            str_enc("studentpwdLT-1", "1", "2", "3"),
            "A99896350D20271E41EE792D35644AC6AA9F72D7E12437A6F86CCEFB856F25CB",
        )

    def test_surrogate_pair_across_blocks(self):
        self.assertEqual(
            str_enc("abc😀中文", "1", "2", "3"), "F855178C868EA8BD3DAB808C22DCA3CA"
        )

    def test_empty_input_and_keys(self):
        self.assertEqual(str_enc("", ""), "")
        with self.assertRaises(ValueError):
            str_enc("test", "")
        self.assertEqual(str_enc("test", "key", "", "third"), "4D7757FF34F1949E")
