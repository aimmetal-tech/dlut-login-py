"""与 DLUT CAS 登录页 strEnc 一致的 UTF-16 分组加密。"""

_IP = tuple(
    8 * byte + bit for bit in (1, 3, 5, 7, 0, 2, 4, 6) for byte in range(7, -1, -1)
)
_FP = tuple(_IP.index(i) for i in range(64))
# 登录页按位列顺序读密钥，后 28 位的排列与标准 DES 不同。
_KEY_BITS = tuple(8 * byte + bit for bit in range(7) for byte in range(7, -1, -1))
_ROTATIONS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_EXPAND = tuple((4 * i + j) % 32 for i in range(8) for j in range(-1, 5))

# fmt: off
_PC2 = (
    13, 16, 10, 23, 0, 4, 2, 27, 14, 5, 20, 9, 22, 18, 11, 3,
    25, 7, 15, 6, 26, 19, 12, 1, 40, 51, 30, 36, 46, 54, 29, 39,
    50, 44, 32, 47, 43, 48, 38, 55, 33, 52, 45, 41, 49, 35, 28, 31,
)
_P = (
    15, 6, 19, 20, 28, 11, 27, 16, 0, 14, 22, 25, 4, 17, 30, 9,
    1, 7, 23, 13, 31, 26, 2, 8, 18, 12, 29, 5, 21, 10, 3, 24,
)
# fmt: on

# 每个 S 盒按 6 位输入值直接索引，输出为一个十六进制位。
_SBOXES = (
    "E04FD7142EF2BD813AA66CCB599503784F1CE882D46921B7F5CB937E3AA0560D",
    "F31D84E76FB2384E9C7021DAC6095BA50DE87AB1A34FD4125B86C76C90352EF9",
    "AD0790E96334F65A12D8C57EBC4B2F81D16A4D9086F93807B41F2EC35BA5E27C",
    "7DD8EB35066F90A31427825CB1CA4EF9A36F9006CAB17DD8F91435EB5C27824E",
    "2ECB421C74A7BD6185503FFAD309E8964B281CB7A1DE728DF69FC0596A3405E3",
    "CA1FA4F2972C698506D13D4EE07B53B894E3F25C2985CF3A7B0E41A716D0B86D",
    "4DB02BE7F40981DA3EC3957C52AF6816164BBDD8C1347AE7A9F5608F0E52932C",
    "D12F8D486AF3B714AC9536EB500EC97272B14E1794CAE82D0F6CA9D0F335568B",
)


def _blocks(text: str):
    data = text.encode("utf-16-be")
    for i in range(0, len(data), 8):
        yield int.from_bytes(data[i : i + 8].ljust(8, b"\0"), "big")


def _permute(value: int, width: int, positions: tuple[int, ...]) -> int:
    result = 0
    for index in positions:
        result = (result << 1) | ((value >> (width - 1 - index)) & 1)
    return result


def _round_keys(key: int) -> list[int]:
    left, right = divmod(_permute(key, 64, _KEY_BITS), 1 << 28)
    keys = []
    for shift in _ROTATIONS:
        left = ((left << shift) | (left >> (28 - shift))) & 0xFFFFFFF
        right = ((right << shift) | (right >> (28 - shift))) & 0xFFFFFFF
        keys.append(_permute((left << 28) | right, 56, _PC2))
    return keys


def _encrypt(block: int, keys: list[int]) -> int:
    left, right = divmod(_permute(block, 64, _IP), 1 << 32)
    for key in keys:
        mixed = _permute(right, 32, _EXPAND) ^ key
        digits = "".join(
            box[(mixed >> (42 - 6 * i)) & 63] for i, box in enumerate(_SBOXES)
        )
        left, right = right, left ^ _permute(int(digits, 16), 32, _P)
    return _permute((right << 32) | left, 64, _FP)


def str_enc(
    data: str, first_key: str, second_key: str = "", third_key: str = ""
) -> str:
    if not data:
        return ""
    if not first_key:
        raise ValueError("首个密钥不能为空")
    keys = []
    for key in (first_key, second_key, third_key):
        if not key:
            break
        keys.extend(_round_keys(block) for block in _blocks(key))

    result = []
    for block in _blocks(data):
        for round_keys in keys:
            block = _encrypt(block, round_keys)
        result.append(f"{block:016X}")
    return "".join(result)
