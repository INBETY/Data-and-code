#!/usr/bin/env python3
"""
完整的密码学性能基准测试（含解密开销）
兼容 cryptography 新旧版本，修正 RSA 安全级别，修复 HKDF backend 问题
"""

import time
import statistics
import math
import os
from functools import reduce

# ========================= 对称/公钥加密依赖 =========================
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.asymmetric import rsa, ec
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.asymmetric.padding import OAEP, MGF1
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False
    print("警告: cryptography 库未安装，对称/公钥基准将跳过。")

# ========================= 双线性配对依赖 =========================
try:
    from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, G2, GT
    CHARM_AVAILABLE = True
except ImportError:
    CHARM_AVAILABLE = False
    print("警告: charm 库未安装，双线性配对基准将跳过。")


# ========================= 辅助：密钥生成兼容层 =========================
def _generate_rsa_key(key_size):
    """生成 RSA 密钥，兼容 cryptography 新旧版本"""
    try:
        return rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    except TypeError:
        return rsa.generate_private_key(65537, key_size, default_backend())

def _generate_ec_key(curve):
    """生成 EC 密钥，兼容 cryptography 新旧版本"""
    try:
        return ec.generate_private_key(curve)
    except TypeError:
        return ec.generate_private_key(curve, default_backend())

def _derive_hkdf(shared_secret, length, salt, info):
    """使用 HKDF 派生密钥，兼容新旧版本"""
    try:
        hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
    except TypeError:
        hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info, backend=default_backend())
    return hkdf.derive(shared_secret)


# ========================= 双线性配对基准（保持不变） =========================
def benchmark_pairing_operations():
    if not CHARM_AVAILABLE:
        print("跳过双线性配对基准：charm 库不可用。")
        return

    print("=" * 80)
    print("双线性配对性能基准")
    print("=" * 80)

    group = PairingGroup('SS512')
    print(f"使用曲线: {group.groupType()}")
    print(f"群阶: {group.order()}")
    print(f"安全参数: {group.secparam} 位")
    print(f"测试次数: 2000 次\n")

    # 生成测试元素
    zr_element = group.random(ZR)
    g1_element = group.random(G1)
    g2_element = g1_element          # SS512 对称配对
    exponent = group.random(ZR)

    # 查找配对方法
    try:
        gt_element = group.pair(g1_element, g2_element)
        pair_method = "group.pair"
    except AttributeError:
        try:
            from charm.core.math.pairing import pair
            gt_element = pair(g1_element, g2_element)
            pair_method = "pairing.pair"
        except ImportError:
            try:
                gt_element = group(g1_element, g2_element)
                pair_method = "group() call"
            except Exception:
                print("错误: 无法找到可用的配对方法")
                return
    print(f"使用的配对方法: {pair_method}")

    def perform_pairing(e1, e2):
        if pair_method == "group.pair":
            return group.pair(e1, e2)
        elif pair_method == "pairing.pair":
            from charm.core.math.pairing import pair
            return pair(e1, e2)
        elif pair_method == "group() call":
            return group(e1, e2)

    test_count = 2000

    # 1. 双线性配对时间
    print("1. 测试双线性配对时间...")
    pairing_times = []
    for i in range(test_count):
        start = time.perf_counter()
        perform_pairing(g1_element, g2_element)
        end = time.perf_counter()
        pairing_times.append((end - start) * 1000)
    avg_pair = statistics.mean(pairing_times)
    std_pair = statistics.stdev(pairing_times)
    print(f"   平均配对时间: {avg_pair:.6f} 毫秒, 标准差: {std_pair:.6f} 毫秒")

    # 2. 元素大小
    print("\n2. 测试各群元素大小...")
    zr_serial = group.serialize(zr_element)
    g1_serial = group.serialize(g1_element)
    g2_serial = group.serialize(g2_element)
    gt_serial = group.serialize(gt_element)
    print(f"   ZR: {len(zr_serial)} 字节")
    print(f"   G1: {len(g1_serial)} 字节")
    print(f"   G2: {len(g2_serial)} 字节")
    print(f"   GT: {len(gt_serial)} 字节")

    # 3. G1/G2 指数操作
    print("\n3. 测试在 G1/G2 上的指数操作...")
    g1_exp_t = []; g2_exp_t = []
    for i in range(test_count):
        start = time.perf_counter()
        g1_element = g1_element ** exponent
        end = time.perf_counter()
        g1_exp_t.append((end - start) * 1000)
        start = time.perf_counter()
        g2_element = g2_element ** exponent
        end = time.perf_counter()
        g2_exp_t.append((end - start) * 1000)
    avg_g1_exp = statistics.mean(g1_exp_t)
    avg_g2_exp = statistics.mean(g2_exp_t)
    print(f"   G1 指数平均: {avg_g1_exp:.6f} 毫秒")
    print(f"   G2 指数平均: {avg_g2_exp:.6f} 毫秒")

    # 4. G1/G2 乘法
    print("\n4. 测试在 G1/G2 上的乘法操作...")
    g1_e2 = group.random(G1)
    g2_e2 = group.random(G1)
    g1_mul_t = []; g2_mul_t = []
    for i in range(test_count):
        start = time.perf_counter()
        g1_element = g1_element * g1_e2
        end = time.perf_counter()
        g1_mul_t.append((end - start) * 1000)
        start = time.perf_counter()
        g2_element = g2_element * g2_e2
        end = time.perf_counter()
        g2_mul_t.append((end - start) * 1000)
    avg_g1_mul = statistics.mean(g1_mul_t)
    avg_g2_mul = statistics.mean(g2_mul_t)
    print(f"   G1 乘法平均: {avg_g1_mul:.6f} 毫秒")
    print(f"   G2 乘法平均: {avg_g2_mul:.6f} 毫秒")

    # 5. GT 指数与乘法
    print("\n5. GT 群操作分析...")
    gt_exp_t = []
    for i in range(test_count):
        start = time.perf_counter()
        gt_element = gt_element ** exponent
        end = time.perf_counter()
        gt_exp_t.append((end - start) * 1000)
    avg_gt_exp = statistics.mean(gt_exp_t)
    print(f"   GT 指数平均: {avg_gt_exp:.6f} 毫秒")

    gt_element2 = group.pair_prod(group.random(G1), group.random(G2))
    gt_mul_t = []
    for i in range(test_count):
        start = time.perf_counter()
        gt_element = gt_element * gt_element2
        end = time.perf_counter()
        gt_mul_t.append((end - start) * 1000)
    avg_gt_mul = statistics.mean(gt_mul_t)
    print(f"   GT 乘法平均: {avg_gt_mul:.6f} 毫秒")

    # 6. 哈希到群
    print("\n6. 哈希到群时间...")
    test_data = b"test"
    hash_zr_t = []
    for i in range(test_count):
        start = time.perf_counter()
        group.hash(test_data, ZR)
        end = time.perf_counter()
        hash_zr_t.append((end - start) * 1000)
    print(f"   哈希到 ZR 平均: {statistics.mean(hash_zr_t):.6f} 毫秒")

    hash_g1_t = []
    for i in range(test_count):
        start = time.perf_counter()
        group.hash(test_data, G1)
        end = time.perf_counter()
        hash_g1_t.append((end - start) * 1000)
    print(f"   哈希到 G1 平均: {statistics.mean(hash_g1_t):.6f} 毫秒")

    # 7. 配对乘积
    print("\n7. 配对乘积操作...")
    g1_list = [group.random(G1) for _ in range(5)]
    g2_list = g1_list
    pp_t = []
    for i in range(test_count):
        start = time.perf_counter()
        group.pair_prod(g1_list, g2_list)
        end = time.perf_counter()
        pp_t.append((end - start) * 1000)
    avg_pp = statistics.mean(pp_t)
    print(f"   配对乘积(5对)平均: {avg_pp:.6f} 毫秒")

    # 8. 报告
    print("\n" + "=" * 80)
    print("双线性配对性能摘要")
    print("=" * 80)
    print(f"  配对时间:        {avg_pair:.6f} ms")
    print(f"  G1 指数:         {avg_g1_exp:.6f} ms")
    print(f"  G2 指数:         {avg_g2_exp:.6f} ms")
    print(f"  G1 乘法:         {avg_g1_mul:.6f} ms")
    print(f"  G2 乘法:         {avg_g2_mul:.6f} ms")
    print(f"  GT 指数:         {avg_gt_exp:.6f} ms")
    print(f"  GT 乘法:         {avg_gt_mul:.6f} ms")
    print(f"  哈希到 ZR:       {statistics.mean(hash_zr_t):.6f} ms")
    print(f"  哈希到 G1:       {statistics.mean(hash_g1_t):.6f} ms")
    print(f"  配对乘积(5):     {avg_pp:.6f} ms")
    group_order_bits = int(math.log2(int(str(group.order()))))
    print(f"\n安全分析:")
    print(f"  对称安全级别:    ~80 位 (SS512)")
    print(f"  群阶位长:        {group_order_bits} 位")
    print(f"  ZR 元素大小:     {len(zr_serial)} 字节")
    print(f"  G1 元素大小:     {len(g1_serial)} 字节")
    print(f"  GT 元素大小:     {len(gt_serial)} 字节")


# ========================= 对称加密基准（增加解密） =========================
def benchmark_symmetric():
    if not CRYPTOGRAPHY_AVAILABLE:
        print("跳过对称加密基准：cryptography 库不可用。")
        return

    print("\n" + "=" * 80)
    print("对称加密基准（含解密）")
    print("=" * 80)

    message = os.urandom(1024)          # 1 KB 明文
    aad = b"benchmark data"

    algorithms = {
        "AES-128-GCM": (AESGCM(key := os.urandom(16)), key),
        "AES-256-GCM": (AESGCM(key := os.urandom(32)), key),
        "ChaCha20-Poly1305": (ChaCha20Poly1305(key := os.urandom(32)), key),
    }

    for name, (cipher, key) in algorithms.items():
        # 准备固定的 nonce 和密文用于解密测试
        nonce = os.urandom(12)
        ct = cipher.encrypt(nonce, message, aad)

        # 加密时间
        enc_times = []
        for _ in range(2000):
            start = time.perf_counter()
            # 每次用新 nonce，确保独立性
            _ = cipher.encrypt(os.urandom(12), message, aad)
            end = time.perf_counter()
            enc_times.append((end - start) * 1000)
        avg_enc = statistics.mean(enc_times)

        # 解密时间（使用固定的 ct 和 nonce）
        dec_times = []
        for _ in range(2000):
            start = time.perf_counter()
            _ = cipher.decrypt(nonce, ct, aad)
            end = time.perf_counter()
            dec_times.append((end - start) * 1000)
        avg_dec = statistics.mean(dec_times)

        print(f"\n{name}:")
        print(f"  密钥长度: {len(key)} 字节 ({len(key) * 8} 位)")
        print(f"  对称安全级别: {len(key) * 8} 位")
        print(f"  明文大小: {len(message)} 字节")
        print(f"  密文大小: {len(ct)} 字节 (含认证标签)")
        print(f"  平均加密耗时: {avg_enc:.6f} 毫秒")
        print(f"  平均解密耗时: {avg_dec:.6f} 毫秒")
        print(f"  加密/解密 时间比: {avg_enc/avg_dec:.3f}x" if avg_dec != 0 else "  加密/解密 时间比: N/A")


# ========================= 公钥加密基准（增加解密） =========================
def benchmark_asymmetric():
    if not CRYPTOGRAPHY_AVAILABLE:
        print("跳过公钥加密基准：cryptography 库不可用。")
        return

    print("\n" + "=" * 80)
    print("公钥加密基准（含解密）")
    print("=" * 80)

    message = os.urandom(32)

    # ---------- RSA-OAEP ----------
    for key_size in (2048, 4096):
        private_key = _generate_rsa_key(key_size)
        public_key = private_key.public_key()

        # 生成一个固定密文用于解密测试
        ct = public_key.encrypt(
            message,
            OAEP(mgf=MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )

        # 加密时间
        enc_times = []
        for _ in range(500):
            start = time.perf_counter()
            _ = public_key.encrypt(
                message,
                OAEP(mgf=MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            end = time.perf_counter()
            enc_times.append((end - start) * 1000)
        avg_enc = statistics.mean(enc_times)

        # 解密时间
        dec_times = []
        for _ in range(500):
            start = time.perf_counter()
            _ = private_key.decrypt(
                ct,
                OAEP(mgf=MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
            )
            end = time.perf_counter()
            dec_times.append((end - start) * 1000)
        avg_dec = statistics.mean(dec_times)

        # 安全级别参考 NIST SP 800-57
        if key_size == 2048:
            sec_level = "~112 位"
        elif key_size == 4096:
            sec_level = "~140 位"
        else:
            sec_level = f"~{key_size//2} 位 (近似)"
        print(f"\nRSA-{key_size} OAEP:")
        print(f"  安全级别: {sec_level}")
        print(f"  明文大小: {len(message)} 字节")
        print(f"  密文大小: {len(ct)} 字节")
        print(f"  平均加密耗时: {avg_enc:.6f} 毫秒")
        print(f"  平均解密耗时: {avg_dec:.6f} 毫秒")
        print(f"  加密/解密 时间比: {avg_enc/avg_dec:.3f}x" if avg_dec != 0 else "  加密/解密 时间比: N/A")

    # ---------- ECIES (secp256r1) ----------
    curve = ec.SECP256R1()
    private_key = _generate_ec_key(curve)
    public_key = private_key.public_key()

    # 生成一个固定的 ECIES 密文用于解密测试
    ephemeral_key = _generate_ec_key(curve)
    shared = ephemeral_key.exchange(ec.ECDH(), public_key)
    derived_key = _derive_hkdf(shared, length=16, salt=None, info=b"ecies")
    cipher = AESGCM(derived_key)
    nonce = os.urandom(12)
    ephemeral_pub_bytes = ephemeral_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )
    ct = ephemeral_pub_bytes + cipher.encrypt(nonce, message, None) + nonce

    # 加密时间
    enc_times = []
    for _ in range(1000):
        start = time.perf_counter()
        eph = _generate_ec_key(curve)
        sh = eph.exchange(ec.ECDH(), public_key)
        dk = _derive_hkdf(sh, length=16, salt=None, info=b"ecies")
        ciph = AESGCM(dk)
        nc = os.urandom(12)
        eph_pub = eph.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        _ = eph_pub + ciph.encrypt(nc, message, None) + nc
        end = time.perf_counter()
        enc_times.append((end - start) * 1000)
    avg_enc = statistics.mean(enc_times)

    # 解密时间：解析固定的 ct
    dec_times = []
    # 预解析 ct 中的临时公钥、密文、nonce（64字节临时公钥？实际上未压缩点是65字节）
    # 密文格式: 临时公钥(65) + 密文(32+16=48) + nonce(12) = 125 字节
    recv_eph_pub = ct[:65]
    recv_ct_part = ct[65:-12]
    recv_nonce = ct[-12:]

    for _ in range(1000):
        start = time.perf_counter()
        # 加载临时公钥
        loaded_eph = ec.EllipticCurvePublicKey.from_encoded_point(curve, recv_eph_pub)
        # 计算共享密钥
        sh = private_key.exchange(ec.ECDH(), loaded_eph)
        dk = _derive_hkdf(sh, length=16, salt=None, info=b"ecies")
        ciph = AESGCM(dk)
        _ = ciph.decrypt(recv_nonce, recv_ct_part, None)
        end = time.perf_counter()
        dec_times.append((end - start) * 1000)
    avg_dec = statistics.mean(dec_times)

    print(f"\nECIES (secp256r1):")
    print(f"  曲线: secp256r1 (256 位)")
    print(f"  安全级别: ~128 位")
    print(f"  明文大小: {len(message)} 字节")
    print(f"  密文大小: {len(ct)} 字节 (公钥点 + 密文 + nonce)")
    print(f"  平均加密耗时: {avg_enc:.6f} 毫秒")
    print(f"  平均解密耗时: {avg_dec:.6f} 毫秒")
    print(f"  加密/解密 时间比: {avg_enc/avg_dec:.3f}x" if avg_dec != 0 else "  加密/解密 时间比: N/A")


# ========================= 主程序 =========================
if __name__ == "__main__":
    print("密码学性能基准测试开始...\n")
    benchmark_pairing_operations()
    benchmark_symmetric()
    benchmark_asymmetric()
    print("\n所有基准测试完成。")
