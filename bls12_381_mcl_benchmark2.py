import sys
import platform
import csv
import statistics
import time

import pymcl


# ============================================================
# 实验参数
# ============================================================

WARMUP = 100
ROUNDS = 30
BATCH_SIZE = 100

CSV_FILE = "mcl_bls12_381_experiment_results.csv"

# 固定消息用于 Hash-to-Group benchmark
# 使用固定消息可以避免把随机消息生成时间混入 H_G1 / H_G2 的测量结果。
HASH_MESSAGE = (
    b"BLS12-381 hash-to-group benchmark message"
)


# ============================================================
# Benchmark
# ============================================================

def benchmark(
    func,
    warmup=WARMUP,
    rounds=ROUNDS,
    batch_size=BATCH_SIZE
):
    """
    使用 batch benchmark 降低 Python timer/function-call overhead。

    每一轮执行 batch_size 次操作：

        total_time / batch_size

    得到单次 operation 时间。
    """

    # --------------------------------------------------------
    # Warmup
    # --------------------------------------------------------
    for _ in range(warmup):
        for _ in range(batch_size):
            func()

    # --------------------------------------------------------
    # 正式测试
    # --------------------------------------------------------
    per_operation_times = []

    for _ in range(rounds):

        start = time.perf_counter_ns()

        for _ in range(batch_size):
            func()

        end = time.perf_counter_ns()

        total_seconds = (
            end - start
        ) / 1_000_000_000

        per_operation_seconds = (
            total_seconds / batch_size
        )

        per_operation_times.append(
            per_operation_seconds
        )

    return per_operation_times


# ============================================================
# Statistics
# ============================================================

def calculate_statistics(times):
    """
    times 单位：
        seconds / operation

    返回单位：
        ms / operation
    """

    times_ms = [
        t * 1000
        for t in times
    ]

    return {
        "average_ms":
            statistics.mean(times_ms),

        "median_ms":
            statistics.median(times_ms),

        "stdev_ms":
            (
                statistics.stdev(times_ms)
                if len(times_ms) > 1
                else 0.0
            ),

        "min_ms":
            min(times_ms),

        "max_ms":
            max(times_ms),
    }


def print_statistics(name, stats):

    print()
    print(name)
    print("-" * 70)

    print(
        "平均时间 : {:.6f} ms".format(
            stats["average_ms"]
        )
    )

    print(
        "中位数   : {:.6f} ms".format(
            stats["median_ms"]
        )
    )

    print(
        "标准差   : {:.6f} ms".format(
            stats["stdev_ms"]
        )
    )

    print(
        "最小值   : {:.6f} ms".format(
            stats["min_ms"]
        )
    )

    print(
        "最大值   : {:.6f} ms".format(
            stats["max_ms"]
        )
    )


# ============================================================
# CSV statistics helper
# ============================================================

def append_statistics_rows(
    rows,
    prefix,
    stats
):

    rows.extend([
        [
            f"{prefix} average (ms)",
            stats["average_ms"]
        ],
        [
            f"{prefix} median (ms)",
            stats["median_ms"]
        ],
        [
            f"{prefix} stdev (ms)",
            stats["stdev_ms"]
        ],
        [
            f"{prefix} min (ms)",
            stats["min_ms"]
        ],
        [
            f"{prefix} max (ms)",
            stats["max_ms"]
        ],
    ])


# ============================================================
# Main
# ============================================================

def main():

    print("=" * 80)
    print(
        "MCL / PyMCL BLS12-381 Performance Experiment"
    )
    print("=" * 80)

    # ========================================================
    # 1. 环境信息
    # ========================================================

    print()
    print("实验环境")
    print("-" * 70)

    print(
        "Python       :",
        sys.version.replace("\n", " ")
    )

    print(
        "Python path  :",
        sys.executable
    )

    print(
        "PyMCL        :",
        pymcl.__version__
    )

    print(
        "Platform     :",
        platform.platform()
    )

    print(
        "Processor    :",
        platform.processor()
    )

    print(
        "Machine      :",
        platform.machine()
    )

    print()
    print("实验参数")
    print("-" * 70)

    print(
        "Warmup       :",
        WARMUP
    )

    print(
        "Rounds       :",
        ROUNDS
    )

    print(
        "Batch size   :",
        BATCH_SIZE
    )

    print(
        "Timed calls  :",
        ROUNDS * BATCH_SIZE
    )

    print(
        "Warmup calls :",
        WARMUP * BATCH_SIZE
    )

    print(
        "Group order  :",
        pymcl.r
    )

    print(
        "Order bits   :",
        pymcl.r.bit_length()
    )

    print(
        "Hash message length :",
        len(HASH_MESSAGE),
        "bytes"
    )

    # ========================================================
    # 2. 创建群元素
    # ========================================================

    print()
    print("=" * 80)
    print("初始化 BLS12-381 群元素")
    print("=" * 80)

    g1 = pymcl.g1
    g2 = pymcl.g2

    print(
        "G1 generator : OK"
    )

    print(
        "G2 generator : OK"
    )

    # ========================================================
    # 3. 生成指数
    # ========================================================

    exponent = pymcl.Fr.random()

    print()
    print("指数参数")
    print("-" * 70)

    print(
        "exponent =",
        exponent
    )

    # ========================================================
    # 4. 计算 GT
    # ========================================================

    print()
    print("=" * 80)
    print("计算 pairing")
    print("=" * 80)

    gt = pymcl.pairing(
        g1,
        g2
    )

    print(
        "GT element : OK"
    )

    # ========================================================
    # 5. Hash-to-Group 初始化
    # ========================================================

    print()
    print("=" * 80)
    print("初始化 Hash-to-Group")
    print("=" * 80)

    hash_g1 = pymcl.G1.hash(
        HASH_MESSAGE
    )

    hash_g2 = pymcl.G2.hash(
        HASH_MESSAGE
    )

    print(
        "Hash-to-G1 : OK"
    )

    print(
        "Hash-to-G2 : OK"
    )

    # ========================================================
    # 6. 构造测试对象
    # ========================================================

    # G1 point doubling
    g1_double = (
        g1 + g1
    )

    # G2 point doubling
    g2_double = (
        g2 + g2
    )

    # G1 scalar multiplication
    g1_exp = (
        g1 * exponent
    )

    # G2 scalar multiplication
    g2_exp = (
        g2 * exponent
    )

    # GT multiplication
    gt_mul = (
        gt * gt
    )

    # GT exponentiation
    gt_exp = (
        gt ** exponent
    )

    print()
    print("=" * 80)
    print("测试对象初始化完成")
    print("=" * 80)

    print(
        "G1 doubling       : OK"
    )

    print(
        "G2 doubling       : OK"
    )

    print(
        "G1 scalar mul     : OK"
    )

    print(
        "G2 scalar mul     : OK"
    )

    print(
        "GT multiplication : OK"
    )

    print(
        "GT exponentiation : OK"
    )

    print(
        "Hash-to-G1        : OK"
    )

    print(
        "Hash-to-G2        : OK"
    )

    # ========================================================
    # 7. 正确性验证
    # ========================================================

    print()
    print("=" * 80)
    print("正确性验证")
    print("=" * 80)

    # --------------------------------------------------------
    # G1 addition
    # --------------------------------------------------------

    g1_double_check = (
        g1 + g1
    )

    assert (
        g1_double_check
        == g1_double
    )

    print(
        "G1 addition/doubling        : OK"
    )

    # --------------------------------------------------------
    # G1 scalar multiplication by 2
    # --------------------------------------------------------

    two = pymcl.Fr("2")

    assert (
        g1 * two
        == g1 + g1
    )

    print(
        "G1 scalar multiplication    : OK"
    )

    # --------------------------------------------------------
    # G2 addition
    # --------------------------------------------------------

    g2_double_check = (
        g2 + g2
    )

    assert (
        g2_double_check
        == g2_double
    )

    print(
        "G2 addition/doubling        : OK"
    )

    # --------------------------------------------------------
    # G2 scalar multiplication by 2
    # --------------------------------------------------------

    assert (
        g2 * two
        == g2 + g2
    )

    print(
        "G2 scalar multiplication    : OK"
    )

    # --------------------------------------------------------
    # GT multiplication
    # --------------------------------------------------------

    assert (
        gt * gt
        == gt_mul
    )

    print(
        "GT multiplication           : OK"
    )

    # --------------------------------------------------------
    # GT exponentiation
    # --------------------------------------------------------

    assert (
        gt ** two
        == gt * gt
    )

    print(
        "GT exponentiation           : OK"
    )

    # --------------------------------------------------------
    # Hash-to-G1 correctness
    #
    # 相同消息应产生相同群元素
    # --------------------------------------------------------

    hash_g1_check = pymcl.G1.hash(
        HASH_MESSAGE
    )

    assert (
        hash_g1_check
        == hash_g1
    )

    assert (
        not hash_g1.isZero()
    )

    print(
        "Hash-to-G1 deterministic    : OK"
    )

    # --------------------------------------------------------
    # Hash-to-G2 correctness
    # --------------------------------------------------------

    hash_g2_check = pymcl.G2.hash(
        HASH_MESSAGE
    )

    assert (
        hash_g2_check
        == hash_g2
    )

    assert (
        not hash_g2.isZero()
    )

    print(
        "Hash-to-G2 deterministic    : OK"
    )

    # --------------------------------------------------------
    # Pairing bilinearity
    #
    # e(g1^x, g2^y)
    # =
    # e(g1,g2)^(xy)
    # --------------------------------------------------------

    x = pymcl.Fr.random()
    y = pymcl.Fr.random()

    left = pymcl.pairing(
        g1 * x,
        g2 * y
    )

    right = (
        pymcl.pairing(
            g1,
            g2
        )
        ** (x * y)
    )

    assert (
        left == right
    )

    print(
        "Pairing bilinearity         : OK"
    )

    # --------------------------------------------------------
    # 验证 hash 后的群元素可以参与 pairing
    # --------------------------------------------------------

    hash_pairing = pymcl.pairing(
        hash_g1,
        hash_g2
    )

    assert (
        not hash_pairing.isZero()
    )

    print(
        "Hash-to-group pairing       : OK"
    )

    # ========================================================
    # 8. Element Size
    # ========================================================

    print()
    print("=" * 80)
    print("群元素大小")
    print("=" * 80)

    g1_bytes = (
        g1.serialize()
    )

    g2_bytes = (
        g2.serialize()
    )

    gt_bytes = (
        gt.serialize()
    )

    g1_size = len(
        g1_bytes
    )

    g2_size = len(
        g2_bytes
    )

    gt_size = len(
        gt_bytes
    )

    print(
        "G1 serialized size :",
        g1_size,
        "bytes"
    )

    print(
        "G2 serialized size :",
        g2_size,
        "bytes"
    )

    print(
        "GT serialized size :",
        gt_size,
        "bytes"
    )

    # --------------------------------------------------------
    # serialization / deserialization correctness
    # --------------------------------------------------------

    g1_restored = (
        pymcl.G1.deserialize(
            g1_bytes
        )
    )

    g2_restored = (
        pymcl.G2.deserialize(
            g2_bytes
        )
    )

    gt_restored = (
        pymcl.GT.deserialize(
            gt_bytes
        )
    )

    assert (
        g1_restored
        == g1
    )

    assert (
        g2_restored
        == g2
    )

    assert (
        gt_restored
        == gt
    )

    print()

    print(
        "G1 serialization correctness : OK"
    )

    print(
        "G2 serialization correctness : OK"
    )

    print(
        "GT serialization correctness : OK"
    )

    # ========================================================
    # 9. Benchmark
    # ========================================================

    print()
    print("=" * 80)
    print("开始性能测试")
    print("=" * 80)

    # --------------------------------------------------------
    # 1. G1 point doubling
    # --------------------------------------------------------

    print()
    print(
        "[1/9] G1 point doubling"
    )

    g1_double_times = benchmark(
        lambda: g1 + g1
    )

    g1_double_stats = (
        calculate_statistics(
            g1_double_times
        )
    )

    print_statistics(
        "G1 point doubling",
        g1_double_stats
    )

    # --------------------------------------------------------
    # 2. G1 scalar multiplication
    # --------------------------------------------------------

    print()
    print(
        "[2/9] G1 scalar multiplication"
    )

    g1_exp_times = benchmark(
        lambda: g1 * exponent
    )

    g1_exp_stats = (
        calculate_statistics(
            g1_exp_times
        )
    )

    print_statistics(
        "G1 scalar multiplication",
        g1_exp_stats
    )

    # --------------------------------------------------------
    # 3. Hash-to-G1
    # --------------------------------------------------------

    print()
    print(
        "[3/9] Hash-to-G1"
    )

    g1_hash_times = benchmark(
        lambda: pymcl.G1.hash(
            HASH_MESSAGE
        )
    )

    g1_hash_stats = (
        calculate_statistics(
            g1_hash_times
        )
    )

    print_statistics(
        "Hash-to-G1",
        g1_hash_stats
    )

    # --------------------------------------------------------
    # 4. G2 point doubling
    # --------------------------------------------------------

    print()
    print(
        "[4/9] G2 point doubling"
    )

    g2_double_times = benchmark(
        lambda: g2 + g2
    )

    g2_double_stats = (
        calculate_statistics(
            g2_double_times
        )
    )

    print_statistics(
        "G2 point doubling",
        g2_double_stats
    )

    # --------------------------------------------------------
    # 5. G2 scalar multiplication
    # --------------------------------------------------------

    print()
    print(
        "[5/9] G2 scalar multiplication"
    )

    g2_exp_times = benchmark(
        lambda: g2 * exponent
    )

    g2_exp_stats = (
        calculate_statistics(
            g2_exp_times
        )
    )

    print_statistics(
        "G2 scalar multiplication",
        g2_exp_stats
    )

    # --------------------------------------------------------
    # 6. Hash-to-G2
    # --------------------------------------------------------

    print()
    print(
        "[6/9] Hash-to-G2"
    )

    g2_hash_times = benchmark(
        lambda: pymcl.G2.hash(
            HASH_MESSAGE
        )
    )

    g2_hash_stats = (
        calculate_statistics(
            g2_hash_times
        )
    )

    print_statistics(
        "Hash-to-G2",
        g2_hash_stats
    )

    # --------------------------------------------------------
    # 7. GT multiplication
    # --------------------------------------------------------

    print()
    print(
        "[7/9] GT multiplication"
    )

    gt_mul_times = benchmark(
        lambda: gt * gt
    )

    gt_mul_stats = (
        calculate_statistics(
            gt_mul_times
        )
    )

    print_statistics(
        "GT multiplication",
        gt_mul_stats
    )

    # --------------------------------------------------------
    # 8. GT exponentiation
    # --------------------------------------------------------

    print()
    print(
        "[8/9] GT exponentiation"
    )

    gt_exp_times = benchmark(
        lambda: gt ** exponent
    )

    gt_exp_stats = (
        calculate_statistics(
            gt_exp_times
        )
    )

    print_statistics(
        "GT exponentiation",
        gt_exp_stats
    )

    # --------------------------------------------------------
    # 9. Pairing
    # --------------------------------------------------------

    print()
    print(
        "[9/9] Pairing"
    )

    pairing_times = benchmark(
        lambda: pymcl.pairing(
            g1,
            g2
        )
    )

    pairing_stats = (
        calculate_statistics(
            pairing_times
        )
    )

    print_statistics(
        "Pairing operation",
        pairing_stats
    )

    # ========================================================
    # 10. 最终结果
    # ========================================================

    print()
    print("=" * 80)
    print("论文实验最终数据")
    print("=" * 80)

    print()
    print(
        "【Group Operation】"
    )

    print(
        "G1 point doubling        : "
        "{:.6f} ms".format(
            g1_double_stats[
                "average_ms"
            ]
        )
    )

    print(
        "G1 scalar multiplication : "
        "{:.6f} ms".format(
            g1_exp_stats[
                "average_ms"
            ]
        )
    )

    print(
        "Hash-to-G1               : "
        "{:.6f} ms".format(
            g1_hash_stats[
                "average_ms"
            ]
        )
    )

    print(
        "G2 point doubling        : "
        "{:.6f} ms".format(
            g2_double_stats[
                "average_ms"
            ]
        )
    )

    print(
        "G2 scalar multiplication : "
        "{:.6f} ms".format(
            g2_exp_stats[
                "average_ms"
            ]
        )
    )

    print(
        "Hash-to-G2               : "
        "{:.6f} ms".format(
            g2_hash_stats[
                "average_ms"
            ]
        )
    )

    print(
        "GT multiplication        : "
        "{:.6f} ms".format(
            gt_mul_stats[
                "average_ms"
            ]
        )
    )

    print(
        "GT exponentiation        : "
        "{:.6f} ms".format(
            gt_exp_stats[
                "average_ms"
            ]
        )
    )

    print()
    print(
        "【Pairing】"
    )

    print(
        "Pairing operation        : "
        "{:.6f} ms".format(
            pairing_stats[
                "average_ms"
            ]
        )
    )

    print()
    print(
        "【Hash-to-Group】"
    )

    print(
        "H_G1                     : "
        "{:.6f} ms".format(
            g1_hash_stats[
                "average_ms"
            ]
        )
    )

    print(
        "H_G2                     : "
        "{:.6f} ms".format(
            g2_hash_stats[
                "average_ms"
            ]
        )
    )

    print()
    print(
        "【Element Size】"
    )

    print(
        "G1 serialized size       : "
        "{} bytes".format(
            g1_size
        )
    )

    print(
        "G2 serialized size       : "
        "{} bytes".format(
            g2_size
        )
    )

    print(
        "GT serialized size       : "
        "{} bytes".format(
            gt_size
        )
    )

    # ========================================================
    # 11. 保存 CSV
    # ========================================================

    print()
    print("=" * 80)
    print("保存实验结果")
    print("=" * 80)

    rows = [

        # ----------------------------------------------------
        # Environment
        # ----------------------------------------------------

        [
            "Parameter",
            "Value"
        ],

        [
            "Curve",
            "BLS12-381"
        ],

        [
            "Python version",
            sys.version.replace(
                "\n",
                " "
            )
        ],

        [
            "Python executable",
            sys.executable
        ],

        [
            "PyMCL version",
            pymcl.__version__
        ],

        [
            "Platform",
            platform.platform()
        ],

        [
            "Processor",
            platform.processor()
        ],

        [
            "Machine",
            platform.machine()
        ],

        [
            "Warmup",
            WARMUP
        ],

        [
            "Rounds",
            ROUNDS
        ],

        [
            "Batch size",
            BATCH_SIZE
        ],

        [
            "Timed calls",
            ROUNDS * BATCH_SIZE
        ],

        [
            "Warmup calls",
            WARMUP * BATCH_SIZE
        ],

        [
            "Curve order",
            pymcl.r
        ],

        [
            "Curve order bit length",
            pymcl.r.bit_length()
        ],

        [
            "Hash message",
            HASH_MESSAGE.decode(
                "utf-8"
            )
        ],

        [
            "Hash message length (bytes)",
            len(HASH_MESSAGE)
        ],
    ]

    # --------------------------------------------------------
    # G1 statistics
    # --------------------------------------------------------

    append_statistics_rows(
        rows,
        "G1 point doubling",
        g1_double_stats
    )

    append_statistics_rows(
        rows,
        "G1 scalar multiplication",
        g1_exp_stats
    )

    append_statistics_rows(
        rows,
        "Hash-to-G1",
        g1_hash_stats
    )

    # --------------------------------------------------------
    # G2 statistics
    # --------------------------------------------------------

    append_statistics_rows(
        rows,
        "G2 point doubling",
        g2_double_stats
    )

    append_statistics_rows(
        rows,
        "G2 scalar multiplication",
        g2_exp_stats
    )

    append_statistics_rows(
        rows,
        "Hash-to-G2",
        g2_hash_stats
    )

    # --------------------------------------------------------
    # GT statistics
    # --------------------------------------------------------

    append_statistics_rows(
        rows,
        "GT multiplication",
        gt_mul_stats
    )

    append_statistics_rows(
        rows,
        "GT exponentiation",
        gt_exp_stats
    )

    # --------------------------------------------------------
    # Pairing statistics
    # --------------------------------------------------------

    append_statistics_rows(
        rows,
        "Pairing",
        pairing_stats
    )

    # --------------------------------------------------------
    # Element Size
    # --------------------------------------------------------

    rows.extend([
        [
            "G1 serialized size (bytes)",
            g1_size
        ],
        [
            "G2 serialized size (bytes)",
            g2_size
        ],
        [
            "GT serialized size (bytes)",
            gt_size
        ],
    ])

    # --------------------------------------------------------
    # Save
    # --------------------------------------------------------

    with open(
        CSV_FILE,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as f:

        writer = csv.writer(f)

        for row in rows:
            writer.writerow(row)

    print(
        "实验结果已经保存到:"
    )

    print(
        CSV_FILE
    )

    print()
    print("=" * 80)
    print("实验完成")
    print("=" * 80)


# ============================================================
# Entry
# ============================================================

if __name__ == "__main__":
    main()