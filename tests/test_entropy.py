from scanner.static_analysis.entropy import shannon_entropy


def test_zero_entropy():
    assert shannon_entropy(b"\x00" * 1000) == 0.0


def test_max_entropy():
    assert abs(shannon_entropy(bytes(range(256))) - 8.0) < 1e-9


def test_empty():
    assert shannon_entropy(b"") == 0.0
