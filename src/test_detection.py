
from detection_engine import (
    classify_severity,
    analyze_syn_records
)


def create_records(ports, interval=0.1, start=1000):
    """Create sample SYN records for testing."""
    return [
        {
            "timestamp": start + (index * interval),
            "port": port
        }
        for index, port in enumerate(ports)
    ]


def run_detection_test(name, test_data, expected):
    """Run detection and compare actual severities with expected results."""

    alerts = analyze_syn_records(test_data)

    actual = sorted(alert["severity"] for alert in alerts)
    expected = sorted(expected)

    passed = actual == expected

    print(f"\n{name}")
    print(f"Expected : {expected}")
    print(f"Actual   : {actual}")
    print(f"Result   : {'PASS' if passed else 'FAIL'}")

    return passed


def run_severity_test(name, port_count, expected):
    """Test severity classification directly."""

    actual = classify_severity(port_count)
    passed = actual == expected

    print(f"\n{name}")
    print(f"Expected : {expected}")
    print(f"Actual   : {actual}")
    print(f"Result   : {'PASS' if passed else 'FAIL'}")

    return passed


def main():

    print("\n" + "=" * 55)
    print("          NETGUARD DETECTION TEST SUITE")
    print("=" * 55)

    results = []

    # Test 1: Normal traffic - fewer than 20 unique ports
    normal = create_records(range(1, 11))

    results.append(
        run_detection_test(
            "Normal traffic",
            {("192.168.1.10", "192.168.1.20"): normal},
            []
        )
    )

    # Test 2: Low severity - 20 unique ports
    low_scan = create_records(range(1, 21))

    results.append(
        run_detection_test(
            "Low severity port scan",
            {("192.168.1.10", "192.168.1.20"): low_scan},
            ["LOW"]
        )
    )

    # Test 3: Medium severity - 50 unique ports
    medium_scan = create_records(range(1, 51))

    results.append(
        run_detection_test(
            "Medium severity port scan",
            {("192.168.1.10", "192.168.1.20"): medium_scan},
            ["MEDIUM"]
        )
    )

    # Test 4: High severity - 100 unique ports
    high_scan = create_records(range(1, 101))

    results.append(
        run_detection_test(
            "High severity port scan",
            {("192.168.1.10", "192.168.1.20"): high_scan},
            ["HIGH"]
        )
    )

    # Test 5: Repeated SYN packets to the same port
    repeated_syn = create_records([80] * 100, interval=0.05)

    results.append(
        run_detection_test(
            "Repeated SYN packets",
            {("192.168.1.10", "192.168.1.20"): repeated_syn},
            []
        )
    )

    # Test 6: Slow scan spread over 30 seconds
    slow_scan = create_records(range(1, 31), interval=1.0)

    results.append(
        run_detection_test(
            "Slow port scan",
            {("192.168.1.10", "192.168.1.20"): slow_scan},
            []
        )
    )

    # Test 7: Exactly 20 unique ports across a 10-second window
    boundary_scan = create_records(
        range(1, 21),
        interval=10 / 19
    )

    results.append(
        run_detection_test(
            "10-second window boundary",
            {("192.168.1.10", "192.168.1.20"): boundary_scan},
            ["LOW"]
        )
    )

    # Test 8: Two independent source IPs
    source_one = create_records(range(1, 21))
    source_two = create_records(range(1, 51))

    multiple_sources = {
        ("192.168.1.10", "192.168.1.20"): source_one,
        ("192.168.1.30", "192.168.1.20"): source_two
    }

    results.append(
        run_detection_test(
            "Multiple source IP detection",
            multiple_sources,
            ["LOW", "MEDIUM"]
        )
    )

    # Test 9: Severity classification boundaries
    severity_cases = [
        ("Below LOW threshold", 19, None),
        ("LOW threshold", 20, "LOW"),
        ("MEDIUM threshold", 50, "MEDIUM"),
        ("HIGH threshold", 100, "HIGH")
    ]

    for name, port_count, expected in severity_cases:
        results.append(
            run_severity_test(name, port_count, expected)
        )

    # Final summary
    passed_count = sum(results)
    total_count = len(results)

    print("\n" + "=" * 55)
    print(f"Tests passed: {passed_count}/{total_count}")

    if passed_count == total_count:
        print("OVERALL RESULT: ALL TESTS PASSED")
    else:
        print("OVERALL RESULT: SOME TESTS FAILED")

    print("=" * 55)

    # Return a failure exit code if any test fails
    if passed_count != total_count:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
