import argparse
import statistics
import time

import requests


def measure(url, rounds):
    session = requests.Session()
    for _ in range(5):
        session.get(url, timeout=10)
    samples = []
    for _ in range(rounds):
        started = time.perf_counter()
        session.get(url, timeout=10)
        samples.append((time.perf_counter() - started) * 1000)
    samples.sort()
    return {
        "median_ms": round(statistics.median(samples), 2),
        "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 2),
        "min_ms": round(samples[0], 2),
        "max_ms": round(samples[-1], 2),
    }


def throughput(url, seconds):
    session = requests.Session()
    started = time.perf_counter()
    count = 0
    while time.perf_counter() - started < seconds:
        session.get(url, timeout=10)
        count += 1
    elapsed = time.perf_counter() - started
    return round(count / elapsed, 1)


def main():
    parser = argparse.ArgumentParser(description="Compare direct upstream latency with the same request through the monitor.")
    parser.add_argument("--direct", default="http://127.0.0.1:9000/")
    parser.add_argument("--proxied", default="http://127.0.0.1:8080/")
    parser.add_argument("--rounds", type=int, default=300)
    parser.add_argument("--seconds", type=int, default=10)
    args = parser.parse_args()

    direct = measure(args.direct, args.rounds)
    proxied = measure(args.proxied, args.rounds)
    print("direct  ", direct)
    print("proxied ", proxied)
    print("added median latency: %.2f ms" % (proxied["median_ms"] - direct["median_ms"]))
    print("throughput direct  %.1f req/s" % throughput(args.direct, args.seconds))
    print("throughput proxied %.1f req/s" % throughput(args.proxied, args.seconds))


if __name__ == "__main__":
    main()
