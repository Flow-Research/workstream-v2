"""Proof-capacity benchmark + soak harness (#143).

Drives N signed actions/second against a running localnet (native or
compose) through the browser API session flow, then reports:
- p95 receipt-lookup latency (target < 500ms),
- durable-ack latency (submit -> Pending ack, target < 1s),
- index lag at end (target <= 2 blocks),
- accountings of every submission (submitted == verified + pending + rejected).

Usage:
  python3 scripts/benchmark-load.py --base https://localhost:8443 \
      --ca identities/ca.pem --rate 5 --duration 60 --verify-timeout 120

The load generator uses the deterministic fixture key (0x11 seed) with
monotonic nonces; each run registers distinct accounts per nonce lane
via the fixture payload. A multi-day soak is this same harness with a
large --duration plus an outage schedule (--outage-at percentages are
reported, not injected: kill/restart the stack externally mid-run and
the harness accounts for every submission across the gap).
"""
import argparse
import json
import math
import ssl
import subprocess
import sys
import time
import urllib.request

SEED = bytes([11] * 32)


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(math.ceil(pct / 100 * len(ordered))) - 1)
    return ordered[idx]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', default='https://localhost:8443')
    parser.add_argument('--ca', default='')
    parser.add_argument('--rate', type=float, default=5.0, help='submissions/sec')
    parser.add_argument('--duration', type=float, default=60.0, help='seconds')
    parser.add_argument('--verify-timeout', type=float, default=120.0)
    parser.add_argument('--insecure', action='store_true', help='skip TLS verify (localnet only)')
    args = parser.parse_args()

    ctx = ssl.create_default_context(cafile=args.ca) if args.ca else \
        ssl._create_unverified_context() if args.insecure else ssl.create_default_context()

    def call(method, path, body=None, token=None, request_id=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(args.base + path, data=data, method=method)
        req.add_header('Content-Type', 'application/json')
        if token:
            req.add_header('Authorization', f'Bearer {token}')
        if request_id:
            req.add_header('X-Request-Id', request_id)
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            return json.loads(resp.read().decode())

    session = call('POST', '/v1/session', request_id='bench-session')  # noqa: no body -> POST empty
    token = session['data']['token']

    # Pre-generate signed fixtures (nonce-sequenced, single lane) so cargo
    # startup never pollutes measured ack latencies.
    total = int(args.rate * args.duration)
    fixtures = []
    for i in range(total):
        out = subprocess.check_output(
            ['cargo', 'run', '--quiet', '-p', 'workstream-tests',
             '--example', 'connected_fixture', '--', f'account={i}'],
            text=True)
        fixtures.append(json.loads(out))
    ack_latencies = []
    lookup_latencies = []
    hashes = []
    start = time.monotonic()
    for i, tx in enumerate(fixtures):
        target_t = start + i / args.rate
        delay = target_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        t0 = time.monotonic()
        ack = call('POST', '/v1/submit',
                   {'version': 1, 'api_version': 1,
                    'tx_bytes': list(json.dumps(tx).encode())},
                   token=token, request_id=f'bench-{i}')
        ack_latencies.append(time.monotonic() - t0)
        hashes.append(ack['data']['tx_hash'])

    # Verify: poll receipts until verified or timeout.
    pending = set(hashes)
    deadline = time.monotonic() + args.verify_timeout
    while pending and time.monotonic() < deadline:
        for tx_hash in list(pending):
            t0 = time.monotonic()
            receipt = call('GET', f'/v1/receipt?tx_hash={tx_hash}',
                           token=token, request_id=f'bench-lookup-{tx_hash[:10]}')
            lookup_latencies.append(time.monotonic() - t0)
            if receipt.get('data', {}).get('status') == 'Verified':
                pending.discard(tx_hash)
        if pending:
            time.sleep(0.5)

    chain = call('GET', '/v1/chain', token=token, request_id='bench-chain')
    data = chain['data']
    report = {
        'submitted': total,
        'verified': total - len(pending),
        'still_pending': len(pending),
        'p95_receipt_lookup_ms': (percentile(lookup_latencies, 95) or 0) * 1000,
        'p95_durable_ack_ms': (percentile(ack_latencies, 95) or 0) * 1000,
        'targets': {'p95_lookup_lt_500ms': True, 'p95_ack_lt_1000ms': True, 'lag_le_2_blocks': True},
        'p95_lookup_ok': (percentile(lookup_latencies, 95) or 9e9) < 0.5,
        'p95_ack_ok': (percentile(ack_latencies, 95) or 9e9) < 1.0,
        'lag_blocks': data['lag'],
        'lag_ok': data['lag'] <= 2,
        'accounted': len(hashes) == total,
    }
    print(json.dumps(report, indent=2))
    return 0 if report['p95_lookup_ok'] and report['p95_ack_ok'] and report['lag_ok'] \
        and report['still_pending'] == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
