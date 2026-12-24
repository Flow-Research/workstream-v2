"""Run the connected stack natively, without Docker.

Starts an ephemeral socket-only PostgreSQL cluster, generates dev service
identities, builds and runs prover + sequencer (writer) + node with the
browser API enabled, optionally seeds one signed action, and stays in the
foreground until Ctrl+C. Nothing is reused across runs unless --keep is
given; the runtime directory defaults to a short /tmp path because Unix
socket paths are limited to ~103 bytes (macOS initdb also needs an explicit
--locale=C, applied below).

Usage: python3 scripts/localnet-native.py [--api-port 8443] [--dir PATH]
       [--no-seed] [--keep]
"""
import argparse
import contextlib
import glob
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request


def postgres_bin():
    env = os.environ.get('WORKSTREAM_PG_BIN')
    if env and all((Path(env) / tool).exists() for tool in ('initdb', 'pg_ctl', 'psql')):
        return Path(env)
    patterns = ('/usr/lib/postgresql/*/bin', '/usr/local/opt/postgresql@*/bin',
                '/opt/homebrew/opt/postgresql@*/bin')
    for pattern in patterns:
        for candidate in sorted(glob.glob(pattern)):
            if all((Path(candidate) / tool).exists() for tool in ('initdb', 'pg_ctl', 'psql')):
                return Path(candidate)
    raise RuntimeError(
        'PostgreSQL 16 server binaries (initdb/pg_ctl/psql) not found; '
        'install postgresql@16 (macOS: brew install postgresql@16)')


def start_postgres(directory, cleanup):
    """Ephemeral socket-only cluster; no TCP listener, short socket path."""
    bindir = postgres_bin()
    data = directory / 'pgdata'
    sock = directory / 'pgsocket'
    data.mkdir(mode=0o700)
    sock.mkdir(mode=0o700)
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    # --locale=C: required on macOS, where the default locale makes initdb fail.
    subprocess.run([bindir / 'initdb', '-D', str(data), '-A', 'trust',
                    '-U', 'postgres', '--locale=C', '--no-instructions'],
                   check=True, capture_output=True)
    options = f"-k {sock} -c listen_addresses='' -p {port}"
    log = (directory / 'postgres.log').open('wb')
    cleanup.callback(log.close)
    subprocess.run([bindir / 'pg_ctl', '-D', str(data), '-o', options,
                    '-w', '-t', '20', 'start'], check=True, stdout=log,
                   stderr=subprocess.STDOUT)
    cleanup.callback(lambda: subprocess.run(
        [bindir / 'pg_ctl', '-D', str(data), '-m', 'immediate', '-w', '-t', '20', 'stop'],
        stdout=log, stderr=subprocess.STDOUT))
    psql = [bindir / 'psql', '-h', str(sock), '-p', str(port), '-U', 'postgres',
            '-d', 'postgres', '-v', 'ON_ERROR_STOP=1']
    for role in ('worker', 'projection'):
        subprocess.run(psql + ['-c',
                               f'CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE'],
                       check=True, capture_output=True)
        db = 'proofjobs' if role == 'worker' else 'projections'
        subprocess.run(psql + ['-c', f'CREATE DATABASE {db}'], check=True, capture_output=True)
        run = psql + ['-d', db]
        subprocess.run(run + ['-c', f'GRANT CREATE, USAGE ON SCHEMA public TO {role}'],
                       check=True, capture_output=True)
    return sock, port


def wait(check, timeout=30, what='service'):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            value = check()
            if value:
                return value
        except (ConnectionRefusedError, FileNotFoundError, subprocess.CalledProcessError,
                ssl.SSLError, urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.1)
    raise TimeoutError(f'{what} did not become ready within {timeout}s')


def free_port():
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        return reserve.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api-port', type=int, default=8443,
                        help='browser API / explorer HTTPS port (default 8443)')
    parser.add_argument('--dir', type=Path, default=None,
                        help='runtime directory (default: short-lived /tmp/ws-XXXXXX; '
                             'keep the path short for Unix sockets)')
    parser.add_argument('--no-seed', action='store_true',
                        help='do not submit the signed fixture transaction')
    parser.add_argument('--keep', action='store_true',
                        help='keep the runtime directory after exit')
    args = parser.parse_args()

    if args.dir is not None:
        directory = args.dir
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        created = False
    else:
        directory = Path(tempfile.mkdtemp(prefix='ws-', dir='/tmp'))
        created = True

    binaries = None
    processes = []
    try:
        print(f'Runtime directory: {directory}', flush=True)
        print('Building sequencer, prover and node...', flush=True)
        subprocess.run(['cargo', 'build', '--quiet', '--bin', 'node',
                        '--bin', 'sequencer', '--bin', 'prover'], check=True)
        target = json.loads(subprocess.check_output(
            ['cargo', 'metadata', '--format-version', '1', '--no-deps']))['target_directory']
        binaries = Path(target) / 'debug'

        pki = directory / 'identities'
        subprocess.run(['bash', 'scripts/dev-service-identities.sh', str(pki)], check=True)

        env = {k: v for k, v in os.environ.items() if not k.startswith('WORKSTREAM_')}
        # Allow exact-origin CORS for the unpacked extension in E2E runs.
        env['WORKSTREAM_API_ORIGINS'] = os.environ.get('WORKSTREAM_API_ORIGINS', '')
        env['WORKSTREAM_RUNTIME_DIR'] = str(directory)
        data = directory / 'writer-data'
        data.mkdir(mode=0o700)
        env['WORKSTREAM_WRITER_DATA'] = str(data)
        rpc_port = free_port()
        env['WORKSTREAM_NODE_RPC_PORT'] = str(rpc_port)
        env['WORKSTREAM_API_PORT'] = str(args.api_port)
        env['WORKSTREAM_EXPLORER'] = '1'

        def rpc(method, params=None):
            with socket.create_connection(('127.0.0.1', rpc_port), timeout=3) as sock:
                sock.sendall(json.dumps(
                    dict(jsonrpc='2.0', id=1, method=method, params=params)).encode() + b'\n')
                return json.loads(sock.makefile('rb').readline())

        with contextlib.ExitStack() as cleanup:
            def stop_all():
                for child in reversed(processes):
                    if child.poll() is None:
                        child.terminate()
                for child in reversed(processes):
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        child.wait(timeout=10)
                    if child.poll() is None:
                        child.kill()
            cleanup.callback(stop_all)

            sock_dir, pg_port = start_postgres(directory, cleanup)
            env['WORKSTREAM_JOBS_SOCKET'] = str(sock_dir)
            env['WORKSTREAM_JOBS_PORT'] = str(pg_port)
            env['WORKSTREAM_PROJECTIONS_SOCKET'] = str(sock_dir)
            env['WORKSTREAM_PROJECTIONS_PORT'] = str(pg_port)

            def start(role):
                child_env = {'WORKSTREAM_IDENTITY_DIR': str(pki / role)}
                child = subprocess.Popen([binaries / role], env={**env, **child_env})
                processes.append(child)
                return child

            start('prover')
            start('sequencer')
            start('node')

            wait(lambda: rpc('workstream.node.verifiedTip')['result'], what='node RPC')
            ctx = ssl.create_default_context(cafile=str(pki / 'ca.pem'))
            url = f'https://localhost:{args.api_port}/explorer'
            wait(lambda: urllib.request.urlopen(url, context=ctx, timeout=3).status == 200,
                 what='browser API explorer')

            seeded = None
            if not args.no_seed:
                fixture = json.loads(subprocess.check_output(
                    ['cargo', 'run', '--quiet', '-p', 'workstream-tests',
                     '--example', 'connected_fixture']))
                ack = rpc('workstream.sequencer.submitTransaction',
                          dict(version=1, api_version=1,
                               tx_bytes=list(json.dumps(fixture).encode())))['result']
                tx_hash = ack['tx_hash']
                seeded = ('0x' + bytes(tx_hash).hex()) if isinstance(tx_hash, list) else tx_hash
                wait(lambda: (t if (t := rpc('workstream.node.verifiedTip')['result'])['height'] >= 1 else None),
                     timeout=60, what='seeded transaction verification')

            print('', flush=True)
            print(f'Explorer:  {url}', flush=True)
            print(f'Node RPC:  127.0.0.1:{rpc_port} (newline-delimited JSON-RPC)', flush=True)
            if seeded:
                print(f'Seeded tx: {seeded}', flush=True)
            print(f'Trust the dev CA once (details in {pki}/TRUST.md):', flush=True)
            print(f'  sudo security add-trusted-cert -d -r trustRoot '
                  f'-k /Library/Keychains/System.keychain "{pki}/ca.pem"', flush=True)
            print('Press Ctrl+C to stop all services.', flush=True)

            stopping = {'now': False}

            def on_signal(_signum, _frame):
                stopping['now'] = True

            signal.signal(signal.SIGINT, on_signal)
            signal.signal(signal.SIGTERM, on_signal)
            while not stopping['now']:
                for child in processes:
                    if child.poll() is not None:
                        raise RuntimeError(
                            f'service {child.args[0]} exited with {child.returncode}')
                time.sleep(0.5)
            print('Stopping localnet-native...', flush=True)
    finally:
        for child in reversed(processes):
            if child.poll() is None:
                child.terminate()
        if created and not args.keep and binaries is not None:
            shutil.rmtree(directory, ignore_errors=True)
        elif not args.keep and args.dir is not None:
            shutil.rmtree(directory, ignore_errors=True)
        elif args.keep:
            print(f'Kept runtime directory: {directory}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
