import pathlib, subprocess, sys, tempfile, time, socket

exe = str(pathlib.Path(sys.argv[1]).resolve())
script = pathlib.Path(__file__).resolve().parents[1] / "scripts/generate-certs.py"


def ports():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        return str(a.getsockname()[1]), str(b.getsockname()[1])


with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    good = root / "good"
    bad = root / "bad"
    for d in [good, bad]:
        subprocess.run(
            [sys.executable, str(script), str(d)], check=True, capture_output=True
        )

    def run_case(client_ca, client_creds, expected):
        a, b = ports()

        def args(role, local, peer, ca, creds):
            return [
                exe,
                role,
                "probe",
                "127.0.0.1",
                local,
                "127.0.0.1",
                peer,
                str(ca / "ca.pem"),
                str(creds / (role + ".pem")),
                str(creds / (role + ".key")),
                "unused",
            ]

        with subprocess.Popen(
            args("server", a, b, good, good),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        ) as server:
            try:
                time.sleep(0.3)
                client = subprocess.run(
                    args("client", b, a, client_ca, client_creds),
                    capture_output=True,
                    text=True,
                    timeout=25,
                )
                if expected:
                    output = server.communicate(timeout=8)[0]
                    assert (
                        client.returncode == 0
                        and server.returncode == 0
                        and "PROBE OK" in client.stdout
                        and "PROBE OK" in output
                    ), (client.stdout, client.stderr, output)
                else:
                    assert client.returncode != 0 and "PROBE OK" not in client.stdout, (
                        client.stdout,
                        client.stderr,
                    )
                    output = server.communicate(timeout=23)[0]
                    assert server.returncode != 0 and "PROBE OK" not in output, output
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()

    run_case(good, good, True)
    run_case(bad, bad, False)
    run_case(good, bad, False)
    print("Authenticated exchange and untrusted CA rejection passed")
