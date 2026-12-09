import pathlib, subprocess, sys, os

out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "certs").resolve()
out.mkdir(mode=0o700, parents=True, exist_ok=False)
os.umask(0o077)


def run(*args):
    subprocess.run(["openssl", *args], cwd=out, check=True)


run(
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:P-256",
    "-nodes",
    "-keyout",
    "ca.key",
    "-out",
    "ca.pem",
    "-days",
    "365",
    "-subj",
    "/CN=SecureTunnel laboratory CA",
    "-addext",
    "basicConstraints=critical,CA:TRUE",
    "-addext",
    "keyUsage=critical,keyCertSign,cRLSign",
)
for role in ["server", "client"]:
    name = role + ".securetunnel.test"
    run(
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        role + ".key",
        "-out",
        role + ".csr",
        "-subj",
        "/CN=" + name,
    )
    ext = out / (role + ".ext")
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="
        + ("serverAuth" if role == "server" else "clientAuth")
        + "\nsubjectAltName=DNS:"
        + name
        + "\n"
    )
    run(
        "x509",
        "-req",
        "-in",
        role + ".csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-out",
        role + ".pem",
        "-days",
        "30",
        "-extfile",
        ext.name,
    )
print("Generated private lab credentials:", out)
