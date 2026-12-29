# Bitwarden Secrets Manager

This experimental provider reads secrets by UUID with the [Bitwarden Go SDK](https://github.com/bitwarden/sdk-go/tree/v2.1.0).
Swarm mounts the whole value, including JSON, spaces and newlines. The
Docker secret name can differ from the Bitwarden key.

## Build the plugin

The default build leaves out Bitwarden because the SDK [requires CGO](https://github.com/bitwarden/sdk-go/blob/v2.1.0/INSTRUCTIONS.md).
Check the [SDK license](https://github.com/bitwarden/sdk-go/blob/v2.1.0/LICENSE.txt#L45-L68)
before using or redistributing the Bitwarden build.

On each Linux Swarm manager, run this from the root of a clean checkout
with Docker BuildKit. It creates a disabled local plugin.

```sh
BITWARDEN=true bash scripts/build-plugin.sh ses-build:bitwarden swarm-external-secrets:bitwarden
```

To build just the image, run `docker build --build-arg BITWARDEN=true -t ses-build:bitwarden .`.
To build the binary locally, run `CGO_ENABLED=1 go build -tags bitwarden .`
with Go 1.25+ and a C compiler.

## Prepare each manager

Give the [machine account](https://bitwarden.com/help/machine-accounts/)
**Can read** access only to the projects your services need. Anyone who can
deploy stacks with this driver can request any secret the account can read.

Keep the token separate from the shared plugin logs.

```sh
sudo mkdir -p /run/swarm-external-secrets
sudo install -d -m 0700 /run/ses-bitwarden
```

Store the [access token](https://bitwarden.com/help/access-tokens/) on one line
in `/run/ses-bitwarden/token` with mode `0600`. Recreate the directories and
token at boot. Keep the token out of labels, environment variables and command
arguments.

## Configure the plugin

Mount only the token directory at `/run/host`. The read-only mount is named
`spire-agent-socket`, but you don't need SPIRE. Use the path inside the
plugin for `BITWARDEN_ACCESS_TOKEN_FILE`.

```sh
docker plugin set swarm-external-secrets:bitwarden \
  SECRETS_PROVIDER=bitwarden \
  spire-agent-socket.source=/run/ses-bitwarden \
  BITWARDEN_ACCESS_TOKEN_FILE=/run/host/token \
  ENABLE_ROTATION=false \
  ENABLE_MONITORING=false
```

For the [EU region](https://bitwarden.com/help/server-geographies/) or a
self-hosted server, set both URLs with `docker plugin set` before enabling
the plugin. Use only trusted HTTPS endpoints. The identity server handles login.

| Deployment | `BITWARDEN_API_URL` | `BITWARDEN_IDENTITY_URL` |
| --- | --- | --- |
| US cloud (default) | `https://api.bitwarden.com` | `https://identity.bitwarden.com` |
| EU cloud | `https://api.bitwarden.eu` | `https://identity.bitwarden.eu` |
| Self-hosted example | `https://bw.example.org/api` | `https://bw.example.org/identity` |

The SDK verifies server certificates. If you use a private CA, add its public
root certificate to the plugin's CA bundle at build time.

```sh
docker plugin enable swarm-external-secrets:bitwarden
```

## Deploy a stack

Save this as `stack.yml`. Set `bitwarden_secret_id` to the nonzero,
hyphenated UUID of a secret the machine account can read.

```yaml
version: "3.8"
services:
  app:
    image: busybox:1.37
    command: ["sleep", "3600"]
    secrets:
      - db_password
secrets:
  db_password:
    driver: swarm-external-secrets:bitwarden
    labels:
      bitwarden_secret_id: "a977304e-7bce-412f-8e91-a50b308c1390"
      secret_reuse: "false"
```

Run `docker stack deploy -c stack.yml demo`. The app gets the secret at
`/run/secrets/db_password`. Name lookups, field selection, writes and
automatic rotation aren't supported.

With `secret_reuse: "false"`, new tasks fetch the latest value. Running
tasks keep their copy until you replace them with
`docker service update --force demo_app`.

## Lookups and token changes

At startup the plugin checks the URLs and token file. Each lookup reopens
the file and logs in with a fresh SDK client without saving session state.
To change tokens, replace the file atomically in the same directory.

Check the token, region and CA bundle for login errors, or the UUID and
project permissions for read errors. The plugin hides SDK error details
and never returns a stale value on failure.

Secrets must be 1 to 511,999 bytes. The 30-second timeout includes waiting
for one of four lookup slots. A native call holds its slot until it returns,
even after a timeout.

## Tests

The reader tests run without the SDK. The second command also checks the
native adapter and TLS verification.

```sh
CGO_ENABLED=0 go test -run Bitwarden .
CGO_ENABLED=1 go test -race -tags bitwarden -run Bitwarden ./...
```

On a disposable Linux single-manager Swarm with Go and OpenSSL, run
`bash scripts/tests/smoke-test-bitwarden.sh`. It uses local HTTPS endpoints,
synthetic credentials and encrypted fixtures to check the mounted bytes,
token replacement and task rejection after a denied read.
