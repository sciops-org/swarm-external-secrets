### Swarm External Secrets
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sciops-org/swarm-external-secrets/badge)](https://scorecard.dev/viewer/?uri=github.com/sciops-org/swarm-external-secrets) ![Discord](https://img.shields.io/discord/1476983394977054740?logo=discord&color=blue) [![Join our Discord](https://img.shields.io/badge/Discord-Join%20Server-5865F2?logo=discord&logoColor=white)](https://discord.gg/4NYdBu7bZy) [![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/sciops-org/swarm-external-secrets)

---


A Docker Swarm secrets plugin that integrates with HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, OpenBao, OCI Vault, Infisical, Doppler, and Bitwarden Secrets Manager.

### 🚀 Updates

#### 🎓 Google Summer of Code 2026
swarm-external-secrets is participating in Google Summer of Code 2026 incubated under the  organization [OpenScienceLabs](http://opensciencelabs.org/)!

For more information, check out [GSoC Contribution Guidelines](./CONTRIBUTING.md#google-summer-of-code-2026)

---

### Architecture 

![Architecture](https://raw.githubusercontent.com/sciops-org/swarm-external-secrets/refs/heads/main/docs/architecture.png)


## Documentation

Please refer to the [docs](https://sciops-org.github.io/swarm-external-secrets/) for more information. JWT login and Vault/OpenBao client-token renewal are in `docs/jwt.md`.

The [Vault webhook guide](https://sciops-org.github.io/swarm-external-secrets/webhooks/)
covers listener setup, signed requests, retries, and CI smoke-test coverage.
Webhook mode requires a separate event sender; the current SHA-256 validator
has a known compatibility gap with HCP's SHA-512 signatures.

## Features

- **Multi-Provider Support**: HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, OpenBao, OCI Vault, Infisical, Doppler, Bitwarden Secrets Manager
- **Multiple Auth Methods**: Support for various authentication methods per provider
- **Automatic Secret Rotation**: Monitor providers for changes and automatically update Docker secrets and services
- **Base64 Secret Decoding (HashiCorp Vault & OpenBao)**: Decode base64-encoded secrets (e.g. binary JKS/PKCS12 keystores) before delivery via `base64_decode: "true"` for HashiCorp Vault and OpenBao
- **Real-time Monitoring**: Web dashboard with system metrics, health status, and performance tracking
- **Flexible Path Mapping**: Customize secret paths and field extraction per provider
- **Production Ready**: Includes proper error handling, logging, cleanup, and monitoring
- **Backward Compatible**: Existing Vault configurations continue to work unchanged

## Choose a provider

Set `SECRETS_PROVIDER` while the plugin is disabled. Pick one provider per instance.

```bash
# HashiCorp Vault (default)
docker plugin set swarm-external-secrets:latest SECRETS_PROVIDER="vault"

# AWS Secrets Manager  
docker plugin set swarm-external-secrets:latest SECRETS_PROVIDER="aws"

# Azure Key Vault
docker plugin set swarm-external-secrets:latest SECRETS_PROVIDER="azure"

# OpenBao
docker plugin set swarm-external-secrets:latest SECRETS_PROVIDER="openbao"

# OCI Vault
docker plugin set swarm-external-secrets:latest SECRETS_PROVIDER="oci"

# Doppler
docker plugin set swarm-external-secrets:latest SECRETS_PROVIDER="doppler"

# Infisical
docker plugin set swarm-external-secrets:latest SECRETS_PROVIDER="infisical"
```

The [multi-provider guide](https://sciops-org.github.io/swarm-external-secrets/multi-provider/)
shows how to run Vault and OpenBao side by side.


## New: Real-time Monitoring

Access the monitoring dashboard at `http://localhost:8080` (configurable port):

- **System Metrics**: Memory usage, goroutine count, GC statistics
- **Secret Rotation**: Success/failure rates, error tracking
- **Health Status**: Overall system health and provider connectivity
- **Performance Tracking**: Response times, ticker health, uptime

### Monitor Configuration
```bash
docker plugin set swarm-external-secrets:latest \
    ENABLE_MONITORING="true" \
    MONITORING_PORT="8080"
```

## Installation

For [Bitwarden](#bitwarden-secrets-manager), mount the token directory before enabling the plugin.

1. Build the plugin locally.

    ```bash
    DOCKER_USERNAME= ./scripts/build.sh
    ```

2. Configure and enable the plugin. This example uses Vault.

    ```bash
    sudo mkdir -p /run/swarm-external-secrets
    docker plugin set swarm-external-secrets:latest \
        VAULT_ADDR="https://your-vault-server:8200" \
        VAULT_AUTH_METHOD="token" \
        VAULT_TOKEN="your-vault-token" \
        LOG_LEVEL="4" \
        ENABLE_ROTATION="true"
    docker plugin enable swarm-external-secrets:latest
    ```

3. Use in docker-compose.yml:

   **HashiCorp Vault:**
   ```yaml
   secrets:
     mysql_password:
       driver: swarm-external-secrets:latest
       labels:
         vault_path: "database/mysql"
         vault_field: "password"
   ```

   **AWS Secrets Manager:**
   ```yaml
   secrets:
     api_key:
       driver: swarm-external-secrets:latest
       labels:
         aws_secret_name: "prod/api/key"
         aws_field: "api_key"
   ```

   **Azure Key Vault:**
   ```yaml
   secrets:
     database_connection:
       driver: swarm-external-secrets:latest
       labels:
         azure_secret_name: "database-connection-string"
   ```

   **OpenBao:**
   ```yaml
   secrets:
     app_secret:
       driver: swarm-external-secrets:latest
       labels:
         openbao_path: "app/config"
         openbao_field: "secret_key"
   ```

   **OCI Vault:**
   ```yaml
   secrets:
     db_password:
       driver: swarm-external-secrets:latest
       labels:
         oci_secret_name: "my-database-password"
         oci_field: "password"
   ```

   **Decoding Base64 Secrets with HashiCorp Vault / OpenBao (e.g., Binary Files / Keystores):**

   *HashiCorp Vault:*
   ```yaml
   secrets:
     kafka_client_keystore:
       driver: swarm-external-secrets:latest
       labels:
         vault_path: "secrets"
         vault_field: "KAFKA_CLIENT_KEYSTORE"
         base64_decode: "true"
   ```

   *OpenBao:*
   ```yaml
   secrets:
     kafka_client_keystore:
       driver: swarm-external-secrets:latest
       labels:
         openbao_path: "secrets"
         openbao_field: "KAFKA_CLIENT_KEYSTORE"
         base64_decode: "true"
   ```


4. Optional: enable plugin log sidecar (for `docker compose logs` visibility):

   On Linux, the default plugin log path is `/run/swarm-external-secrets/plugin.log`.
   macOS and Windows filesystems do not support this `/run/**` path by default, so
   create a writable log directory on the host and point `PLUGIN_LOG_PATH` at it.

   ```bash
   sudo mkdir -p /run/swarm-external-secrets
   sudo touch /run/swarm-external-secrets/plugin.log
   docker compose -f docker-compose.yml -f docker-compose.logs.yml up -d
   docker compose -f docker-compose.yml -f docker-compose.logs.yml logs -f secrets-logger
   ```

   Example for macOS or Windows Docker Desktop:

   ```bash
   mkdir -p ./logs
   touch ./logs/plugin.log
   docker plugin set swarm-external-secrets:latest \
     PLUGIN_LOG_PATH="$PWD/logs/plugin.log"
   ```

## Supported Providers

| Provider | Status | Authentication | Rotation |
|----------|--------|---------------|----------|
| HashiCorp Vault | ✅ Stable | Token, AppRole, JWT | ✅ |
| AWS Secrets Manager | ✅ Stable | IAM, Access Keys, SPIFFE/OIDC | ✅ |
| Azure Key Vault | ✅ Stable | Service Principal, Access Token | ✅ |
| OpenBao | ✅ Stable | Token, AppRole, JWT | ✅ |
| OCI Vault | 🚧 Beta | API Key, Instance Principal | ✅ |
| Doppler | 🚧 Beta | Service Token, CLI Token | ✅ |
| Infisical | ✅ Stable | Universal Auth, Access Token | ✅ |
| Bitwarden Secrets Manager | 🚧 Experimental | Machine account token file | No |
| GCP Secret Manager | 🚧 Placeholder | - | - |

## Quick Start Examples

### HashiCorp Vault
```bash
docker plugin set swarm-external-secrets:latest \
    SECRETS_PROVIDER="vault" \
    VAULT_ADDR="https://vault.example.com:8200" \
    VAULT_TOKEN="hvs.example-token"
```

### AWS Secrets Manager
```bash
docker plugin set swarm-external-secrets:latest \
    SECRETS_PROVIDER="aws" \
    AWS_REGION="us-west-2" \
    AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE" \
    AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
```

For secretless AWS authentication with a node-level SPIRE Agent, see the
[SPIFFE/OIDC guide](https://github.com/sciops-org/swarm-external-secrets/blob/main/docs/aws-spiffe.md).

### Azure Key Vault
```bash
docker plugin set swarm-external-secrets:latest \
    SECRETS_PROVIDER="azure" \
    AZURE_VAULT_URL="https://myvault.vault.azure.net/" \
    AZURE_TENANT_ID="12345678-1234-1234-1234-123456789012"
```

### OCI Vault
```bash
# Base64-encode your PEM private key
OCI_KEY=$(base64 < ~/.oci/oci_api_key.pem | tr -d '\n')

docker plugin set swarm-external-secrets:latest \
    SECRETS_PROVIDER="oci" \
    OCI_AUTH_METHOD="api_key" \
    OCI_REGION="us-ashburn-1" \
    OCI_TENANCY_OCID="ocid1.tenancy.oc1..example" \
    OCI_USER_OCID="ocid1.user.oc1..example" \
    OCI_FINGERPRINT="aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99" \
    OCI_PRIVATE_KEY="${OCI_KEY}" \
    OCI_VAULT_OCID="ocid1.vault.oc1..example"
```

### Doppler

Configure an installed, disabled plugin with a service token scoped to your Doppler project and config:

```bash
docker plugin set swarm-external-secrets:latest \
    SECRETS_PROVIDER="doppler" \
    DOPPLER_TOKEN="dp.st.example" \
    ENABLE_ROTATION="true" \
    ROTATION_INTERVAL="30s"
```

Reference a Doppler key in your stack's secrets:

```yaml
secrets:
  api_key:
    driver: swarm-external-secrets:latest
    labels:
      doppler_secret_name: "API_KEY"
```

See the [Doppler guide](https://sciops-org.github.io/swarm-external-secrets/doppler/)
for a complete stack example, CLI-token settings, signed webhooks, and smoke tests
that run without a Doppler account.

### Bitwarden Secrets Manager

See [`docs/bitwarden.md`](https://sciops-org.github.io/swarm-external-secrets/bitwarden/)
for the Go SDK license and how to store the machine account token in
`/run/ses-bitwarden/token`. On each Linux Swarm manager, build from the repo
root and mount the token directory read-only.

```sh
bash scripts/build-plugin.sh ses-build:bitwarden swarm-external-secrets:bitwarden
docker plugin set swarm-external-secrets:bitwarden \
  SECRETS_PROVIDER=bitwarden \
  spire-agent-socket.source=/run/ses-bitwarden \
  BITWARDEN_ACCESS_TOKEN_FILE=/run/host/token \
  ENABLE_ROTATION=false \
  ENABLE_MONITORING=false
```

For EU or self-hosted Bitwarden, set `BITWARDEN_API_URL` and
`BITWARDEN_IDENTITY_URL` to trusted HTTPS endpoints first. Then run
`docker plugin enable swarm-external-secrets:bitwarden`.

Set `bitwarden_secret_id` to the secret's UUID to mount the whole value.
There's no automatic rotation. With `secret_reuse: "false"`, new tasks
fetch the latest value.

### License

[BSD-3-Clause license](https://github.com/sciops-org/swarm-external-secrets/blob/main/LICENSE)

## Explore the Repository

If you want to explore the repository or read more, check out [Ask DeepWiki](https://deepwiki.com/sciops-org/swarm-external-secrets).
