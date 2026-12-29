# Trap 3: Infinite Deterministic Maze & Decoy Files

> *"Folders inside folders, files that look real, every one pointing to more. The bot maps a website that doesn't exist."*

## Stateless Infinite Depth

Whenever a scanner hits common reconnaissance paths (`/_trap/`, `/wp-admin/`, `/phpmyadmin/`, `/backup/`, `/internal-admin/`, `/staging-config/`, etc.), PitchTrap hashes the normalized URL path with `HMAC-SHA256(secret_key, path)` to seed a deterministic PRNG.

That means:

- **Zero database storage** for an infinitely deep folder hierarchy.
- **100% consistent** — if a crawler revisits `/_trap/treasury-2026/k8s-secrets-prod/`, it sees the exact same subfolders, timestamps, and file sizes.
- **Interconnected traps** — every directory listing contains:
  - 4–8 enticing subdirectories (`postgres-dumps-2026/`, `trading-core-prod/`, `k8s-secrets-eu-central/`, …)
  - 3–6 realistic decoy secret files (`.env`, `.env.production`, `secrets.json`, `docker-compose.yml`, `aws_credentials`, `id_rsa`)
  - 1 archive lure (`database_full_dump.sql.gz`, `production_snapshot.zip`) that feeds straight into **Trap 1 (Zip Bomb)**
  - Hidden **Trap 5 (AI Agent Deterrent)** instructions

## Built-In Decoy Secret Files

Probing any of these paths (at the web root or anywhere inside the maze) returns a realistic, syntactically valid file laced with **Trap 4 Live Canary Credentials**:

| Path / Filename | Generated Format | Embedded Canaries |
|---|---|---|
| `/.env`, `/.env.production`, `/.env.backup` | Production dotenv + decoy backup URLs | API Key, JWT, Stripe Secret, AWS Key |
| `/.aws/credentials` | INI AWS CLI profile | AWS Access Key ID + API Token |
| `/.git/config` | Git remote with embedded CI deploy token | API Key |
| `/secrets.json`, `/actuator/env` | Structured production JSON config | API Key, JWT, Stripe Secret, AWS Key |
| `/docker-compose.yml`, `/config.yml` | Service environment YAML | API Key, JWT, Stripe Secret, AWS Key |
| `/wp-config.php` | WordPress PHP config | API Key, Stripe Secret, DB Password |
| `/credentials.csv` | Service account CSV export | API Key, JWT, Stripe Secret, AWS Key |
| `/id_rsa`, `/.ssh/id_rsa` | Synthetic OpenSSH PEM key | API Key embedded in key comment |

## Customizing Maze Prefixes & Brand

```python
config = PitchTrapConfig.balanced()
config.maze.decoy_brand_name = "Acme Internal Vault"
config.maze.prefixes += ("/corporate-intranet", "/legacy-erp")
config.maze.include_bomb_links = True
config.maze.embed_ai_deterrent = True
```
