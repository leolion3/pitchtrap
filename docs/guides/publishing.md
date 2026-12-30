# Publishing & Release Guide

PitchTrap ships with automated GitHub Actions workflows for **CI verification** (`.github/workflows/ci.yml`), **PyPI Trusted Publishing** (`.github/workflows/publish.yml`), and **GitHub Pages MkDocs deployment** (`.github/workflows/docs.yml`).

---

## 1. Publish Directly to PyPI from GitHub (Zero API Tokens)

PyPI supports **Trusted Publishing (OIDC)** — GitHub proves its identity directly to PyPI with short-lived OIDC tokens, so you never have to create or rotate a `PYPI_API_TOKEN` secret.

### One-Time Setup

1. Create your GitHub repository (`leolion3/pitchtrap`) and push `main`.
2. In GitHub: **Settings → Environments → New environment** → create an environment named **`pypi`**.
3. Log in to [pypi.org](https://pypi.org/manage/account/publishing/) → **Your Account → Publishing → Add a new pending publisher**:
   - **PyPI Project Name:** `pitchtrap`
   - **Owner:** `leolion3`
   - **Repository name:** `pitchtrap`
   - **Workflow name:** `publish.yml`
   - **Environment name:** `pypi`

### Cut a Release (Triggers Automated Build + PyPI + GitHub Release)

1. Bump `version` in `pyproject.toml` and `src/pitchtrap/__init__.py`.
2. Commit and push a version tag:

```bash
git tag v0.1.0
git push origin main --tags
```

GitHub Actions automatically:
1. Runs the full test suite (`pytest -v`).
2. Builds the wheel (`.whl`) and source distribution (`.tar.gz`) via `python -m build` and validates them with `twine check dist/*`.
3. Publishes to **PyPI** via OIDC (`pypa/gh-action-pypi-publish@release/v1`).
4. Creates a **GitHub Release** with auto-generated release notes and attached `.whl`/`.tar.gz` artifacts.

---

## 2. Publish Documentation to GitHub Pages

### One-Time Setup

1. In GitHub: **Settings → Pages → Build and deployment → Source** → select **GitHub Actions**.
2. Push to `main` (or run **Actions → Deploy Docs → Run workflow**).
3. Your MkDocs Material site goes live automatically at `https://pitchtrap.com` (via `docs/CNAME`).

### Custom Domain (`pitchtrap.com`) DNS Setup

`docs/CNAME` is already configured for `pitchtrap.com`. Point your apex domain DNS to GitHub Pages:

- **A records** (`@`): `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
- **CNAME record** (`www`): `leolion3.github.io`
- Enable **Enforce HTTPS** in GitHub Repo → **Settings → Pages**.

---

## 3. Deploy the Serverless Live Demo (`demo.pitchtrap.com`) on Cloudflare Workers

The `cloudflare-demo/` directory contains a zero-dependency **Cloudflare Worker** preconfigured for `demo.pitchtrap.com` (`cloudflare-demo/wrangler.toml`).

### Zero-Token Setup via Cloudflare Dashboard (Recommended)

1. In the **Cloudflare Dashboard → Workers & Pages → Create → Import a repository**, select **`leolion3/pitchtrap`**.
2. Set **Root directory** to `cloudflare-demo` and **Deploy command** to `npx wrangler deploy`.
3. Cloudflare automatically provisions HTTPS for `demo.pitchtrap.com` (via `routes` in `wrangler.toml`) and redeploys on every push to `main`.
4. *(Optional)* To persist canary attribution and counters globally across Cloudflare edge PoPs, create a KV namespace (`npx wrangler kv namespace create PITCHTRAP_KV`) and bind it as `PITCHTRAP_KV` in Worker settings.

---

## 4. Local Manual Build & Inspection

```bash
# Verify package bundle locally
pip install build twine
python -m build
twine check dist/*

# Preview MkDocs site locally with hot-reload
pip install -e ".[docs]"
mkdocs serve
```
