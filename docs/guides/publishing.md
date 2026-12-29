# Publishing & Release Guide

PitchTrap ships with automated GitHub Actions workflows for **CI verification** (`.github/workflows/ci.yml`), **PyPI Trusted Publishing** (`.github/workflows/publish.yml`), and **GitHub Pages MkDocs deployment** (`.github/workflows/docs.yml`).

---

## 1. Publish Directly to PyPI from GitHub (Zero API Tokens)

PyPI supports **Trusted Publishing (OIDC)** — GitHub proves its identity directly to PyPI with short-lived OIDC tokens, so you never have to create or rotate a `PYPI_API_TOKEN` secret.

### One-Time Setup

1. Create your GitHub repository (e.g. `IsraTech-Software/pitchtrap`) and push `main`.
2. In GitHub: **Settings → Environments → New environment** → create an environment named **`pypi`**.
3. Log in to [pypi.org](https://pypi.org/manage/account/publishing/) → **Your Account → Publishing → Add a new pending publisher**:
   - **PyPI Project Name:** `pitchtrap` *(or your final package name)*
   - **Owner:** `IsraTech-Software` *(your GitHub org/username)*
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
3. Your MkDocs Material site goes live automatically at `https://<org>.github.io/<repo>/`.

### Optional Custom Domain (e.g. `pitchtrap.com` or `docs.pitchtrap.com`)

1. Add a file `docs/CNAME` containing your domain (`pitchtrap.com`).
2. Point your DNS (`CNAME` record to `<org>.github.io` or Cloudflare proxied `A` records for apex domain) and enable **Enforce HTTPS** in GitHub Pages settings.
3. Update `site_url` in `mkdocs.yml` to match your custom domain.

---

## 3. Local Manual Build & Inspection

```bash
# Verify package bundle locally
pip install build twine
python -m build
twine check dist/*

# Preview MkDocs site locally with hot-reload
pip install -e ".[docs]"
mkdocs serve
```
