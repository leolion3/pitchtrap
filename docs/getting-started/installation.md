# Installation

PitchTrap requires **Python 3.9+** and has **zero mandatory third-party dependencies** — the entire core engine (streaming gzip/ZIP64 bomb, drip tarpit, HMAC maze, canary vault, SQLite store, and ASGI/WSGI middlewares) runs on the Python standard library alone.

## Install from PyPI

=== "Core Library"

    ```bash
    pip install pitchtrap
    ```

=== "With FastAPI"

    ```bash
    pip install "pitchtrap[fastapi]"
    ```

=== "With Flask"

    ```bash
    pip install "pitchtrap[flask]"
    ```

=== "All Extras"

    ```bash
    pip install "pitchtrap[all]"
    ```

## Install from Source

```bash
git clone https://github.com/IsraTech-Software/pitchtrap.git
cd pitchtrap
pip install -e ".[all,dev]"
```

## Verify Your Installation

```python
import pitchtrap
print(pitchtrap.__version__)
```
