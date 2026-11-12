# API

The API code lives in `packages/kyberlift/api` so it ships with the Python package.

```bash
make api                      # migrates ./kyberlift.db and serves on http://127.0.0.1:8000
open http://127.0.0.1:8000/api/docs
```

Settings are environment variables (see `.env.example`). The OpenAPI document is also exported
to `docs/api/openapi.json`. Migrations are in `infrastructure/migrations` (`kyberlift db upgrade`).
