# SecureLens AI v4.0.0

## Complete deployment and release engineering upgrade

- Added a multi-stage frontend container build and a minimal Nginx runtime image.
- Added a non-root backend container with a persistent `/data` location and healthcheck.
- Added Docker Compose orchestration with backend readiness dependency, persistent SQLite volume, restart policies, dropped Linux capabilities, and no-new-privileges settings.
- Added Nginx same-origin `/api` reverse proxying, upload size allowance, SPA fallback, static asset caching, and baseline browser security headers.
- Added `/api/health/ready` database readiness probe and `/api/version` release metadata endpoint.
- Validates `FRONTEND_ORIGIN` and exposes Gemini model configuration through typed settings.
- Added GitHub Actions quality workflow for Python compilation, backend tests, frontend dependency installation, and production build.
- Updated backend API and frontend release metadata to v4.0.0.
- Removed local database, pytest cache, bytecode, and local environment files from the distributable archive.

## Verification

- Backend regression suite: 68 passed.
- Python compilation: passed.
- Frontend production build: not verified in this authoring environment because npm dependency installation timed out.
- Docker image build/runtime: not verified because Docker is not available in this environment.

## Upgrade notes

- Existing local users should preserve `backend/.env` and `backend/securelens.db`.
- Docker deployments use the persistent `securelens_data` volume. Back up this volume before replacing containers.
- Rotate any Gemini API key that appeared in a screenshot, chat, source file, or example environment file.
- Never expose the backend directly to the public internet; use HTTPS termination, network restrictions, and a managed secrets store.
- Uploaded source is analysed and never executed. Scanner findings, AI explanations, estimated scores, and CI policy results require human validation.
