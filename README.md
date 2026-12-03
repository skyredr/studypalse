# Storage

The app stores its encryption key, encrypted study note, borrowing records, and
notifications in `STUDY_PULSE_STORAGE_DIR` when that environment variable is set.
Otherwise, local runs use the app directory. On Vercel, the default is a
writable temporary directory because the deployed application directory is
read-only.

Vercel temporary storage is not durable and may not be shared between function
instances. Use a persistent external storage service for data that must survive
deployments or be shared across instances.

## Django deployment settings

Set `DJANGO_SECRET_KEY` to a stable, private random value in the deployment
environment. The app generates an ephemeral key when this variable is omitted,
which can invalidate signed sessions between deployments or serverless
instances. Set `DJANGO_ALLOWED_HOSTS` to a comma-separated list if the app uses
hosts beyond localhost and `*.vercel.app`. `DJANGO_DEBUG` is off by default;
only enable it for local development.

On Vercel, HTTPS redirects, secure cookies, and one-year HSTS are enabled by
default. HSTS subdomain inclusion and browser preload are intentionally not
enabled. `DJANGO_SECURE_SSL_REDIRECT` and `DJANGO_SECURE_HSTS_SECONDS` can
override the redirect and HSTS duration where deployment requirements differ.