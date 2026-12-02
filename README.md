# Storage

The app stores its encryption key, encrypted study note, borrowing records, and
notifications in `STUDY_PULSE_STORAGE_DIR` when that environment variable is set.
Otherwise, local runs use the app directory. On Vercel, the default is a
writable temporary directory because the deployed application directory is
read-only.

Vercel temporary storage is not durable and may not be shared between function
instances. Use a persistent external storage service for data that must survive
deployments or be shared across instances.