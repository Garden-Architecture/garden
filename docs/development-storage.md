# Development storage

Build caches, downloaded Go modules and temporary test files can be kept on the same volume as the checkout. The wrapper is optional for other development commands and does not change system settings:

```sh
python3 scripts/with-dev-storage.py -- go test ./internal/auth
python3 scripts/with-dev-storage.py -- npm test --prefix components/registry
./scripts/verify.sh
```

The full verification script uses the wrapper automatically. The default is the ignored `.garden-dev-storage` directory at the repository root. To use another location, set `GARDEN_DEV_STORAGE` to an absolute path whose parent already exists before invoking the command. The directory and its children must be owned by the current user, must not be symbolic links, and must have no group or other permissions. The wrapper creates missing directories with owner-only access; it does not alter permissions on existing directories.

The wrapper sets `GOCACHE`, `GOMODCACHE`, `GOBIN`, `GOTMPDIR`, `TMPDIR`, `TMP`, `TEMP`, `npm_config_cache`, `XDG_CACHE_HOME` and `PYTHONPYCACHEPREFIX` for the child process. It adds its Go binary directory to the child `PATH`. Go modules may need to be downloaded into the new cache; an existing module cache is not moved. Node dependencies installed in `components/registry/node_modules` stay in the checkout, as before. Existing binaries and credentials are not copied.

These variables are development conveniences, not architectural requirements. A tool may ignore them, and container filesystems, Docker/Colima virtual machines and images, operating-system caches, and Garden databases and Materials have independent storage settings. This wrapper does not change or migrate any of those. Cached dependencies are not a backup of a Garden or its development context. The checkout and selected storage path must be available to the machine running the command; if the volume is absent, choose an available absolute path rather than silently falling back to another volume.
