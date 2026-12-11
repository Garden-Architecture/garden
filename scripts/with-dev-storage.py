#!/usr/bin/env python3
"""Run a development command with caches and temporary files on chosen storage."""
import os
from pathlib import Path
import stat
import sys


def private_directory(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f'development storage must be an owner-only directory: {path}')


def main():
    args = sys.argv[1:]
    if args and args[0] == '--': args = args[1:]
    if not args:
        raise ValueError('supply a command to run')
    repo = Path(__file__).resolve().parent.parent
    root = Path(os.environ.get('GARDEN_DEV_STORAGE', str(repo / '.garden-dev-storage'))).expanduser()
    if not root.is_absolute(): raise ValueError('GARDEN_DEV_STORAGE must be an absolute path')
    private_directory(root)
    root = root.resolve(strict=True)
    directories = {}
    for name in ('go-build', 'go-mod', 'go-bin', 'npm', 'tmp', 'xdg-cache', 'python-bytecode'):
        path = root / name
        private_directory(path)
        directories[name] = str(path)
    env = os.environ.copy()
    env.update(GARDEN_DEV_STORAGE=str(root), GARDEN_DEV_ENV_ACTIVE='1',
               GOCACHE=directories['go-build'], GOMODCACHE=directories['go-mod'],
               GOBIN=directories['go-bin'], npm_config_cache=directories['npm'],
               TMPDIR=directories['tmp'], TMP=directories['tmp'], TEMP=directories['tmp'],
               GOTMPDIR=directories['tmp'], XDG_CACHE_HOME=directories['xdg-cache'],
               PYTHONPYCACHEPREFIX=directories['python-bytecode'],
               PATH=directories['go-bin'] + os.pathsep + env.get('PATH', ''))
    env['GARDEN_DEV_ENV_ACTIVE'] = '1'
    os.execvpe(args[0], args, env)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        print(f'development storage: {error}', file=sys.stderr)
        sys.exit(1)
