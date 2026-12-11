#!/usr/bin/env python3
"""Create, inspect or restore an explicitly selected, age-encrypted snapshot.

The archive preserves the reachable Git history, the current worktree and any
explicitly included ignored directories. It is not a Garden database or owner-key
backup. See docs/development-continuity.md.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile
import tempfile


FORMAT = 'garden-development-continuity-v2'
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_MEMBER_BYTES = 8 * 1024 * 1024 * 1024


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args])


def git_text(repo, *args):
    return git(repo, *args).decode('utf-8').strip()


def checked_mode(path):
    mode = path.stat().st_mode
    if mode & 0o7000:
        raise ValueError('special file permissions are not supported: ' + str(path))
    return mode & 0o777


def add_regular_file(files, name, path, origin):
    if path.is_symlink() or not path.is_file():
        raise ValueError('entry is not a regular file: ' + str(path))
    files[name] = {'path': path, 'mode': checked_mode(path), 'origin': origin}


def collect_includes(repo, includes, files):
    roots = []
    labels = set()
    for spec in includes:
        root = Path(spec).resolve(strict=True)
        if not root.is_dir():
            raise ValueError('included context must be a directory: ' + str(root))
        if root == repo or repo.is_relative_to(root):
            raise ValueError('an included directory must not contain the source repository')
        if any(root.is_relative_to(other) or other.is_relative_to(root) for other in roots):
            raise ValueError('included directories must not overlap')
        roots.append(root)
        label = root.name
        if not label or label in ('.git', 'worktree', 'repository', 'history.bundle'):
            raise ValueError('invalid included directory label: ' + label)
        if label in labels:
            raise ValueError('included directory labels must be unique: ' + label)
        labels.add(label)
        for current, dirs, names in os.walk(root, followlinks=False):
            parent = Path(current)
            if any((parent / d).is_symlink() for d in dirs):
                raise ValueError('symbolic links are not supported: ' + str(parent))
            for name in names:
                path = parent / name
                dest = 'included/' + label + '/' + path.relative_to(root).as_posix()
                if dest in files:
                    raise ValueError('duplicate included path: ' + dest)
                add_regular_file(files, dest, path, 'included:' + label)
    return sorted(root.name for root in roots)


def create(repo, recipient, output, includes, plaintext=False):
    repo = repo.resolve(strict=True)
    if not (repo / '.git').is_dir():
        raise ValueError('expected a non-worktree Git repository')
    output = output.resolve(strict=False)
    if output.is_relative_to(repo):
        raise ValueError('output must be outside the source repository')
    if not plaintext and not shutil.which('age'):
        raise ValueError('age is required to create an encrypted snapshot')

    tracked = {os.fsdecode(raw) for raw in git(repo, 'ls-files', '-z').split(b'\0') if raw}
    candidates = {os.fsdecode(raw) for raw in git(repo, 'ls-files', '-z', '--cached', '--others', '--exclude-standard').split(b'\0') if raw}
    files, deleted = {}, []
    for name in sorted(candidates):
        path = repo / name
        if not path.exists() and not path.is_symlink():
            if name in tracked:
                deleted.append(name)
                continue
            raise ValueError('untracked file disappeared during capture: ' + name)
        add_regular_file(files, 'worktree/' + name, path, 'worktree')

    included_roots = collect_includes(repo, includes, files)
    refs = git_text(repo, 'show-ref').splitlines()
    head = git_text(repo, 'rev-parse', 'HEAD')
    try:
        branch = git_text(repo, 'symbolic-ref', '--quiet', '--short', 'HEAD')
    except subprocess.CalledProcessError:
        branch = ''

    with tempfile.TemporaryDirectory(prefix='garden-continuity-') as tmp:
        bundle = Path(tmp) / 'history.bundle'
        subprocess.run(['git', '-C', str(repo), 'bundle', 'create', str(bundle), '--all'], check=True)
        add_regular_file(files, 'history.bundle', bundle, 'git-bundle')
        manifest = {
            'format': FORMAT,
            'head': head,
            'branch': branch,
            'refs': refs,
            'included_roots': included_roots,
            'deleted_worktree': sorted(deleted),
            'files': {
                name: {'sha256': digest(value['path']), 'mode': value['mode'], 'origin': value['origin']}
                for name, value in sorted(files.items())
            },
            'limits': [
                'Ignored files are excluded unless their directory is explicitly included.',
                'Garden databases, credentials, owner keys and recovery secrets are not automatically included.',
                'The index staging area and Git configuration are not preserved; the worktree contents and exact HEAD are.',
            ],
        }
        manifest_path = Path(tmp) / 'manifest.json'
        manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
        manifest_path.chmod(0o600)

        # Exclusive output creation avoids age's normal overwrite behaviour.
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, 'wb') as out:
                proc = None if plaintext else subprocess.Popen(['age', '-r', recipient], stdin=subprocess.PIPE, stdout=out)
                try:
                    with tarfile.open(fileobj=out if plaintext else proc.stdin, mode='w|') as tar:
                        tar.add(manifest_path, arcname='manifest.json', recursive=False)
                        for name, value in sorted(files.items()):
                            tar.add(value['path'], arcname=name, recursive=False)
                            if digest(value['path']) != manifest['files'][name]['sha256']:
                                raise ValueError('source changed during capture: ' + name)
                    if proc:
                        proc.stdin.close()
                        if proc.wait() != 0:
                            raise ValueError('age encryption failed')
                except BaseException:
                    if proc:
                        proc.kill()
                        proc.wait()
                    raise
        except BaseException:
            output.unlink(missing_ok=True)
            raise
    print(f'Created {output} with {len(manifest["files"])} files; head {head}.')


def decrypt_to_stage(archive, identity, stage, plaintext=False):
    if not plaintext and not shutil.which('age'):
        raise ValueError('age is required to read an encrypted snapshot')
    proc = None if plaintext else subprocess.Popen(['age', '-d', '-i', str(identity), str(archive)], stdout=subprocess.PIPE)
    stream = archive.open('rb') if plaintext else proc.stdout
    seen = set()
    try:
        with tarfile.open(fileobj=stream, mode='r|') as tar:
            for member in tar:
                name = PurePosixPath(member.name)
                if (not member.isfile() or member.mode & 0o7000 or name.is_absolute() or
                        '..' in name.parts or str(name) != member.name or member.name in seen):
                    raise ValueError('unsafe or duplicate archive member')
                if member.size < 0 or member.size > MAX_MEMBER_BYTES:
                    raise ValueError('archive member exceeds the size limit')
                seen.add(member.name)
                target = stage.joinpath(*name.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open('xb') as out:
                    source = tar.extractfile(member)
                    if source is None:
                        raise ValueError('archive member unreadable')
                    shutil.copyfileobj(source, out)
                target.chmod(member.mode & 0o777)
        stream.close()
        if proc and proc.wait() != 0:
            raise ValueError('age decryption failed')
    except BaseException:
        stream.close()
        if proc:
            proc.kill()
            proc.wait()
        raise
    return seen


def verify_stage(stage, seen):
    manifest_path = stage / 'manifest.json'
    if not manifest_path.is_file() or manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError('manifest missing or oversized')
    manifest = json.loads(manifest_path.read_text())
    if manifest.get('format') != FORMAT or not isinstance(manifest.get('files'), dict):
        raise ValueError('unsupported or malformed manifest')
    if seen != set(manifest['files']) | {'manifest.json'}:
        raise ValueError('manifest inventory does not match the archive')
    for name, expected in manifest['files'].items():
        path = stage / name
        if not path.is_file() or path.is_symlink():
            raise ValueError('inventory entry is not a regular file: ' + name)
        if digest(path) != expected.get('sha256') or checked_mode(path) != expected.get('mode'):
            raise ValueError('file digest or mode mismatch: ' + name)
    if 'history.bundle' not in manifest['files']:
        raise ValueError('Git history bundle missing')
    with tempfile.TemporaryDirectory(prefix='garden-bundle-check-') as check:
        subprocess.run(['git', 'init', '--bare', '--quiet', check], check=True)
        subprocess.run(['git', '--git-dir', check, 'bundle', 'verify', str(stage / 'history.bundle')], check=True, stdout=subprocess.DEVNULL)
        heads = subprocess.check_output(['git', 'bundle', 'list-heads', str(stage / 'history.bundle')], text=True).splitlines()
    pairs = [line.split(' ', 1) for line in heads]
    bundle_names = {ref for _, ref in pairs if ref != 'HEAD'}
    bundle_refs = sorted(f'{sha} {ref}' for sha, ref in pairs if ref != 'HEAD')
    if bundle_refs != sorted(manifest.get('refs', [])):
        raise ValueError('Git refs do not match the manifest')
    if manifest.get('head') not in {sha for sha, _ in pairs}:
        raise ValueError('recorded HEAD is absent from the Git bundle')
    if manifest.get('branch') and 'refs/heads/' + manifest['branch'] not in bundle_names:
        raise ValueError('recorded branch is absent from the Git bundle')
    deleted = manifest.get('deleted_worktree', [])
    if not isinstance(deleted, list) or any(not isinstance(name, str) or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts or str(PurePosixPath(name)) != name for name in deleted):
        raise ValueError('invalid deleted-worktree inventory')
    return manifest


def inspect(archive, identity, full, plaintext=False):
    with tempfile.TemporaryDirectory(prefix='garden-continuity-inspect-') as tmp:
        stage = Path(tmp)
        manifest = verify_stage(stage, decrypt_to_stage(archive, identity, stage, plaintext))
    summary = {
        'format': manifest['format'],
        'head': manifest['head'],
        'branch': manifest['branch'],
        'refs': manifest['refs'],
        'ref_count': len(manifest['refs']),
        'files': len(manifest['files']),
        'deleted_worktree': manifest['deleted_worktree'],
        'included_roots': manifest['included_roots'],
        'limits': manifest['limits'],
    }
    if full:
        summary['inventory'] = [{'name': name, **value} for name, value in sorted(manifest['files'].items())]
    print(json.dumps(summary, indent=2))


def restore(archive, identity, destination, plaintext=False, attach_context=False):
    destination = Path(destination).resolve(strict=False)
    if destination.exists() or destination.is_symlink():
        raise ValueError('destination already exists')
    destination.parent.mkdir(parents=False, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.garden-restore-', dir=destination.parent) as tmp:
        stage = Path(tmp)
        manifest = verify_stage(stage, decrypt_to_stage(archive, identity, stage, plaintext))
        # Reserve the destination exclusively before moving verified files.
        destination.mkdir(mode=0o700)
        try:
            for item in stage.iterdir():
                os.rename(item, destination / item.name)
            repository = destination / 'repository'
            subprocess.run(['git', 'clone', '--quiet', str(destination / 'history.bundle'), str(repository)], check=True)
            branch = manifest.get('branch')
            if branch and 'refs/heads/' + branch in {line.split(' ', 1)[1] for line in manifest['refs']}:
                subprocess.run(['git', '-C', str(repository), 'checkout', '--quiet', branch], check=True)
            else:
                subprocess.run(['git', '-C', str(repository), 'checkout', '--quiet', '--detach', manifest['head']], check=True)
            shutil.copytree(destination / 'worktree', repository, dirs_exist_ok=True, copy_function=shutil.copy2)
            for name in manifest['deleted_worktree']:
                target = repository / name
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                else:
                    target.unlink(missing_ok=True)
            if attach_context:
                source_context = destination / 'included' / 'context'
                if not source_context.is_dir() or (repository / 'context').exists():
                    raise ValueError('included context unavailable or destination already exists')
                ignored = subprocess.run(['git', '-C', str(repository), 'check-ignore', '-q', 'context/current.md'], check=False)
                if ignored.returncode != 0:
                    raise ValueError('repository does not ignore development context')
                shutil.copytree(source_context, repository / 'context', copy_function=shutil.copy2)
        except BaseException:
            shutil.rmtree(destination)
            raise
    print(f'Restored {len(manifest["files"])} inventory entries to {destination}; inspect repository/ before use.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    create_parser = sub.add_parser('create')
    create_parser.add_argument('--repo', required=True)
    create_security = create_parser.add_mutually_exclusive_group(required=True)
    create_security.add_argument('--recipient')
    create_security.add_argument('--plaintext', action='store_true', help='explicitly create an unencrypted archive')
    create_parser.add_argument('--output', required=True)
    create_parser.add_argument('--include', action='append', default=[])
    inspect_parser = sub.add_parser('inspect')
    inspect_parser.add_argument('--archive', required=True)
    inspect_security = inspect_parser.add_mutually_exclusive_group(required=True)
    inspect_security.add_argument('--identity')
    inspect_security.add_argument('--plaintext', action='store_true')
    inspect_parser.add_argument('--full', action='store_true')
    restore_parser = sub.add_parser('restore')
    restore_parser.add_argument('--archive', required=True)
    restore_security = restore_parser.add_mutually_exclusive_group(required=True)
    restore_security.add_argument('--identity')
    restore_security.add_argument('--plaintext', action='store_true')
    restore_parser.add_argument('--destination', required=True)
    restore_parser.add_argument('--attach-context', action='store_true', help='copy explicitly included context into the restored, Git-ignored checkout')
    args = parser.parse_args()
    if args.action == 'create':
        create(Path(args.repo), args.recipient, Path(args.output), args.include, args.plaintext)
    elif args.action == 'inspect':
        inspect(Path(args.archive), Path(args.identity) if args.identity else None, args.full, args.plaintext)
    else:
        restore(Path(args.archive), Path(args.identity) if args.identity else None, Path(args.destination), args.plaintext, args.attach_context)


if __name__ == '__main__':
    main()
