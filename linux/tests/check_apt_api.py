"""Read-only binding check for a target VM. Never mark, lock, fetch or commit."""
import inspect
import sys

import apt
import apt_pkg


def check():
    apt_pkg.config.set("Dir::Cache::srcpkgcache", "")
    cache = apt.Cache(memonly=True)
    inspect.signature(cache.commit).bind(allow_unauthenticated=False)
    for lock in (apt_pkg.FileLock, apt_pkg.SystemLock):
        for method in ("__enter__", "__exit__"):
            getattr(lock, method)
    cache.get_changes()
    if cache.broken_count:
        raise RuntimeError("broken package database")
    pkg = cache["apt"]
    inspect.signature(pkg.mark_upgrade).bind()
    version = pkg.candidate
    if not pkg.is_installed or cache[pkg.fullname].name != pkg.name or not version:
        raise RuntimeError("expected installed apt and a candidate")
    print(sys.version.split()[0], apt_pkg.VERSION, apt.__file__)
    print(pkg._pkg.selected_state == apt_pkg.SELSTATE_HOLD, pkg.marked_delete,
          pkg.marked_upgrade, apt_pkg.version_compare(version.version, pkg.installed.version),
          len(pkg.versions), version.downloadable, bool(version.record.get("SHA256")))
    for origin in version.origins:
        print(origin.site, origin.archive, origin.component, origin.trusted)
    for file, _ in version._cand.file_list:
        print(file.filename, file.site, file.origin, file.component)


if __name__ == "__main__":
    check()
