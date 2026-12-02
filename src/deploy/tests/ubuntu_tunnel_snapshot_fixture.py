"""Go-driven Ubuntu transaction fixture. Real adapter; never invoke Docker or a host service."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("ubuntu_update", Path(__file__).resolve().parents[1] / "ubuntu-update.py")
UP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(UP)
OLD, NEW = "1.2.4", "1.2.5"
IMAGE = "ghcr.io/fixture/relay@sha256:" + "c" * 64
IDS = {OLD: "a" * 64, NEW: "b" * 64}


class Lab:
    """Confine the updater's paths and intercept its single external command interface."""

    def __init__(self, project, mode):
        """Open a Go-owned synthetic project; restore only fixture Docker state between calls."""
        self.project = project.resolve(strict=True)
        assert (self.project / "fixture-owner").read_bytes() == b"go-ubuntu-tunnel-snapshot-test"
        self.root = self.project / "data/updater"
        self.tx = self.root / "transaction"
        self.data = self.project / "data/relay"
        self.mode = mode
        self.state_file = self.project / "fake-docker.json"
        self.state = {"version": OLD, "running": True, "tag": None} if mode == "apply" else json.loads(self.state_file.read_bytes())
        self.effects = []

    def trusted(self, path, directory=False):
        """Replace Linux root ancestry with strict current-UID, nonsymlink, private fixture paths."""
        p = Path(path)
        assert p == self.project or self.project in p.parents
        assert p.resolve(strict=True) == p
        for entry in (p, *p.parents):
            info = entry.lstat()
            assert info.st_uid == os.getuid() and not info.st_mode & 0o077
            if entry == self.project:
                break
        assert p.is_dir() if directory else p.is_file()
        return p

    def mounts(self):
        """Return exactly the Ubuntu adapter's v1.2.4-approved bind records for this project."""
        return [{"Type": "bind", "Source": str(path), "Destination": dest, "RW": rw} for path, dest, rw in (
            (self.data, "/data", True), (self.project / "data/secrets/admin_password", "/run/secrets/admin_password", False),
            (self.root / "run", "/run/relay-updater", False))]

    def configuration(self):
        """Return Compose config output including Redis, which must not enter the activation plan."""
        volumes = [{"type": m["Type"], "source": m["Source"], "target": m["Destination"], "read_only": not m["RW"]} for m in self.mounts()]
        return {"services": {"relay": {"network_mode": "host", "user": "10001:10001", "volumes": volumes,
                                       "depends_on": {"redis": {}}, "healthcheck": {"test": ["CMD", "true"]}}, "redis": {"image": "fixture"}}}

    def inspect(self, image, ref):
        """Return synthetic docker inspect JSON, with version, digest, host and mount identity."""
        version = self.state["version"]
        if image:
            if ref == IMAGE:
                version = NEW
            elif ref == self.state["tag"]:
                version = OLD
            else:
                assert ref == "sha256:" + IDS[version]
        else:
            assert ref == IDS[version]
        labels = {"io.db-relay.runtime": "portable-v1", "org.opencontainers.image.version": version}
        if image:
            result = {"Id": "sha256:" + IDS[version], "Config": {"Labels": labels}, "Os": "linux", "Architecture": "amd64", "RepoDigests": [IMAGE] if version == NEW else []}
        else:
            labels.update({"com.docker.compose.project": "lab", "com.docker.compose.service": "relay", "com.docker.compose.project.working_dir": str(self.project)})
            result = {"Id": IDS[version], "Image": "sha256:" + IDS[version], "Config": {"Labels": labels}, "Mounts": self.mounts(),
                      "State": {"Running": self.state["running"], "Health": {"Status": "healthy"}}, "HostConfig": {"NetworkMode": "host"}}
        return json.dumps([result])

    def docker(self, args):
        """Model only expected inspect/config, tag, stop and relay-only compose-up calls."""
        s = self.state
        if args == ["ps", "-aq", "--filter", "label=com.docker.compose.project=lab", "--filter", "label=com.docker.compose.service=relay"]:
            return IDS[s["version"]]
        if len(args) == 2 and args[0] == "inspect":
            return self.inspect(False, args[-1])
        if len(args) == 3 and args[:2] == ["image", "inspect"]:
            return self.inspect(True, args[-1])
        if len(args) == 3 and args[:2] == ["tag", "sha256:" + IDS[OLD]]:
            assert args[2].startswith("local/db-relay-rollback:") and s["tag"] is None
            s["tag"] = args[2]
            self.effects.append("tag")
        elif args == ["stop", "--time", "20", IDS[s["version"]]]:
            assert s["running"]
            s["running"] = False
            self.effects.append("stop")
        else:
            prefix = ["compose", "--project-directory", str(self.project), "--env-file", str(self.project / "data/ubuntu.vars"), "-p", "lab", "-f"]
            assert args[:len(prefix)] == prefix
            path, *op = args[len(prefix):]
            if op == ["config", "--format", "json", "--no-env-resolution"]:
                assert Path(path) == self.project / "compose.json"
                return json.dumps(self.configuration())
            assert op == ["up", "-d", "--no-deps", "--no-build", "--pull", "never", "--force-recreate", "relay"]
            assert Path(path) == self.tx / ("next.json" if self.mode == "apply" else "previous.json") and not s["running"]
            services = json.loads(Path(path).read_bytes())["services"]
            assert list(services) == ["relay"] and "depends_on" not in services["relay"]
            assert services["relay"]["image"] == (IMAGE if self.mode == "apply" else s["tag"])
            s.update(version=NEW if self.mode == "apply" else OLD, running=True)
            self.effects.append("up")
        return ""

    def command(self, args):
        """Allow no external program. Perform only the requested snapshot copy and scoped flush."""
        if args[:len(UP.DOCKER)] == UP.DOCKER:
            return self.docker(args[len(UP.DOCKER):])
        assert not self.state["running"]
        if args == ["/usr/bin/sync", "-f", str(self.tx)]:
            UP.sync_directory(self.tx)  # macOS lacks Linux sync -f; not a power-loss test.
            return ""
        src, dst = (self.data, self.tx / "data") if self.mode == "apply" else (self.tx / "data", self.tx / "restore-data")
        assert args == ["/usr/bin/cp", "-a", "--reflink=auto", "--", str(src), str(dst)]
        self.trusted(src, True)
        self.trusted(dst.parent, True)
        assert not dst.exists()
        shutil.copytree(src, dst, symlinks=True, copy_function=shutil.copy2)
        self.effects.append("copy")
        return ""

    def run(self):
        """Run the actual transaction phase and check its file journal, active config and Docker effects."""
        args = argparse.Namespace(project_dir=str(self.project), compose_file=str(self.project / "compose.json"), project="lab",
                                  service="relay", initial_version=OLD, version=NEW, image=IMAGE)
        with patch.object(UP, "command", self.command), patch.object(UP, "trusted", self.trusted), patch.object(UP.os, "geteuid", return_value=0):
            adapter = UP.Adapter(args)
            getattr(adapter, self.mode)()
            assert adapter.current() == (NEW if self.mode == "apply" else OLD)
        expected = ["tag", "stop", "copy", "up"] if self.mode == "apply" else ["stop", "copy", "up"]
        assert self.effects == expected
        assert (self.tx / "image-id").read_text() == "sha256:" + IDS[OLD]
        assert (self.tx / "backup-ready").read_bytes() == b"yes"
        marker = "applied" if self.mode == "apply" else "rolled-back"
        assert (self.tx / marker).read_bytes() == b"yes"
        assert (self.tx / "applied").exists() == (self.mode == "apply")
        config = self.tx / ("next.json" if self.mode == "apply" else "previous.json")
        assert json.loads(adapter.active.read_bytes()) == json.loads(config.read_bytes())
        for name in ["previous.json", "next.json", "backup-ready", "image-id", marker]:
            assert stat.S_IMODE((self.tx / name).stat().st_mode) == 0o600
        UP.durable(self.state_file, json.dumps(self.state).encode())


if __name__ == "__main__":
    assert __debug__ and len(sys.argv) == 3 and sys.argv[2] in ("apply", "rollback")
    Lab(Path(sys.argv[1]), sys.argv[2]).run()
