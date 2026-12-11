Builds a secrets engine plugin from Go source with `go install` and copies the
binary into the engine's plugin directory.

PACKAGE is a Go package path, optionally with a version
(`example.com/acme/plugin@v0.1.0`; the default is `@latest`). A PACKAGE that starts with `.` or is an absolute path is a local
directory that holds a main package; write `./plugin`, not `plugin`.

A plugin is untrusted code: Docker does not verify it, and the engine runs it
with your user's permissions. Audit the source before you install it.

To skip the confirmation prompt use the `--yes` flag.

The build runs in a temporary directory. The binary is installed only if it is
a Go program that uses the plugin SDK
(`github.com/docker/secrets-engine/plugin`). The file name becomes the plugin
name; set it with `--name`.

Requires the Go toolchain. If the plugin directory is not writable, run the
command with `sudo`: the build still runs as the user who called `sudo`, with
that user's groups. On Windows, run the command from an elevated terminal; the
build then runs elevated too.

The engine loads plugins at startup, so restart it afterwards. On Windows a
running plugin cannot be replaced: stop the engine first.
