Deletes the named plugins from the engine's plugin directory.

NAME is a plugin's file name in that directory, as printed by
`docker pass plugins install` or listed by `docker pass plugins ls`.

If the plugin directory is not writable, run the command with `sudo`.

A deleted plugin keeps running until the engine restarts, so restart it
afterwards. On Windows a running plugin cannot be deleted: stop the engine
first.
