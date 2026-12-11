### Install the latest version of a plugin:

```console
$ docker pass plugins install example.com/acme/plugin
```

### Install a specific version:

```console
$ docker pass plugins install example.com/acme/plugin@v0.1.0
```

### Build and install a plugin from a local directory:

```console
$ docker pass plugins install ./acme-plugin
```

### Install without the confirmation prompt:

```console
$ docker pass plugins install --yes ./acme-plugin
```

### Install it under a different plugin name:

```console
$ docker pass plugins install --name acme ./acme-plugin
```
