# Contributing

Thanks for your interest in contributing to Secrets Engine.

## Sign your commits (DCO)

Every commit must carry a [Developer Certificate of Origin](https://developercertificate.org/)
sign-off. It certifies that you wrote the change, or otherwise have the right
to submit it under the project's [Apache 2.0 license](LICENSE).

Add the sign-off with `-s`:

```sh
git commit -s -m "your commit message"
```

This appends a trailer built from your `user.name` and `user.email`:

```
Signed-off-by: Your Name <you@example.com>
```

To sign off commits you already made, run
`git rebase --signoff origin/main` and force-push your branch.

## AI-assisted contributions

AI-assisted issues and pull requests must follow the [AI usage policy](AI_POLICY.md).

## Local checks

Before opening a pull request, run the same checks that CI runs:

```console
make format       # format the code
make lint         # go mod tidy check and golangci-lint (linux, darwin, windows)
make unit-tests   # unit tests with the race detector
```

`make format` and `make lint` run inside Docker, so Docker must be running.
