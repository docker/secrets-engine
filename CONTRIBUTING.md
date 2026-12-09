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

## Commit messages

Commit subjects and pull request titles follow
[Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): summary
```

- **type** is one of `feat`, `fix`, `docs`, `refactor`, `perf`, `test`,
  `style`, `ci`, `chore`, or `revert`.
- **scope** names the module or package the change belongs to, such as
  `client`, `plugin`, `store`, `pass`, `keychain`, or `client/dockerhub`.
  Use `deps` for dependency updates. Leave the scope out when the change
  spans the repository.
- **summary** is short, in the imperative mood, with no trailing period.
- Add `!` before the colon for a breaking change.

```
feat(client): add WithHTTPClient option
fix(keychain): reject empty secrets on Linux and Windows
refactor(plugin)!: fold CheckAccess into Authorize
chore(deps): bump golang.org/x/mod to v0.41.0
ci: add fuzz workflow
```

CI checks every commit in a pull request, and the pull request title, with
[commitlint](https://github.com/conventionalcommit/commitlint) and the rules
in [.commitlint.yaml](.commitlint.yaml). To check the commits on your branch
before you push:

```sh
make commitlint
```

## AI-assisted contributions

AI-assisted issues and pull requests must follow the [AI usage policy](AI_POLICY.md).
