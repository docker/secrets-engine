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

This repository asks for more detail in the AI disclosure than the shared
policy does. Reviewers use it to judge how much of the change they must check
by hand. In the issue or pull request description, name:

- **Harness:** the agent or tool that ran the models, with its major and
  minor version, such as Claude Code 2.1. Leave out the patch version.
- For each model that worked on the change, including models that subagents
  or review agents used:
  - **Model:** the exact model ID, such as `claude-opus-5-5`, not only the
    product name.
  - **Provider:** where the model ran, such as the Anthropic API, Amazon
    Bedrock, Google Vertex AI, OpenAI, or a local runtime.
  - **Effort:** the reasoning effort or thinking setting, such as `low`,
    `high`, or `max`. Write `default` if you did not set one.
  - **Context window:** the size of the context window, such as 200K or 1M
    tokens.
- **Share of the work:** which parts the AI wrote, and what you reviewed or
  tested yourself.

The [pull request template](.github/pull_request_template.md) has a section
for these fields. If you did not use AI, write `None` in that section.
