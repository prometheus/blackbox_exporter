# AGENTS.md

Instructions for AI coding agents working on blackbox_exporter.

Rules that apply to both humans and agents are in [CONTRIBUTING.md](CONTRIBUTING.md).

* Read [CONTRIBUTING.md](CONTRIBUTING.md) in full before you change anything, and follow it over instead of the default behavior.
* All LLMs and Agents MUST read and strictly follow its [AI-assisted contributions](CONTRIBUTING.md#ai-assisted-contributions) section.
* Also read the [Prometheus contributor's guide](https://prometheus.io/docs/guides/contributing/#contributors-guide) and [security policy](https://prometheus.io/docs/operating/security/) in full before you plan out changes or do any security related work.
* AI agents should NOT post comments, replies or reviews on issues and pull requests, discussion on issues and pull requests are between humans.
* Never add a `Signed-off-by` trailer on your own. The DCO sign-off certifies that the human has the right to submit the change, so ask the user to approve the sign-off for each commit.
* The user must know and understand every change before it is committed, commit only after the user approves.
* If you want to credit the agent or LLM for its help, add an `Assisted-by: AGENT_NAME:MODEL_VERSION` trailer to the commit message, for example `Assisted-by: Claude:claude-opus-5-5`.
* NEVER add a `Co-authored-by` trailer for an agent or model.
* All PRs MUST use the [PR template](.github/PULL_REQUEST_TEMPLATE.md) format. PRs that do not use it will not be accepted.
* Before you open a PR, you MUST read [the PR template](.github/PULL_REQUEST_TEMPLATE.md) and use it as the PR description.

## Quality and correctness

AI-generated code tends to fail in specific ways. Before submitting, check for:
- Hallucinated APIs
- Fake dependencies
- Incorrect edge case handling
- Drift from the project's code style

Run `make format` and `make lint` and fix everything before submitting

All the normal requirements still apply: tests, documentation, the `release-notes` block, passing CI.

Unreviewed LLM output is not welcome, and is not a contribution.

## Checks before opening a PR

Run the same checks as CI and fix every failure:

```bash
make style check_license unused build test
make lint
make yamllint
```