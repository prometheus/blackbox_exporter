<!--
A message from the blackbox_exporter Maintainers:

Welcome! We appreciate your interest in the blackbox_exporter project.
We require that all contributions are submitted by a human, who signs
off that they wrote or otherwise have the right to submit the code.

We further require that you _understand_ what you are submitting.
It is a frustrating waste of time every time we find the submitter
is operating a chatbot with no understanding.

Our contribution guide is explicit about AI-assisted contributions, please read it.
https://github.com/prometheus/blackbox_exporter/blob/master/CONTRIBUTING.md#ai-assisted-contributions
https://prometheus.io/docs/guides/contributing/#ai-generated-contributions

-->

<!--
    - Please give your PR a title in the form "area: short description".  For example "prober: adding metric to expose certificate fingerprint info"

    - Please sign CNCF's Developer Certificate of Origin and sign-off your commits by adding the -s / --signoff flag to `git commit`. See https://github.com/apps/dco for more information.

    - If the PR adds or changes a behaviour or fixes a bug of an exported API it would need a unit test.

    - Where possible use only exported APIs for tests to simplify the review and make it as close as possible to an actual library usage.

    - Performance improvements would need a benchmark test to prove it.

    - All exposed objects should have a comment. More at https://tip.golang.org/doc/comment

    - All comments should start with a capital letter and end with a full stop.
 -->

#### What this PR does / Which issue(s) does the PR fix:
<!--
If it applies.
Automatically closes linked issue when PR is merged.
Usage: `Fixes #<issue number>`, or `Fixes (paste link of issue)`.
More at https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/linking-a-pull-request-to-an-issue#linking-a-pull-request-to-an-issue-using-a-keyword
-->

#### Does this PR introduce a user-facing change?
<!--
If no, just write "NONE" in the release-notes block below.
Otherwise, please describe what should be mentioned in the CHANGELOG. Use the following prefixes:
[FEATURE] [ENHANCEMENT] [PERF] [BUGFIX] [SECURITY] [CHANGE]
Refer to the existing CHANGELOG for inspiration: https://github.com/prometheus/blackbox_exporter/blob/master/CHANGELOG.md
If you need help formulating your entries, consult the reviewer(s).
-->
```release-notes

```


<!--  Thanks for sending a pull request!  Before submitting:
1. Rebase your PR if it gets out of sync with main
2. Add tests for your changes
3. If relevant, update the docs (README.md or CONFIGURATION.md) and example in example.yml
-->

**Checklist**
- [ ] Tests updated
- [ ] Documentation added
- [ ] CHANGELOG added in `release-notes` section of PR Desc.
