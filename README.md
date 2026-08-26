# alertlint

A static linter for alerting rules that **assert what they cannot see**.

```
go install github.com/danielfstefan/alertlint@latest

alertlint --alertmanager alertmanager.yml rules/
```

Exit 0 clean, 1 findings, 2 usage error, read error, or **no rule files found**.
Every finding cites `file:line`.

A path containing no rule files exits 2, not 0. `0 findings` from 0 files scanned
is not a clean bill of health, and a green CI step must never mean *nothing was
checked*. `--quiet` does not suppress it.

## Prebuilt binaries

No Go toolchain needed. Each release carries darwin and linux builds for amd64
and arm64, plus `checksums.txt`:

```
curl -fsSL https://github.com/danielfstefan/alertlint/releases/latest/download/alertlint_v0.1.1_linux_amd64.tar.gz | tar -xz
./alertlint rules/
```

Verify with `shasum -a 256 -c checksums.txt`.

No model at inference. A YAML walk and a handful of regexes, so it costs nothing
to run and it regenerates for free forever.

## Why this exists, given promtool and pint already exist

It does not overlap them, and that was checked before a line was written
(2026-08-20):

- **cloudflare/pint** has 10 check families (`alerts group ignore index labels
  pint promql query rule yaml`) and no plugin system. They are syntax, metric
  existence, label hygiene and alert-frequency estimation.
- **grafana/dashboard-linter** checks panel titles, units, datasources and
  targets.

Both ask *is this rule well-formed?* Neither asks *does this alert claim
something the process has no way to know?* That is the whole of this ruleset.

## The checks

Derived from a written operational rule, one check per clause.

| id | what fires | why it matters |
|---|---|---|
| `cause-hardcoded` | an annotation asserts WHY, with no `{{ }}` interpolation | a stale metric looks stale; a stale sentence never does, because prose carries no timestamp |
| `remedy-hardcoded` | an annotation tells the responder what to DO | strictly worse than a stale cause: a stale cause misleads, a stale remedy **acts** |
| `bare-zero` | `== 0` / `< 1` / `absent()` with no `up`, `absent_over_time` or last-success term | a bare zero cannot distinguish *nothing happened* from *nothing CAN be recorded*; a dead exporter reads exactly like a healthy quiet system |
| `zero-threshold` | an aggregate gated against the literal `0` | a small non-zero count is indistinguishable from noise without a trailing baseline |
| `shared-failure-domain` | a receiver host that also appears in a watched expression | the alert path dies with the thing it watches, and every component reports healthy |

The test for all five: **what would have to change for this sentence to be
false, and would anything in this process notice?** If nothing would, derive it
or delete it.

### Interpolation is the escape hatch, by design

An annotation containing `{{ ... }}`, `${...}` or a printf verb is derived at
print time and is never flagged. Whether the derivation is *correct* is not
statically decidable and this linter does not guess.

## Known ceiling on `shared-failure-domain`

It compares hostnames, and nothing more. It cannot see a shared TLS trust store,
a shared resolver, a shared interpreter, a shared credential store or a shared
scheduler, which are the dependencies that actually take both paths down
together. Different hosts, URLs and code paths are **not** independence.

Naming the common dependency stays a human job. This check narrows where to
look; it does not answer the question. Treat a clean run as *no hostname
overlap found*, never as *the alert path is independent*.

## Denominator

The summary line prints how many rule files were scanned, and says explicitly
when `shared-failure-domain` did not run. `0 findings` from `0 files` is not a
clean bill of health and must not read as one.

## Build and test

```
go build -o alertlint .
go test ./...
```

One dependency: `gopkg.in/yaml.v3`, for line numbers.

## Not in v1

Grafana dashboard JSON. Alerting has moved to provisioning YAML, which the
generic alert-mapping walk already handles; dashboard panels are a different
product surface. Add it when a buyer asks for it.
