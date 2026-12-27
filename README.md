# GrantWeave

Trace effective permissions through nested groups and preview the effects of removing a group.

[Cyberstorm007](https://github.com/Cyberstorm007) · [MIT license](LICENSE) · [Tests](https://github.com/Cyberstorm007/grantweave/actions)

## Try the offline example

Use Python 3.11 or later. No account, external packages or network connection are required after downloading the source.

```sh
git clone https://github.com/Cyberstorm007/grantweave.git
cd grantweave
python3 grantweave.py example.json
python3 -m unittest -v
```

Compare with [report.json](report.json). Invalid input exits with status 2.

A purchasing team needs to separate requesting from approving. In the [fixture](example.json), demo-a inherits both permissions through lead. A second user is inactive but retains grants.

```sh
python3 grantweave.py example.json --without approver --redact
python3 grantweave.py example.json --fail-on-review
```

The first run shows which permissions disappear. The inactive account still needs review. The second exits 1 because findings remain. Without --fail-on-review a valid report exits 0.

## Model

- Each user has a boolean active field and direct groups. Each group can list grants and other groups it inherits. Group names and permission strings are case sensitive.
- Enter mutually incompatible permission pairs under conflicts. List permissions requiring manual review under sensitive. These are policy inputs, not automatic risk ratings.
- Breadth-first traversal reports one shortest path for each grant. Cycles terminate. Simulation removes the named group everywhere, then recomputes access including alternate paths.
- This additive model does not interpret deny rules, conditions or platform-specific permission boundaries. It never connects to an identity system or changes access.
- --redact replaces user names with ordinal labels. Group names, grants and relationships remain visible. Keep reports private.

## Contribute

Use synthetic fixtures only. Keep local records outside the repository. Include a regression test and expected JSON when reporting a bug. Run the tests and the example before proposing changes.
