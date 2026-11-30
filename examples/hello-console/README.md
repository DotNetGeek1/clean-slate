# hello-console

A console app: it writes one line, `hello-console: hello`, to the console it is given and exits
with code 0. It is not a member of this repository's workspace and builds the way a third party's
app does:

```bash
cs build --path examples/hello-console
```

Everything here but this README is what `cs new hello-console --sdk .. --relative` writes in
`examples/`. `cargo test -p clean-slate-cs` fails when the two differ, and PR checks build it with
`cs build`. See [docs/SDK-APPLICATIONS.md](../../docs/SDK-APPLICATIONS.md).
