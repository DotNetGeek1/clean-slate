# hello-window

A windowed app: it opens one window through the compositor, draws a line of text in it, and exits
with code 0 when the window's close control is used. It is not a member of this repository's
workspace and builds the way a third party's app does:

```bash
cs build --path examples/hello-window
cd examples/hello-window && cargo test   # the window's logic, on the host
```

`src/main.rs` is start-up (the heap, `entry!`, out-of-memory); `src/lib.rs` is the window, and its
tests run it against the runtime's fake kernel. Nothing installs an app into a guest yet, so it
has not run in Clean-Slate itself.

Everything here but this README is what `cs new hello-window --window --sdk .. --relative` writes
in `examples/`. `cargo test -p clean-slate-cs` fails when the two differ, and PR checks build it
with `cs build`. [docs/SDK-APPLICATIONS.md](../../docs/SDK-APPLICATIONS.md) walks through it.
