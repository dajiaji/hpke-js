# bunx

The test uses the packages built in this repository. Build and link them at the
root of the repository first:

```bash
deno task npm
deno task bun-link
```

To install dependencies:

```bash
bun install
```

To run the test:

```bash
bun test
```

This project was created using `bun init` in bun v1.1.22. [Bun](https://bun.sh)
is a fast all-in-one JavaScript runtime.
