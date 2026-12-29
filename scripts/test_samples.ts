/**
 * Runs the samples (samples/<name>/main.ts) as an application gets them: each
 * is copied to a directory of its own, outside the repository, where the
 * packages which it asks for are taken from the registries, and its main.ts
 * is run by every runtime. Node.js and Bun take the packages of its
 * package.json from npm, and Deno the ones of its deno.json from JSR. Deno
 * checks the types of the sample too, which Node.js and Bun do not look at.
 *
 * The packages are the published ones, and not the sources of the repository:
 * a sample is what works with the versions which it names. No lock file is
 * tracked, so that the latest version which a range allows is the one which
 * is run.
 *
 * Before that, the files of each sample are checked against each other: its
 * package.json and its deno.json have to ask for the same packages in the same
 * ranges, which are the packages which its main.ts imports.
 *
 * A sample which fails does not stop the others, and neither does one whose
 * files do not say the same, which is not run: what failed is listed at the
 * end.
 *
 * Deno does not take a version of a package in the first day after it is
 * published (its minimum dependency age, which is left as it is). A sample
 * which needs such a version is not run on Deno, and that is not a failure:
 * it is listed at the end, and has to be run again a day later.
 *
 * It is run by Node.js (>= 22.18), which runs TypeScript directly: only the
 * syntax which can be erased is used. npm, Bun and Deno are taken from PATH,
 * and the samples are run by the Node.js which runs this.
 *
 * Usage (from anywhere in the repository):
 *   deno task test:samples                      every sample, every runtime
 *   deno task test:samples --runtime=node,bun   on some of the runtimes
 *   deno task test:samples core jose            some of the samples
 */

import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const SAMPLES = fileURLToPath(new URL("../samples", import.meta.url));

/** The files of a sample: nothing else is copied. */
const FILES = ["main.ts", "package.json", "deno.json"];

const RUNTIMES = ["node", "deno", "bun"] as const;
type Runtime = typeof RUNTIMES[number];

/**
 * The packages which have another name on JSR than on npm. A sample imports
 * the name of npm, and its deno.json maps it to the package of JSR.
 */
const JSR_NAMES: Record<string, string> = {
  "hpke-js": "@hpke/hpke-js",
};

/** The name on JSR of a package of npm. */
const jsrName = (pkg: string) => JSR_NAMES[pkg] ?? pkg;

/** A sample, and the packages which it asks for, each with its range. */
interface Sample {
  name: string;
  dir: string;
  dependencies: Record<string, string>;
}

// deno-lint-ignore no-explicit-any
function readJson(path: string): any {
  return JSON.parse(readFileSync(path, "utf8"));
}

const names = (list: Iterable<string>) => [...list].sort().join(", ");

/**
 * Reads a sample, and throws if its files do not say the same: a sample which
 * runs on one runtime with a package or a version which another does not get
 * is not one sample.
 */
function readSample(name: string): Sample {
  const dir = join(SAMPLES, name);
  for (const file of FILES) {
    if (!existsSync(join(dir, file))) {
      throw new Error(`${name}: ${file} is not found`);
    }
  }
  const dependencies: Record<string, string> =
    readJson(join(dir, "package.json")).dependencies ?? {};
  const imports: Record<string, string> =
    readJson(join(dir, "deno.json")).imports ?? {};
  // "@hpke/core": "^1.10.1" in package.json is
  // "@hpke/core": "jsr:@hpke/core@^1.10.1" in deno.json, and
  // "hpke-js": "^1.8.1" is "hpke-js": "jsr:@hpke/hpke-js@^1.8.1".
  const expected = Object.fromEntries(
    Object.entries(dependencies).map((
      [pkg, range],
    ) => [pkg, `jsr:${jsrName(pkg)}@${range}`]),
  );
  if (
    names(Object.keys(imports)) !== names(Object.keys(expected)) ||
    Object.keys(expected).some((pkg) => imports[pkg] !== expected[pkg])
  ) {
    throw new Error(
      `${name}: "imports" of deno.json has to be ${JSON.stringify(expected)}` +
        `, as "dependencies" of package.json says: it is ${
          JSON.stringify(imports)
        }`,
    );
  }
  // The packages which main.ts imports: "@hpke/ohttp" for "@hpke/ohttp/node".
  const imported = new Set<string>();
  const source = readFileSync(join(dir, "main.ts"), "utf8");
  for (const [, specifier] of source.matchAll(/\bfrom\s+"([^"]+)"/g)) {
    if (specifier.startsWith(".") || specifier.startsWith("node:")) {
      throw new Error(`${name}: main.ts imports ${specifier}`);
    }
    imported.add(
      specifier.split("/").slice(0, specifier.startsWith("@") ? 2 : 1).join(
        "/",
      ),
    );
  }
  if (names(imported) !== names(Object.keys(dependencies))) {
    throw new Error(
      `${name}: main.ts imports ${names(imported)}, and package.json asks ` +
        `for ${names(Object.keys(dependencies))}`,
    );
  }
  return { name, dir, dependencies };
}

// What is asked for.
const args = process.argv.slice(2);
let runtimes: Runtime[] = [...RUNTIMES];
const asked: string[] = [];
for (const arg of args) {
  if (arg.startsWith("--runtime=")) {
    const list = arg.slice("--runtime=".length).split(",");
    const unknown = list.filter((name) =>
      !(RUNTIMES as readonly string[]).includes(name)
    );
    if (unknown.length > 0) {
      console.error(`--runtime takes ${RUNTIMES.join(", ")}: got ${arg}`);
      process.exit(2);
    }
    runtimes = RUNTIMES.filter((name) => list.includes(name));
  } else if (arg.startsWith("-")) {
    console.error(`Unknown option: ${arg}`);
    process.exit(2);
  } else {
    asked.push(arg);
  }
}

const found = readdirSync(SAMPLES, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && entry.name !== "node_modules")
  .map((entry) => entry.name)
  .sort();
const unknown = asked.filter((name) => !found.includes(name));
if (unknown.length > 0) {
  console.error(`No such sample: ${names(unknown)}. There are ${names(found)}`);
  process.exit(2);
}
const samples: Sample[] = [];
/** The samples whose files do not say the same: they are not run. */
const invalid: string[] = [];
for (
  const name of asked.length > 0
    ? found.filter((n) => asked.includes(n))
    : found
) {
  try {
    samples.push(readSample(name));
  } catch (error) {
    console.error(
      `\n== ${name}\nFAILED: ${error instanceof Error ? error.message : error}`,
    );
    invalid.push(`${name} (its files)`);
  }
}

// The real path: the modules are resolved to theirs.
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "hpke-js-test-samples-")));
process.on("exit", () => rmSync(tmp, { recursive: true, force: true }));

// A signal ends the command which is running, and then the test: it would
// end the process without the above, and leave the command running.
let running: ChildProcess | undefined;
let interrupted: number | undefined;
for (
  const [signal, code] of [
    ["SIGINT", 130],
    ["SIGTERM", 143],
    ["SIGHUP", 129],
  ] as const
) {
  process.on(signal, () => {
    interrupted = code;
    if (running === undefined) {
      process.exit(code);
    }
    running.kill(signal);
  });
}

/** A command which failed, with what it wrote to stderr. */
class CommandError extends Error {
  stderr: string;
  constructor(message: string, stderr: string) {
    super(message);
    this.stderr = stderr;
  }
}

/**
 * What Deno says of a version which it does not take yet, as it was published
 * less than a day ago. If Deno says it in other words one day, the sample is
 * a failure again, and not one which passes unnoticed.
 */
const TOO_NEW = /minimum dependency age/;

/**
 * Starts a command. On Windows, npm is npm.cmd, and Bun and Deno may be .cmd
 * files too: Node.js does not run one without a shell. The shell is given the
 * command as one line, which is safe as the arguments are the words written
 * below, and not the Node.js which runs this, as its path is known and may
 * have a space.
 */
function start(command: string, args: string[], cwd: string): ChildProcess {
  const stdio = ["ignore", "inherit", "pipe"] as const;
  if (process.platform === "win32" && command !== process.execPath) {
    return spawn([command, ...args].join(" "), {
      cwd,
      stdio: [...stdio],
      shell: true,
    });
  }
  return spawn(command, args, { cwd, stdio: [...stdio] });
}

/** Runs a command to its end, and fails with a CommandError if it does. */
function run(command: string, args: string[], cwd: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = start(command, args, cwd);
    running = child;
    // What it writes to stderr is shown as it comes, and kept: it says why
    // the command failed.
    let stderr = "";
    child.stderr!.setEncoding("utf8");
    child.stderr!.on("data", (chunk: string) => {
      stderr += chunk;
      process.stderr.write(chunk);
    });
    const ended = (error?: Error) => {
      running = undefined;
      if (interrupted !== undefined) {
        process.exit(interrupted);
      }
      if (error) reject(error);
      else resolve();
    };
    child.on("error", ended);
    child.on("close", (code, signal) => {
      ended(
        code === 0 ? undefined : new CommandError(
          `${command} ${args[0]}: ${signal ?? `exit ${code}`}`,
          stderr,
        ),
      );
    });
  });
}

/**
 * The steps of a runtime, in the directory which a sample is copied to:
 * getting the packages, and running main.ts.
 */
const STEPS: Record<Runtime, (cwd: string) => Promise<void>> = {
  node: async (cwd) => {
    // No script of a package is run: a sample needs none.
    await run("npm", [
      "install",
      "--silent",
      "--no-audit",
      "--no-fund",
      "--no-package-lock",
      "--ignore-scripts",
    ], cwd);
    await run(process.execPath, ["main.ts"], cwd);
  },
  deno: async (cwd) => {
    // The types, which only Deno checks, and then the sample itself, with no
    // permission: a sample needs none.
    await run("deno", ["check", "--quiet", "main.ts"], cwd);
    await run("deno", ["run", "--quiet", "--no-prompt", "main.ts"], cwd);
  },
  bun: async (cwd) => {
    await run(
      "bun",
      ["install", "--silent", "--no-save", "--ignore-scripts"],
      cwd,
    );
    await run("bun", ["main.ts"], cwd);
  },
};

/** The versions which a runtime took, as far as what it wrote tells. */
function resolved(runtime: Runtime, sample: Sample, cwd: string): string {
  const versions: string[] = [];
  for (const pkg of Object.keys(sample.dependencies)) {
    let version: string | undefined;
    try {
      if (runtime === "deno") {
        // "jsr:@hpke/core@^1.10.1": "1.10.1" in the lock file, where the
        // range is not always written as the sample writes it: "0.2" for
        // "^0.2.0".
        const specifiers: Record<string, string> =
          readJson(join(cwd, "deno.lock")).specifiers ?? {};
        version = Object.entries(specifiers).find(([specifier]) =>
          specifier.startsWith(`jsr:${jsrName(pkg)}@`)
        )?.[1];
      } else {
        version =
          readJson(join(cwd, "node_modules", pkg, "package.json")).version;
      }
    } catch {
      // It is not there: the runtime failed before it took the package.
    }
    versions.push(`${pkg}@${version ?? "?"}`);
  }
  return versions.join(", ");
}

// The samples which are not run are failures, each counted once.
const failed: string[] = [...invalid];
/** The ones which Deno does not run yet: see TOO_NEW. */
const tooNew: string[] = [];
for (const sample of samples) {
  for (const runtime of runtimes) {
    const title = `${sample.name} on ${runtime}`;
    // A directory of its own for each: one runtime does not find what another
    // has installed.
    const cwd = join(tmp, `${sample.name}-${runtime}`);
    mkdirSync(cwd);
    for (const file of FILES) {
      copyFileSync(join(sample.dir, file), join(cwd, file));
    }
    console.log(`\n== ${title}`);
    try {
      await STEPS[runtime](cwd);
      console.log(`ok (${resolved(runtime, sample, cwd)})`);
    } catch (error) {
      if (
        runtime === "deno" && error instanceof CommandError &&
        TOO_NEW.test(error.stderr)
      ) {
        console.log("NOT RUN: Deno does not take a version yet (see above)");
        tooNew.push(title);
        continue;
      }
      // What the command has printed says why.
      console.error(
        `FAILED: ${error instanceof Error ? error.message : error} ` +
          `(${resolved(runtime, sample, cwd)})`,
      );
      failed.push(title);
    }
  }
}

const total = samples.length * runtimes.length + invalid.length;
console.log(
  `\n${total - failed.length - tooNew.length} of ${total} passed` +
    (tooNew.length > 0 ? `, ${tooNew.length} not run.` : "."),
);
if (tooNew.length > 0) {
  const message = `Not run, as Deno does not take a version of a package in ` +
    `the first day after it is published: ${tooNew.join(", ")}. ` +
    "Run them again a day later.";
  console.log(message);
  // On GitHub Actions the run passes: this is shown with it, where the log
  // is not read.
  if (process.env.GITHUB_ACTIONS === "true") {
    console.log(`::warning title=Samples not run on Deno::${message}`);
  }
}
if (failed.length > 0) {
  console.error(`Failed: ${failed.join(", ")}`);
  process.exit(1);
}
