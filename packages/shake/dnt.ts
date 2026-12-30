import { build, emptyDir } from "@deno/dnt";
import {
  markEsmSideEffectFree,
  removeDevDependencies,
  writeNpmIgnore,
} from "../../utils/dntCommon.ts";

const denoPkg = JSON.parse(await Deno.readTextFile("./deno.jsonc"));
const outDir = "../../npm/packages/shake";

// This package has no runtime-specific tests (test/runtimes/*), so the shared
// beforeBuild/afterBuild helpers, which copy them, are not used here.
await emptyDir(outDir);

await build({
  entryPoints: ["./mod.ts"],
  outDir,
  typeCheck: "both",
  test: !Deno.args.includes("--skip-test"),
  declaration: "inline",
  scriptModule: "umd",
  importMap: "../../npm/import_map.json",
  packageManager: "../../../utils/dntNpm.ts",
  compilerOptions: {
    lib: ["ES2022", "DOM"],
  },
  shims: {
    deno: "dev",
  },
  testPattern: "test/**/*.test.ts",
  package: {
    name: denoPkg.name,
    version: denoPkg.version,
    description:
      "A Hybrid Public Key Encryption (HPKE) module extension for the SHAKE and TurboSHAKE one-stage KDFs",
    repository: {
      type: "git",
      url: "git+https://github.com/dajiaji/hpke-js.git",
    },
    funding: {
      type: "github",
      url: "https://github.com/sponsors/dajiaji",
    },
    homepage:
      "https://github.com/dajiaji/hpke-js/tree/main/packages/shake#readme",
    license: "MIT",
    module: "./esm/mod.js",
    main: "./script/mod.js",
    types: "./esm/mod.d.ts",
    sideEffects: false,
    exports: {
      ".": {
        "import": "./esm/mod.js",
        "require": "./script/mod.js",
      },
      "./package.json": "./package.json",
    },
    keywords: [
      "hpke",
      "rfc9180",
      "kdf",
      "shake",
      "turboshake",
      "sha3",
      "post-quantum",
      "security",
      "encryption",
    ],
    engines: {
      "node": ">=16.0.0",
    },
    devDependencies: {
      "@deno/shim-deno": "~0.18.0",
      "picocolors": "^1.0.0",
    },
    author: "Ajitomi Daisuke",
    bugs: {
      url: "https://github.com/dajiaji/hpke-js/issues",
    },
  },
});

// post build steps
markEsmSideEffectFree("shake");
removeDevDependencies("shake");
Deno.copyFileSync("LICENSE", `${outDir}/LICENSE`);
Deno.copyFileSync("README.md", `${outDir}/README.md`);
writeNpmIgnore(`${outDir}/.npmignore`);
