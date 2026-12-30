import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["**/shake.spec.ts"],
    globalSetup: "./globalSetup.ts",
  },
});
