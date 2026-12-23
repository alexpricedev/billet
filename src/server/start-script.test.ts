import { describe, expect, test } from "bun:test";
import pkg from "../../package.json";

// Bun ignores a flag it doesn't recognise, so a typo or a rename would turn the
// protection off with nothing to show for it. This runs the script's own flags
// rather than checking their spelling.
const [bun, ...args] = pkg.scripts.start.split(" ");
const flags = args.filter((arg) => arg.startsWith("--"));

const run = (code: string) => {
  const { exitCode, stderr } = Bun.spawnSync([bun, ...flags, "-e", code], {
    stderr: "pipe",
  });
  return { exitCode, stderr: stderr.toString() };
};

describe("the start script", () => {
  test.each(['(0, eval)("1")', 'new Function("return 1")()'])(
    "blocks code built from a string: %s",
    (code) => {
      const { exitCode, stderr } = run(code);
      expect(exitCode).not.toBe(0);
      expect(stderr).toContain("EvalError");
    },
  );

  test("runs ordinary code under the same flags", () => {
    expect(run("JSON.parse('1')").exitCode).toBe(0);
  });
});
