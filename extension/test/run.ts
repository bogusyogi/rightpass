import "./frames.test.ts";
import "./lockdown.test.ts";
import "./pending.test.ts";
import "./policy.test.ts";
import { runAll } from "./harness.ts";

process.exitCode = (await runAll()) === 0 ? 0 : 1;
