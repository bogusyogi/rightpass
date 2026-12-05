// A few lines of test runner so the pure-function tests need no framework and no dependency: `node test/run.ts`
// (Node 24 strips the types itself). A check that throws fails the run.
interface Check {
  name: string;
  run: () => void | Promise<void>;
}

const checks: Check[] = [];

export function check(name: string, run: () => void | Promise<void>): void {
  checks.push({ name, run });
}

export async function runAll(): Promise<number> {
  let failed = 0;
  for (const c of checks) {
    try {
      await c.run();
      console.log(`ok   ${c.name}`);
    } catch (error) {
      failed += 1;
      console.log(`FAIL ${c.name}`);
      console.log(error instanceof Error ? (error.stack ?? error.message) : String(error));
    }
  }
  console.log(`${checks.length - failed} passed, ${failed} failed`);
  return failed;
}
