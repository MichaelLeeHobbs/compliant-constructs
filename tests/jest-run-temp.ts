// Jest globalSetup. CDK writes a cdk.out folder to os.tmpdir() for each `new App()` without an
// outdir and only removes it on process exit, which jest does not give tests. So each run gets a temp folder of
// its own that jest-run-temp-teardown.ts deletes. Not aws-cdk-lib/testhelpers/jest-autoclean: there a locked file
// fails a passing run, and a stopped run's folders stay for good.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const RUNS_FOLDER = 'compliant-constructs-jest-runs'
// The pid in the name is what tells a later run whether this folder's run is still going.
const RUN_FOLDER = /^(\d+)-[A-Za-z0-9]{6}$/
// os.tmpdir() reads TEMP or TMP on Windows and TMPDIR on Linux.
const TEMP_VARIABLES = ['TEMP', 'TMP', 'TMPDIR']

interface Run {
  folder: string
  previous: [string, string | undefined][]
}
// A global, not a module variable: where tsc has emitted a jest-run-temp.js, teardown imports that second copy.
declare global {
  var jestRunTemp: Run | undefined
}

export default function setup(): void {
  const runs = path.join(os.tmpdir(), RUNS_FOLDER)
  fs.mkdirSync(runs, { recursive: true })
  removeAbandoned(runs)
  const folder = fs.mkdtempSync(path.join(runs, `${String(process.pid)}-`))
  const previous = TEMP_VARIABLES.map((name): [string, string | undefined] => [
    name,
    process.env[name],
  ])
  // Set before jest starts its workers, which copy the environment.
  for (const name of TEMP_VARIABLES) {
    process.env[name] = folder
  }
  globalThis.jestRunTemp = { folder, previous }
}

export function teardown(): void {
  const run = globalThis.jestRunTemp
  if (run === undefined) {
    return
  }
  // Jest's watch mode runs setup again in this process.
  for (const [name, value] of run.previous) {
    if (value === undefined) {
      Reflect.deleteProperty(process.env, name)
    } else {
      process.env[name] = value
    }
  }
  remove(run.folder)
}

/** Removes the folders of runs that were stopped before their teardown. */
export function removeAbandoned(runs: string): void {
  for (const entry of fs.readdirSync(runs, { withFileTypes: true })) {
    const pid = RUN_FOLDER.exec(entry.name)?.[1]
    if (pid !== undefined && entry.isDirectory() && !isRunning(Number(pid))) {
      remove(path.join(runs, entry.name))
    }
  }
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    // Not instanceof Error: under jest the error can come from another realm.
    return !(
      typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      error.code === 'ESRCH'
    )
  }
}

// A locked file must not fail a run whose tests passed.
function remove(folder: string): void {
  try {
    fs.rmSync(folder, { recursive: true, force: true })
  } catch (error) {
    process.emitWarning(
      `Jest temp folder not removed, a later run retries it: ${folder} (${String(error)})`
    )
  }
}
