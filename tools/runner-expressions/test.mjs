// Evaluate dispatch expressions with GitHub's actual parser/evaluator, not a mock.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { Lexer, Parser, Evaluator, data } from '@actions/expressions';
import './test-closed-release.mjs';

const expected = JSON.parse(await readFile(new URL('./package.json', import.meta.url), 'utf8')).dependencies['@actions/expressions'];
const actual = JSON.parse(await readFile(new URL('./node_modules/@actions/expressions/package.json', import.meta.url), 'utf8')).version;
assert.equal(actual, expected);
const python = process.env.PYTHON || 'python3';
const declarations = JSON.parse(execFileSync(python, ['-c', [
  'import sys,json',
  'sys.path.insert(0,"scripts")',
  'from runner_selection import runner_labels',
  'print(json.dumps({"ci":runner_labels(),"browser":runner_labels(browser_matrix=True),"automation":runner_labels("automation"),"release":runner_labels("release"),"legacy":runner_labels("automation",explicit_input="runner-labels"),"scope":runner_labels(explicit_input="runner",scalar=True)}))',
].join(';')], { encoding: 'utf8', cwd: new URL('../../', import.meta.url) }));
function evaluate(kind, variables = {}, event = 'push', options = {}) {
  const context = {
    vars: variables,
    matrix: { os: options.os || 'ubuntu-latest' },
    inputs: { 'runner-labels': '["ubuntu-latest"]', runner: 'ubuntu-latest', ...options.inputs },
    github: {
      repository: 'owner/project', event_name: event, ref: options.ref || 'refs/heads/main',
      event: {
        repository: { default_branch: 'main', private: options.private || false },
        ...(event.startsWith('pull_request') ? { pull_request: { head: { repo: { full_name: options.fork ? 'outside/fork' : 'owner/project' } } } } : {}),
      },
    },
  };
  const expression = declarations[kind].slice(3, -2).trim();
  const ast = new Parser(new Lexer(expression).lex().tokens, ['vars', 'inputs', 'github', 'matrix'], []).parse();
  const result = new Evaluator(ast, JSON.parse(JSON.stringify(context), data.reviver)).evaluate();
  return JSON.parse(JSON.stringify(result, data.replacer));
}
let checks = 0;
function equal(kind, variables, event, options, expectedResult) {
  assert.deepEqual(evaluate(kind, variables, event, options), expectedResult, `${kind}/${event}/${JSON.stringify(options)}`);
  checks++;
}
// The tier is named by the variable that selects it, never by a mode override;
// the ladder's own hosted rung is the measured label, not `ubuntu-latest`.
const hosted = ['ubuntu-24.04'];
const vars = { CI_RUNNER_LABELS: '["self-hosted","linux","x64","isolated-ci"]', CI_RUNNER_AUTOMATION_LABELS: '["isolated-automation"]', CI_RUNNER_RELEASE_LABELS: '["isolated-release"]' };
const pool = ['self-hosted', 'linux', 'x64', 'isolated-ci'];
for (const kind of ['ci', 'automation', 'release', 'legacy', 'scope']) {
  equal(kind, {}, 'push', {}, hosted);
  for (const mode of ['', 'self-hosted', 'k3s', 'github', 'typo']) equal(kind, { CI_RUNNER_MODE: mode }, 'push', {}, hosted);
  for (const event of ['pull_request', 'pull_request_target', 'pull_request_review']) equal(kind, vars, event, { fork: true }, hosted);
  for (const event of ['merge_group', 'issue_comment', 'workflow_run', 'unknown']) equal(kind, vars, event, {}, hosted);
  equal(kind, vars, 'workflow_dispatch', { ref: 'refs/heads/feature' }, hosted);
}
for (const event of ['push', 'schedule', 'workflow_dispatch', 'pull_request']) {
  // A public repository has free, unlimited hosted minutes, so the pool is never
  // the answer there however the variables read; the role's own label variable
  // still applies because a public repository may mean another image by it.
  equal('ci', vars, event, {}, hosted);
  equal('automation', vars, event, {}, ['isolated-automation']);
  equal('release', vars, event, {}, event === 'pull_request' ? hosted : ['isolated-release']);
  // The same variables in the repository that owns a pool.
  equal('ci', vars, event, { private: true }, pool);
  equal('automation', vars, event, { private: true }, ['isolated-automation']);
  // The release role is bounded to default-branch events, so a private
  // repository refuses a pull request instead of falling back to hosted.
  equal('release', vars, event, { private: true },
        event === 'pull_request' ? ['untrusted-event-refused'] : ['isolated-release']);
}
// A role's pin beats its own label variable, which beats the repository pool —
// in a private repository, the only one that can reach either.
equal('ci', { ...vars, CI_RUNNER_PIN_CI: '["pinned-ci"]' }, 'push', { private: true }, ['pinned-ci']);
equal('ci', { ...vars, CI_RUNNER_PIN_CI: '["pinned-ci"]' }, 'push', {}, hosted);
equal('automation', { ...vars, CI_RUNNER_PIN_AUTOMATION: '["pinned-automation"]' }, 'push', { private: true }, ['pinned-automation']);
equal('automation', { ...vars, CI_RUNNER_PIN_AUTOMATION: '["pinned-automation"]' }, 'push', {}, ['isolated-automation']);
equal('release', { CI_RUNNER_PIN_RELEASE: '["pinned-release"]', CI_RUNNER_RELEASE_LABELS: '["isolated-release"]' }, 'push', { private: true }, ['pinned-release']);
equal('release', { CI_RUNNER_PIN_RELEASE: '["pinned-release"]', CI_RUNNER_RELEASE_LABELS: '["isolated-release"]' }, 'push', {}, ['isolated-release']);
equal('ci', { CI_RUNNER_LABELS: '' }, 'push', {}, hosted);
equal('ci', { CI_RUNNER_HOSTED_LABELS: '["org-hosted"]' }, 'push', {}, ['org-hosted']);
equal('ci', vars, 'pull_request_target', {}, hosted);
equal('automation', vars, 'pull_request_target', {}, ['isolated-automation']);
// An event outside the trusted boundary is refused rather than sent to hosted
// compute, and names the refusal in its labels: an empty selection is claimed by
// whatever self-hosted fleet is installed.
equal('ci', vars, 'pull_request', { fork: true, private: true }, ['untrusted-event-refused']);
// The hosted default is a budget, not a literal. A private repository consults
// its allowance: hosted is available to it while the free minutes last, and once
// they are spent no hosted term may answer — not even an organisation-wide
// hosted label somebody left set.
equal('ci', { CI_RUNNER_LABELS: '' }, 'push', { private: true }, hosted);
for (const spent of [{ CI_HOSTED_BUDGET: 'exhausted' }, { CI_RUNNER_HOSTED_BUDGET: 'exhausted' }]) {
  equal('ci', { CI_RUNNER_LABELS: '', ...spent }, 'push', { private: true }, ['hosted-budget-exhausted']);
  equal('ci', { CI_RUNNER_LABELS: '', CI_RUNNER_HOSTED_LABELS: '["org-hosted"]', ...spent },
        'push', { private: true }, ['hosted-budget-exhausted']);
  // A public repository's standard runners are free and unmetered, so no budget
  // variable may veto them.
  equal('ci', { ...spent }, 'push', {}, hosted);
  equal('ci', { ...spent, CI_HOSTED_RUNNERS_ENABLED: 'false' }, 'push', {}, hosted);
}
// An explicit caller input stays, and cannot carry a fork pull request to the pool.
equal('legacy', {}, 'pull_request_target', { private: true, fork: true, inputs: { 'runner-labels': '["existing-private"]' } }, ['existing-private']);
equal('legacy', vars, 'pull_request_target', { fork: true, inputs: { 'runner-labels': '["forbidden"]' } }, hosted);
equal('scope', {}, 'workflow_dispatch', { private: true, inputs: { runner: 'existing-private' } }, 'existing-private');
equal('scope', vars, 'pull_request', { fork: true, inputs: { runner: 'forbidden' } }, hosted);
// A matrix row names a concrete runner image, so an untrusted event keeps that image.
// The pool row belongs to the repository that owns a pool.
equal('browser', vars, 'push', { private: true }, pool);
equal('browser', vars, 'pull_request', { private: true }, pool);
equal('browser', vars, 'push', {}, ['ubuntu-latest']);
equal('browser', vars, 'pull_request', {}, ['ubuntu-latest']);
// A row that is not the pool's row keeps its own image, pool labels or not.
for (const os of ['windows-latest', 'macos-15', 'ubuntu-24.04']) {
  equal('browser', vars, 'push', { os }, [os]);
  equal('browser', vars, 'pull_request', { os }, [os]);
}
for (const event of ['merge_group', 'issue_comment', 'workflow_run', 'unknown']) equal('browser', vars, event, {}, ['ubuntu-latest']);
equal('browser', vars, 'workflow_dispatch', { ref: 'refs/heads/feature' }, ['ubuntu-latest']);
for (const os of ['ubuntu-latest', 'ubuntu-24.04', 'windows-2022', 'macos-15', 'macos-15-intel']) {
  for (const event of ['push', 'pull_request', 'workflow_dispatch']) {
    equal('browser', {}, event, { os }, [os]);
    equal('browser', {}, event, { os, fork: true }, [os]);
  }
}
// A public repository short-circuits before it reads the pool variable, so the
// malformed value only has to be refused where the pool is reachable.
assert.throws(() => evaluate('ci', { ...vars, CI_RUNNER_LABELS: 'not json' }, 'push', { private: true }));
console.log(`PASS: ${checks + 1} cases evaluated by GitHub expressions ${expected}`);

// The hosted-minutes policy, in both directions, in the budget-aware expression
// a private-dispatch boundary renders. Alvit, 2026-12-17: a public repository's
// standard runners are free and unlimited, so it always attempts hosted and no
// budget, mode or switch variable may veto it; a private repository must not use
// hosted once its allowance is spent.
const budgetExpression = JSON.parse(execFileSync(
  python, ['-c', 'import sys,json;sys.path.insert(0,"scripts");'
    + 'from runner_selection import runner_labels;'
    + 'print(json.dumps(runner_labels(hosted_budget=True)))'],
  { encoding: 'utf8', cwd: new URL('../../', import.meta.url) }));
function evaluateBudget(variables, options) {
  const expression = budgetExpression.slice(3, -2).trim();
  const ast = new Parser(new Lexer(expression).lex().tokens, ['vars', 'inputs', 'github', 'matrix'], []).parse();
  const context = {
    vars: variables,
    matrix: { os: 'ubuntu-latest' },
    inputs: {},
    github: {
      repository: 'owner/project', event_name: 'push', ref: 'refs/heads/main',
      event: { repository: { default_branch: 'main', private: options.private || false } },
    },
  };
  return JSON.parse(JSON.stringify(new Evaluator(ast, JSON.parse(JSON.stringify(context), data.reviver)).evaluate(), data.replacer));
}
const exhausted = {
  CI_HOSTED_BUDGET: 'exhausted', CI_RUNNER_CLOUD_BUDGET: 'exhausted',
  CI_RUNNER_HOSTED_BUDGET: 'exhausted', CI_RUNNER_MODE: 'self-hosted',
  CI_HOSTED_RUNNERS_ENABLED: 'false',
  CI_RUNNER_LABELS: '["self-hosted","linux","x64","isolated-ci"]',
};
assert.deepEqual(evaluateBudget(exhausted, {}), ['ubuntu-latest'],
  'a public repository must always attempt hosted, whatever the budget says');
assert.deepEqual(evaluateBudget(exhausted, { private: true }), pool,
  'a private repository keeps its pool when the allowance is spent');
assert.deepEqual(evaluateBudget({ ...exhausted, CI_RUNNER_LABELS: '' }, { private: true }),
                 ['hosted-runners-disabled'],
                 'a private repository with no pool must refuse rather than reach hosted');
assert.deepEqual(evaluateBudget({ CI_RUNNER_LABELS: '', CI_HOSTED_BUDGET: 'exhausted' }, { private: true }),
                 ['hosted-budget-exhausted'],
                 'the allowance alone closes the hosted fallback: no switch is needed');
assert.deepEqual(evaluateBudget({ CI_RUNNER_LABELS: '' }, { private: true }), ['ubuntu-latest'],
                 'a private repository with its allowance unspent may take hosted');
console.log('PASS: the hosted-minutes policy holds in both directions');
