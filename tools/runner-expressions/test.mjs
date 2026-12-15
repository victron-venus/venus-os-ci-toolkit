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
  equal('ci', vars, event, {}, pool);
  equal('automation', vars, event, {}, ['isolated-automation']);
  equal('release', vars, event, {}, event === 'pull_request' ? hosted : ['isolated-release']);
}
// A role's pin beats its own label variable, which beats the repository pool.
equal('ci', { ...vars, CI_RUNNER_PIN_CI: '["pinned-ci"]' }, 'push', {}, ['pinned-ci']);
equal('automation', { ...vars, CI_RUNNER_PIN_AUTOMATION: '["pinned-automation"]' }, 'push', {}, ['pinned-automation']);
equal('release', { CI_RUNNER_PIN_RELEASE: '["pinned-release"]', CI_RUNNER_RELEASE_LABELS: '["isolated-release"]' }, 'push', {}, ['pinned-release']);
equal('ci', { CI_RUNNER_LABELS: '' }, 'push', {}, hosted);
equal('ci', { CI_RUNNER_HOSTED_LABELS: '["org-hosted"]' }, 'push', {}, ['org-hosted']);
equal('ci', vars, 'pull_request_target', {}, hosted);
equal('automation', vars, 'pull_request_target', {}, ['isolated-automation']);
// A private repository refuses the run rather than falling back to paid hosted compute.
// A private repository refuses the run rather than falling back to paid hosted
// compute, and names the refusal in its labels: an empty selection is claimed by
// whatever self-hosted fleet is installed.
equal('ci', vars, 'pull_request', { fork: true, private: true }, ['untrusted-event-refused']);
equal('ci', { CI_RUNNER_LABELS: '' }, 'push', { private: true }, ['private-runner-not-configured']);
// An explicit caller input stays, and cannot carry a fork pull request to the pool.
equal('legacy', {}, 'pull_request_target', { private: true, fork: true, inputs: { 'runner-labels': '["existing-private"]' } }, ['existing-private']);
equal('legacy', vars, 'pull_request_target', { fork: true, inputs: { 'runner-labels': '["forbidden"]' } }, hosted);
equal('scope', {}, 'workflow_dispatch', { private: true, inputs: { runner: 'existing-private' } }, 'existing-private');
equal('scope', vars, 'pull_request', { fork: true, inputs: { runner: 'forbidden' } }, hosted);
// A matrix row names a concrete runner image, so an untrusted event keeps that image.
equal('browser', vars, 'push', {}, pool);
equal('browser', vars, 'pull_request', {}, pool);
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
assert.throws(() => evaluate('ci', { ...vars, CI_RUNNER_LABELS: 'not json' }));
console.log(`PASS: ${checks + 1} cases evaluated by GitHub expressions ${expected}`);
