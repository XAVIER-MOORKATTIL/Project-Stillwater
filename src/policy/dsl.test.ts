import { it } from 'node:test';
import assert from 'node:assert';
import * as fc from 'fast-check';
import { PolicyEngine, type Rule } from './engine.ts';

it('deny always overrides allow', () => {
  fc.assert(
    fc.property(
      fc.string(),
      fc.string(),
      (action: string, resource: string) => {
        const rules: Rule[] = [
          { effect: 'allow', action, resource },
          { effect: 'deny', action, resource }
        ];
        const engine = new PolicyEngine(rules);
        return engine.evaluate(action, resource) === false;
      }
    )
  );
});

it('deny by default when no matching rule', () => {
  const engine = new PolicyEngine([]);
  assert.strictEqual(engine.evaluate('read', 'doc-1'), false);
});

it('enforces max AST depth / rule count limit', () => {
  const rules: Rule[] = [
    { effect: 'allow', action: 'read', resource: 'res-1' },
    { effect: 'allow', action: 'write', resource: 'res-2' }
  ];
  assert.throws(() => {
    new PolicyEngine(rules, 1);
  }, /Max AST depth/);
});
